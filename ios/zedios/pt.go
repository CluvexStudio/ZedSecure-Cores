package zedios

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/lyrebird/common/socks5"
	"gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/lyrebird/transports"
	"gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/lyrebird/transports/base"
)

var ptMethods = []string{"obfs4", "obfs3", "scramblesuit", "meek_lite", "webtunnel", "snowflake"}

var (
	ptMu        sync.Mutex
	ptInitOnce  sync.Once
	ptInitErr   error
	ptListeners []net.Listener
	ptPorts     string
)

func StartTransports(stateDir string) (string, error) {
	ptMu.Lock()
	defer ptMu.Unlock()
	if ptListeners != nil {
		return ptPorts, nil
	}
	ptInitOnce.Do(func() { ptInitErr = transports.Init() })
	if ptInitErr != nil {
		return "", ptInitErr
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return "", err
	}
	ports := make(map[string]int)
	var listeners []net.Listener
	for _, name := range ptMethods {
		t := transports.Get(name)
		if t == nil {
			continue
		}
		factory, err := t.ClientFactory(stateDir)
		if err != nil {
			continue
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			closeListeners(listeners)
			return "", err
		}
		listeners = append(listeners, ln)
		ports[name] = ln.Addr().(*net.TCPAddr).Port
		go serveTransport(factory, ln)
	}
	if ln, err := startConjure(stateDir); err == nil {
		listeners = append(listeners, ln)
		ports["conjure"] = ln.Addr().(*net.TCPAddr).Port
	}
	if len(listeners) == 0 {
		return "", errors.New("no pluggable transport could start")
	}
	out, err := json.Marshal(ports)
	if err != nil {
		closeListeners(listeners)
		return "", err
	}
	ptListeners, ptPorts = listeners, string(out)
	return ptPorts, nil
}

func StopTransports() {
	ptMu.Lock()
	defer ptMu.Unlock()
	closeListeners(ptListeners)
	ptListeners, ptPorts = nil, ""
}

func closeListeners(listeners []net.Listener) {
	for _, ln := range listeners {
		_ = ln.Close()
	}
}

func serveTransport(factory base.ClientFactory, ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return
		}
		go handleTransport(factory, conn)
	}
}

func handleTransport(factory base.ClientFactory, conn net.Conn) {
	defer conn.Close()
	req, err := socks5.Handshake(conn)
	if err != nil {
		return
	}
	args, err := factory.ParseArgs(&req.Args)
	if err != nil {
		_ = req.Reply(socks5.ReplyGeneralFailure)
		return
	}
	dialer := &net.Dialer{Timeout: 30 * time.Second}
	remote, err := factory.Dial("tcp", req.Target, dialer.Dial, args)
	if err != nil {
		_ = req.Reply(socks5.ErrorToReplyCode(err))
		return
	}
	defer remote.Close()
	if err := req.Reply(socks5.ReplySucceeded); err != nil {
		return
	}
	pipe(conn, remote)
}

func pipe(a, b io.ReadWriteCloser) {
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(a, b)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(b, a)
		done <- struct{}{}
	}()
	<-done
	_ = a.Close()
	_ = b.Close()
	<-done
}
