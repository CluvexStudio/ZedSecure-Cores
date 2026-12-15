package zedios

import (
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/refraction-networking/conjure/pkg/client/assets"
	"github.com/refraction-networking/gotapdance/tapdance"
	"gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/conjure/client/conjure"
	pt "gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/goptlib"
)

const conjureRetry = 10 * time.Second

var (
	conjureOnce sync.Once
	conjureErr  error
)

func startConjure(stateDir string) (net.Listener, error) {
	conjureOnce.Do(func() {
		dir := filepath.Join(stateDir, "conjure")
		if conjureErr = os.MkdirAll(dir, 0o700); conjureErr != nil {
			return
		}
		_, conjureErr = assets.AssetsSetDir(dir)
		tapdance.SetLoggerOutput(io.Discard)
	})
	if conjureErr != nil {
		return nil, conjureErr
	}
	ln, err := pt.ListenSocks("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	go serveConjure(ln)
	return ln, nil
}

func serveConjure(ln *pt.SocksListener) {
	for {
		conn, err := ln.AcceptSocks()
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return
		}
		go handleConjure(conn)
	}
}

func conjureConfig(args pt.Args) *conjure.ConjureConfig {
	config := &conjure.ConjureConfig{
		Registrar: "bdapi",
		Transport: "min",
		STUNAddr:  "stun.antisip.com:3478",
	}
	if v, ok := args.Get("registrar"); ok {
		config.Registrar = v
	}
	if v, ok := args.Get("ampcache"); ok {
		config.AMPCacheURL = v
	}
	if v, ok := args.Get("url"); ok {
		config.RegisterURL = v
	}
	if v, ok := args.Get("fronts"); ok {
		if v != "" {
			config.Fronts = strings.Split(strings.TrimSpace(v), ",")
		}
	} else if v, ok := args.Get("front"); ok {
		config.Fronts = strings.Split(strings.TrimSpace(v), ",")
	}
	if v, ok := args.Get("utls-nosni"); ok {
		switch strings.ToLower(v) {
		case "true", "yes":
			config.UTLSRemoveSNI = true
		}
	}
	if v, ok := args.Get("utls-imitate"); ok {
		config.UTLSClientID = v
	}
	if v, ok := args.Get("transport"); ok {
		config.Transport = v
	}
	if v, ok := args.Get("stun"); ok {
		config.STUNAddr = v
	}
	return config
}

func handleConjure(conn *pt.SocksConn) {
	defer conn.Close()
	config := conjureConfig(conn.Req.Args)
	bridge, err := net.ResolveTCPAddr("tcp", conn.Req.Target)
	if err != nil {
		_ = conn.Reject()
		return
	}
	config.BridgeAddress = conn.Req.Target
	if err := conn.Grant(bridge); err != nil {
		return
	}
	buffered := conjure.NewBufferedConn()
	reset := make(chan struct{})
	success := make(chan struct{})
	shutdown := make(chan struct{})
	defer close(shutdown)
	go func() {
		for {
			if phantom, err := conjure.Register(config); err == nil {
				_ = buffered.SetConn(reset, success, phantom)
			}
			select {
			case <-time.After(conjureRetry):
			case <-reset:
			case <-success:
				return
			case <-shutdown:
				return
			}
		}
	}()
	pipe(conn, buffered)
}
