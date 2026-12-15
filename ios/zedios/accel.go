//go:build ios && arm64

package zedios

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"strings"
	_ "unsafe"

	"golang.org/x/sys/unix"
)

//go:linkname aesSupportsAES crypto/internal/fips140/aes.supportsAES
var aesSupportsAES bool

//go:linkname gcmSupportsAESGCM crypto/internal/fips140/aes/gcm.supportsAESGCM
var gcmSupportsAESGCM bool

//go:linkname sha256UseSHA2 crypto/internal/fips140/sha256.useSHA2
var sha256UseSHA2 bool

//go:linkname sha512UseSHA512 crypto/internal/fips140/sha512.useSHA512
var sha512UseSHA512 bool

var accelReport string

func CryptoAcceleration() string { return accelReport }

func sysctlSays(name string) (present, known bool) {
	v, err := unix.SysctlUint32(name)
	if err != nil {
		return false, false
	}
	return v != 0, true
}

func missing(name string) bool {
	present, known := sysctlSays(name)
	return known && !present
}

func init() {
	var repaired, already, rejected []string

	switch {
	case aesSupportsAES:
		already = append(already, "aes")
	case missing("hw.optional.arm.FEAT_AES"):
	default:
		aesSupportsAES = true
		gcmSupportsAESGCM = !missing("hw.optional.arm.FEAT_PMULL")
		if aesGcmSelfTest() {
			repaired = append(repaired, "aes+gcm")
		} else {
			aesSupportsAES, gcmSupportsAESGCM = false, false
			rejected = append(rejected, "aes")
		}
	}

	switch {
	case sha256UseSHA2:
		already = append(already, "sha256")
	case missing("hw.optional.arm.FEAT_SHA256"):
	default:
		sha256UseSHA2 = true
		if sha256.Sum256([]byte("abc")) == [32]byte(mustHex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")) {
			repaired = append(repaired, "sha256")
		} else {
			sha256UseSHA2 = false
			rejected = append(rejected, "sha256")
		}
	}

	legacy, _ := sysctlSays("hw.optional.armv8_2_sha512")
	feat, _ := sysctlSays("hw.optional.arm.FEAT_SHA512")
	switch {
	case sha512UseSHA512:
		already = append(already, "sha512")
	case legacy || feat:
		sha512UseSHA512 = true
		sum := sha512.Sum512([]byte("abc"))
		if bytes.Equal(sum[:], mustHex("ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f")) {
			repaired = append(repaired, "sha512")
		} else {
			sha512UseSHA512 = false
			rejected = append(rejected, "sha512")
		}
	}

	accelReport = "repaired=[" + strings.Join(repaired, " ") + "] already=[" + strings.Join(already, " ") + "] rejected=[" + strings.Join(rejected, " ") + "]"
}

func aesGcmSelfTest() bool {
	key := mustHex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
	nonce := mustHex("cafebabefacedbaddecaf888")
	plain := mustHex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255")
	want := mustHex("522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015adb094dac5d93471bdec1a502270e3cc6c")
	block, err := aes.NewCipher(key)
	if err != nil {
		return false
	}
	g, err := cipher.NewGCM(block)
	if err != nil {
		return false
	}
	sealed := g.Seal(nil, nonce, plain, nil)
	if !bytes.Equal(sealed, want) {
		return false
	}
	back, err := g.Open(nil, nonce, sealed, nil)
	return err == nil && bytes.Equal(back, plain)
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic("zedios: bad test vector: " + err.Error())
	}
	return b
}
