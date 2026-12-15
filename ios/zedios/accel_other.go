//go:build !(ios && arm64)

package zedios

func CryptoAcceleration() string { return "not applicable on this architecture" }
