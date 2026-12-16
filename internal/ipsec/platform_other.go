//go:build !linux && !windows

package ipsec

// PlatformName reports the NC data-plane backend used on macOS and other
// non-Windows/Linux platforms: pure-Go userspace IKEv1/ESP + netstack exposed
// through the local SOCKS5/HTTP proxy (no root, no utun, no system route edits).
func PlatformName() string { return "userspace" }

func NewPlatformBackend(_ string, peer string) TunnelBackend {
	return NewUserspaceBackend(peer, nil)
}
