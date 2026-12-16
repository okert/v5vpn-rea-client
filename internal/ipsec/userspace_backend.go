package ipsec

import (
	"context"
	"fmt"
	"net"
	"sync"
)

// UserspaceBackend implements TunnelBackend using the pure-Go IKEv1 + ESP +
// gVisor netstack engine. It requires no root privileges, creates no virtual
// network interface, and leaves system routes/DNS/proxies untouched. Traffic
// enters the tunnel via DialContext (wired into the local SOCKS5/HTTP proxy).
type UserspaceBackend struct {
	peer string
	log  func(level, format string, args ...any)
	mu   sync.Mutex
	tun  *UserspaceTunnel
}

// NewUserspaceBackend creates a zero-privilege userspace IPsec backend.
func NewUserspaceBackend(peer string, logger func(string, string, ...any)) *UserspaceBackend {
	return &UserspaceBackend{
		peer: peer,
		log:  logger,
	}
}

func (b *UserspaceBackend) Platform() string { return "userspace" }

func (b *UserspaceBackend) Probe(context.Context) error { return nil }

func (b *UserspaceBackend) Start(ctx context.Context, cfg Config) (StartResult, error) {
	if cfg.PeerAddress == "" && b.peer != "" {
		cfg.PeerAddress = b.peer
	}
	tun, err := StartUserspace(ctx, cfg, b.log)
	if err != nil {
		return StartResult{}, err
	}
	b.mu.Lock()
	old := b.tun
	b.tun = tun
	b.mu.Unlock()
	if old != nil {
		_ = old.Close()
	}
	return StartResult{Gateway: cfg.VirtualIP}, nil
}

func (b *UserspaceBackend) Status(context.Context) (TunnelStatus, error) {
	b.mu.Lock()
	active := b.tun != nil
	b.mu.Unlock()
	return TunnelStatus{
		Installed: active,
	}, nil
}

func (b *UserspaceBackend) Stop(context.Context, Config) error {
	b.mu.Lock()
	tun := b.tun
	b.tun = nil
	b.mu.Unlock()
	if tun != nil {
		return tun.Close()
	}
	return nil
}

// DialContext opens a TCP connection through the active userspace IPsec tunnel.
func (b *UserspaceBackend) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	b.mu.Lock()
	tun := b.tun
	b.mu.Unlock()
	if tun == nil {
		return nil, fmt.Errorf("userspace IPsec tunnel is not running")
	}
	return tun.DialContext(ctx, network, addr)
}
