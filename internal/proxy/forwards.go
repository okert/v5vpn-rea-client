package proxy

import (
	"context"
	"fmt"
	"net"
	"time"
)

// PortForwardRule defines a user-configured local TCP port forward that
// listens on 127.0.0.1:<LocalPort> and forwards connections to
// <RemoteHost>:<RemotePort> through the VPN tunnel (IPsec NC or SSL-VPN).
type PortForwardRule struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	LocalPort  int    `json:"localPort"`
	RemoteHost string `json:"remoteHost"`
	RemotePort int    `json:"remotePort"`
	Enabled    bool   `json:"enabled"`
}

// PortForwardStatus is the runtime state returned to the UI.
type PortForwardStatus struct {
	PortForwardRule
	ListenAddr string `json:"listenAddr"`
	Status     string `json:"status"` // "Listening", "Stopped", "Error"
	Error      string `json:"error,omitempty"`
}

type activeForward struct {
	rule   PortForwardRule
	ln     net.Listener
	status string
	errMsg string
}

// ApplyPortForwards replaces all active user-configured TCP port forwards.
func (pm *ProxyManager) ApplyPortForwards(rules []PortForwardRule) []PortForwardStatus {
	pm.mu.Lock()
	old := pm.forwards
	pm.forwards = make(map[string]*activeForward)
	isClosed := pm.closed
	pm.mu.Unlock()

	for _, af := range old {
		if af.ln != nil {
			_ = af.ln.Close()
		}
	}

	if isClosed {
		return pm.PortForwardStatuses(rules)
	}

	next := make(map[string]*activeForward, len(rules))
	for _, r := range rules {
		af := &activeForward{rule: r, status: "Stopped"}
		if r.Enabled {
			addr := fmt.Sprintf("127.0.0.1:%d", r.LocalPort)
			ln, err := net.Listen("tcp", addr)
			if err != nil {
				af.status = "Error"
				af.errMsg = err.Error()
				pm.Logger("WARN", "Port forward %s (%s -> %s:%d) failed: %v", r.Name, addr, r.RemoteHost, r.RemotePort, err)
			} else {
				af.ln = ln
				af.status = "Listening"
				pm.Logger("SUCCESS", "Port forward active: %s -> %s:%d (%s)", addr, r.RemoteHost, r.RemotePort, r.Name)
				go pm.acceptForward(ln, r)
			}
		}
		next[r.ID] = af
	}

	pm.mu.Lock()
	if pm.closed {
		pm.mu.Unlock()
		for _, af := range next {
			if af.ln != nil {
				_ = af.ln.Close()
			}
		}
		return pm.PortForwardStatuses(rules)
	}
	pm.forwards = next
	pm.mu.Unlock()

	return pm.PortForwardStatuses(rules)
}

// PortForwardStatuses combines persisted rules with live listener status.
func (pm *ProxyManager) PortForwardStatuses(rules []PortForwardRule) []PortForwardStatus {
	pm.mu.Lock()
	defer pm.mu.Unlock()

	out := make([]PortForwardStatus, 0, len(rules))
	for _, r := range rules {
		st := PortForwardStatus{
			PortForwardRule: r,
			ListenAddr:      fmt.Sprintf("127.0.0.1:%d", r.LocalPort),
			Status:          "Stopped",
		}
		if af, ok := pm.forwards[r.ID]; ok {
			st.Status = af.status
			st.Error = af.errMsg
		}
		out = append(out, st)
	}
	return out
}

func (pm *ProxyManager) acceptForward(ln net.Listener, rule PortForwardRule) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			remote, err := pm.dialTarget(ctx, rule.RemoteHost, rule.RemotePort)
			cancel()
			if err != nil {
				pm.Logger("ERROR", "Port forward %d -> %s:%d dial failed: %v", rule.LocalPort, rule.RemoteHost, rule.RemotePort, err)
				return
			}
			defer remote.Close()
			pipe(c, remote)
		}(conn)
	}
}
