package proxy

import (
	"context"
	"net"
	"testing"

	"github.com/hygkui/v5vpn-rea-client/internal/protocol"
)

func TestParsePortsRange(t *testing.T) {
	got := parsePorts("1-65535")
	if len(got) != 1 || got[0] != [2]int{1, 65535} {
		t.Fatalf("range: %#v", got)
	}
	got = parsePorts("443;8080")
	if len(got) != 2 || got[0] != [2]int{443, 443} || got[1] != [2]int{8080, 8080} {
		t.Fatalf("list: %#v", got)
	}
}

func TestParseIPv4Range(t *testing.T) {
	start, end, ok := parseIPv4Range("10.1.2.3-10.1.2.9")
	if !ok || start != ipv4Num(net.ParseIP("10.1.2.3")) || end != ipv4Num(net.ParseIP("10.1.2.9")) {
		t.Fatalf("range parse %v %v %v", start, end, ok)
	}
	start, end, ok = parseIPv4Range("10.1.2.3/32")
	if !ok || start != end {
		t.Fatalf("cidr /32 %v %v %v", start, end, ok)
	}
}

func TestLookupMostSpecific(t *testing.T) {
	pm := NewProxyManager("127.0.0.1", 1, "sid", nil)
	pm.Rules = []routeRule{
		{name: "wide", mapID: "wide", start: ipv4Num(net.ParseIP("10.0.0.0")), end: ipv4Num(net.ParseIP("10.255.255.255")), ports: parsePorts("1-65535")},
		{name: "host", mapID: "host", start: ipv4Num(net.ParseIP("10.1.2.3")), end: ipv4Num(net.ParseIP("10.1.2.3")), ports: parsePorts("443")},
	}
	ip, id, ok := pm.lookup("10.1.2.3", 443)
	if !ok || ip != "10.1.2.3" || id != "host" {
		t.Fatalf("specific match: %s %s %v", ip, id, ok)
	}
	ip, id, ok = pm.lookup("10.1.2.3", 80)
	if !ok || id != "wide" {
		t.Fatalf("wide port match: %s %s %v", ip, id, ok)
	}
	ip, id, ok = pm.lookup("10.9.9.9", 22)
	if !ok || id != "wide" || ip != "10.9.9.9" {
		t.Fatalf("wide match: %s %s %v", ip, id, ok)
	}
	if _, _, ok = pm.lookup("1.2.3.4", 443); ok {
		t.Fatal("unauthorized address matched")
	}
}

func TestCompileWidePortResource(t *testing.T) {
	rules := compileRules([]protocol.TCPUDPResource{{
		Name:      "host",
		MapID:     "abc",
		Port:      "1-65535",
		IPConfigs: []protocol.TCPUDPIp{{Addr: "10.1.2.3-10.1.2.3"}},
	}})
	if len(rules) != 1 || rules[0].mapID != "abc" || rules[0].ports[0] != [2]int{1, 65535} {
		t.Fatalf("%#v", rules)
	}
}

func TestSetNCRoutesAndLookup(t *testing.T) {
	pm := NewProxyManager("127.0.0.1", 1, "sid", nil)
	called := false
	dial := func(context.Context, string, string) (net.Conn, error) {
		called = true
		return nil, nil
	}
	n := pm.SetNCRoutes([]string{"192.168.0.0/23", "192.168.0.127/32"}, dial)
	if n != 2 {
		t.Fatalf("SetNCRoutes = %d, want 2", n)
	}
	ip, _, fn, ok := pm.lookupRoute("192.168.1.236", 22)
	if !ok || ip != "192.168.1.236" || fn == nil {
		t.Fatalf("NC route lookup failed: ip=%q fn=%v ok=%v", ip, fn != nil, ok)
	}
	_, _ = fn(context.Background(), "tcp", "192.168.1.236:22")
	if !called {
		t.Fatal("expected custom NC dialer to be returned")
	}
	if _, _, _, ok := pm.lookupRoute("8.8.8.8", 443); ok {
		t.Fatal("non-NC address should be rejected")
	}
	pm.ClearNCRoutes()
	if _, _, _, ok := pm.lookupRoute("192.168.1.236", 22); ok {
		t.Fatal("NC route should be cleared")
	}
}

func TestDialTargetDirectFallbackAndLoopGuard(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			_ = c.Close()
		}
	}()

	pm := NewProxyManager("127.0.0.1", 1, "sid", nil)
	pm.SOCKSAddr = "127.0.0.1:2080"
	pm.HTTPAddr = "127.0.0.1:2081"

	// Non-VPN target falls back to direct TCP dial.
	port := ln.Addr().(*net.TCPAddr).Port
	conn, err := pm.dialTarget(context.Background(), "127.0.0.1", port)
	if err != nil {
		t.Fatalf("expected direct fallback to succeed: %v", err)
	}
	_ = conn.Close()

	// Self-proxy port must be rejected to prevent loops.
	if _, err := pm.dialTarget(context.Background(), "127.0.0.1", 2080); err == nil {
		t.Fatal("expected self-proxy loop to be rejected")
	}
}
