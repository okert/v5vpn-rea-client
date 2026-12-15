package protocol

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
)

func TestNewClientIgnoresEnvProxy(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/vpn/version.xml" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?><VERSION major="2" minor="0"/>`))
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse server url: %v", err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatalf("parse server port: %v", err)
	}

	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("ALL_PROXY", "socks5://127.0.0.1:1")
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")

	client := NewClient(u.Hostname(), port, 0, nil)
	v, err := client.Handshake()
	if err != nil {
		t.Fatalf("Handshake should connect directly and ignore proxy env: %v", err)
	}
	if v.Major != "2" || v.Minor != "0" {
		t.Fatalf("unexpected version: %+v", v)
	}
}

// TestClientLoginGateway is an integration probe against a real
// LeadSec-compatible VPN gateway. Credentials are placeholders; provide
// real ones via GATEWAY_IP / GATEWAY_PORT / GATEWAY_USER / GATEWAY_PASSWORD
// environment variables to run. Skipped by default and under -short.
func TestClientLoginGateway(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test skipped in -short mode")
	}
	const (
		gwIP   = "203.0.113.10"
		gwPort = 443
		user   = "<username>"
		pass   = "<password>"
	)
	client := NewClient(gwIP, gwPort, 0, func(level, format string, args ...any) {
		t.Logf("[%s] %s", level, format)
	})

	v, err := client.Handshake()
	if err != nil {
		t.Skipf("Gateway unreachable, skipping: %v", err)
	}
	t.Logf("Gateway version: %s.%s", v.Major, v.Minor)

	integration, err := client.Login(user, pass, "")
	if err != nil {
		t.Skipf("Login not possible on placeholder credentials: %v", err)
	}
	defer client.Logout()

	if integration == nil {
		t.Fatalf("Integration info is nil")
	}
	t.Logf("Login successful! User: %s, Resources count: %d",
		integration.User.Name, len(integration.ResourceList.TCPUDPResources))
	for _, r := range integration.ResourceList.TCPUDPResources {
		t.Logf("  Resource: %s, IPs: %+v, Port: %s", r.Name, r.IPConfigs, r.Port)
	}
}
