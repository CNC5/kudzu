package trusttunnel

import (
	"strings"
	"testing"

	"kudzu/internal/link"
)

func ttLink() *link.ProxyLink {
	return &link.ProxyLink{
		Protocol: "tt",
		User:     "alice",
		Host:     "2001:db8::1",
		Port:     443,
		TT: &link.TrustTunnelParams{
			Hostname:         "vpn.example.com",
			Password:         "p\"a\\ss\nword\x01",
			UpstreamProtocol: "http3",
			HasIPv6:          true,
			DNSUpstreams:     []string{"tls://1.1.1.1"},
		},
	}
}

func TestRenderConfig(t *testing.T) {
	out, err := RenderConfig(ttLink(), "127.0.0.1:40000", "info")
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	for _, want := range []string{
		`loglevel = "info"`,
		`vpn_mode = "general"`,
		`killswitch_enabled = true`,
		"\n[endpoint]\n",
		`hostname = "vpn.example.com"`,
		`addresses = ["[2001:db8::1]:443"]`,
		`username = "alice"`,
		`password = "p\"a\\ss\nword\u0001"`,
		`upstream_protocol = "http3"`,
		`dns_upstreams = ["tls://1.1.1.1"]`,
		`skip_verification = false`,
		"\n[listener.socks]\n",
		`address = "127.0.0.1:40000"`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("config missing %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "custom_sni") {
		t.Error("custom_sni should be omitted when unset")
	}
	if strings.Contains(s, "[listener.tun]") {
		t.Error("only the socks listener may be configured")
	}
}

func TestRenderConfigDefaults(t *testing.T) {
	l := ttLink()
	l.TT.UpstreamProtocol = ""
	l.TT.CustomSNI = "cdn.example.net"
	out, err := RenderConfig(l, "127.0.0.1:1", "")
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	for _, want := range []string{`upstream_protocol = "http2"`, `loglevel = "warn"`, `custom_sni = "cdn.example.net"`} {
		if !strings.Contains(s, want) {
			t.Errorf("config missing %q:\n%s", want, s)
		}
	}
	if _, err := RenderConfig(&link.ProxyLink{Protocol: "vless"}, "127.0.0.1:1", ""); err == nil {
		t.Error("non-tt link: expected error")
	}
}

func TestManagerPort(t *testing.T) {
	m := NewManager(func() (string, error) { return "/nonexistent", nil }, "info")
	defer m.Stop()
	l := ttLink()
	p1, ok := m.Port(l)
	if !ok || p1 == 0 {
		t.Fatalf("expected a port for a tt link, got %d %v", p1, ok)
	}
	if p2, _ := m.Port(ttLink()); p2 != p1 {
		t.Errorf("port should be stable per link: %d vs %d", p1, p2)
	}
	if _, ok := m.Port(&link.ProxyLink{Protocol: "vless"}); ok {
		t.Error("non-tt link should have no port")
	}
	// Activating nothing is a no-op and must not need the binary.
	if err := m.Activate(t.Context(), nil, 0); err != nil {
		t.Errorf("Activate(nil): %v", err)
	}
}
