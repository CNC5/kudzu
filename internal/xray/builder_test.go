package xray

import (
	"encoding/json"
	"kudzu/internal/config"
	"testing"

	"kudzu/internal/link"
)

func testLinks() []*link.ProxyLink {
	return []*link.ProxyLink{
		{Protocol: "vless", User: "uuid", Host: "a.example.com", Port: 443},
		{Protocol: "tt", User: "alice", Host: "1.2.3.4", Port: 443, TT: &link.TrustTunnelParams{Hostname: "vpn", Password: "p"}},
		{Protocol: "bogus", Host: "skip.example.com", Port: 1},
		{Protocol: "trojan", User: "pw", Host: "b.example.com", Port: 8443},
	}
}

func ttPorts(l *link.ProxyLink) (int, bool) {
	if l.Protocol == "tt" {
		return 40001, true
	}
	return 0, false
}

func TestBuildTrustTunnelOutbound(t *testing.T) {
	cfg, valid, err := Build(testLinks(), testListeners(), 9000, 0, "info", 1, ttPorts)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	// The unsupported link is skipped; the rest keep their proxy-N order.
	wantProtos := []string{"vless", "tt", "trojan"}
	if len(valid) != len(wantProtos) {
		t.Fatalf("valid = %d links, want %d", len(valid), len(wantProtos))
	}
	for i, p := range wantProtos {
		if valid[i].Protocol != p {
			t.Errorf("valid[%d] = %s, want %s", i, valid[i].Protocol, p)
		}
	}

	byTag := map[string]OutboundConfig{}
	for _, ob := range cfg.Outbounds {
		byTag[ob.Tag] = ob
	}
	tt, ok := byTag["proxy-1"]
	if !ok || tt.Protocol != "socks" || tt.StreamSettings != nil {
		t.Fatalf("proxy-1 should be a bare socks outbound, got %+v", tt)
	}
	var settings socksOutboundSettings
	if err := json.Unmarshal(tt.Settings, &settings); err != nil {
		t.Fatal(err)
	}
	if len(settings.Servers) != 1 || settings.Servers[0].Address != "127.0.0.1" || settings.Servers[0].Port != 40001 {
		t.Errorf("proxy-1 servers = %+v, want 127.0.0.1:40001", settings.Servers)
	}

	last := cfg.Routing.Rules[len(cfg.Routing.Rules)-1]
	if last.OutboundTag != "proxy-1" {
		t.Errorf("catch-all routes to %q, want proxy-1", last.OutboundTag)
	}
}

func TestBuildSkipsTrustTunnelWithoutResolver(t *testing.T) {
	_, valid, err := Build(testLinks(), testListeners(), 9000, 0, "info", 0, nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	for _, l := range valid {
		if l.Protocol == "tt" {
			t.Error("tt link should be skipped without a local port resolver")
		}
	}
	if len(valid) != 2 {
		t.Errorf("valid = %d links, want 2", len(valid))
	}
}

func TestBuildTest(t *testing.T) {
	l := testLinks()[1]
	cfg, err := BuildTest(l, 50000, ttPorts, "")
	if err != nil {
		t.Fatalf("BuildTest: %v", err)
	}
	if cfg.Stats != nil || cfg.API != nil || cfg.Policy != nil {
		t.Error("test config must not enable stats/api/policy")
	}
	if cfg.Log.Loglevel != "warning" {
		t.Errorf("loglevel = %q, want warning", cfg.Log.Loglevel)
	}
	if len(cfg.Inbounds) != 1 || cfg.Inbounds[0].Listen != "127.0.0.1" || cfg.Inbounds[0].Port != 50000 || cfg.Inbounds[0].Protocol != "http" {
		t.Errorf("inbounds = %+v, want one loopback http inbound on 50000", cfg.Inbounds)
	}
	if len(cfg.Routing.Rules) != 1 || cfg.Routing.Rules[0].OutboundTag != "proxy-0" || cfg.Outbounds[0].Tag != "proxy-0" {
		t.Errorf("routing should send everything to proxy-0: %+v", cfg.Routing.Rules)
	}

	if _, err := BuildTest(l, 50000, nil, ""); err == nil {
		t.Error("tt link without resolver: expected error")
	}
}

func testListeners() config.ListenersConfig {
	return config.ListenersConfig{
		HTTP:  &config.ListenerConfig{Listen: "127.0.0.1:8080"},
		SOCKS: &config.ListenerConfig{Listen: "127.0.0.1:1080"},
	}
}

func TestBuildOmitsDisabledListeners(t *testing.T) {
	off := false
	cfg, _, err := Build(testLinks(), config.ListenersConfig{
		HTTP:  &config.ListenerConfig{Enabled: &off, Listen: "127.0.0.1:8080"},
		SOCKS: &config.ListenerConfig{Listen: "127.0.0.1:1080"},
	}, 9000, 0, "info", 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, ib := range cfg.Inbounds {
		if ib.Tag == "http-in" || ib.Tag == TunInboundTag {
			t.Errorf("unexpected inbound %q", ib.Tag)
		}
	}
	if len(cfg.Inbounds) != 2 { // socks-in + stats api
		t.Errorf("got %d inbounds, want 2", len(cfg.Inbounds))
	}
}
