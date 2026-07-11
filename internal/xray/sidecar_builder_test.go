package xray

import (
	"encoding/json"
	"testing"
)

func TestBuildSidecarOutboundsAreMarked(t *testing.T) {
	cfg, err := BuildSidecar(10800, "172.17.0.1:1080", 0x1d, SidecarRouting{}, "")
	if err != nil {
		t.Fatalf("BuildSidecar: %v", err)
	}

	byTag := map[string]OutboundConfig{}
	for _, ob := range cfg.Outbounds {
		byTag[ob.Tag] = ob
	}

	// Both dialing outbounds must carry the fwmark so policy routing can divert
	// the sidecar's own egress around the TUN. The blackhole must not.
	for _, tag := range []string{sidecarProxyTag, sidecarDirectTag} {
		ob, ok := byTag[tag]
		if !ok {
			t.Fatalf("missing outbound %q", tag)
		}
		if ob.StreamSettings == nil || ob.StreamSettings.Sockopt == nil || ob.StreamSettings.Sockopt.Mark != 0x1d {
			t.Errorf("outbound %q: want sockopt.mark=0x1d, got %+v", tag, ob.StreamSettings)
		}
	}
	if blk, ok := byTag[sidecarBlockTag]; !ok {
		t.Errorf("missing blackhole outbound")
	} else if blk.StreamSettings != nil {
		t.Errorf("blackhole should not carry stream settings, got %+v", blk.StreamSettings)
	}

	// proxy-host must dial the host socks address.
	var settings socksOutboundSettings
	if err := json.Unmarshal(byTag[sidecarProxyTag].Settings, &settings); err != nil {
		t.Fatalf("unmarshal proxy-host settings: %v", err)
	}
	if len(settings.Servers) != 1 || settings.Servers[0].Address != "172.17.0.1" || settings.Servers[0].Port != 1080 {
		t.Errorf("proxy-host servers = %+v, want 172.17.0.1:1080", settings.Servers)
	}
}

func TestBuildSidecarRuleOrderAndDefault(t *testing.T) {
	r := SidecarRouting{
		ProxyDomains:  []string{"netflix.com"},
		DirectDomains: []string{"internal.corp"},
		ProxyCIDRs:    []string{"104.16.0.0/12"},
		DirectCIDRs:   []string{"10.0.0.0/8"},
		Default:       "direct",
	}
	cfg, err := BuildSidecar(10800, "172.17.0.1:1080", 0x1d, r, "")
	if err != nil {
		t.Fatalf("BuildSidecar: %v", err)
	}

	rules := cfg.Routing.Rules
	if len(rules) != 5 {
		t.Fatalf("want 5 rules, got %d: %+v", len(rules), rules)
	}

	want := []struct {
		domain0 string
		ip0     string
		out     string
	}{
		{domain0: "netflix.com", out: sidecarProxyTag},
		{domain0: "internal.corp", out: sidecarDirectTag},
		{ip0: "104.16.0.0/12", out: sidecarProxyTag},
		{ip0: "10.0.0.0/8", out: sidecarDirectTag},
		{out: sidecarDirectTag}, // default action = direct
	}
	for i, w := range want {
		got := rules[i]
		if got.OutboundTag != w.out {
			t.Errorf("rule %d: outbound = %q, want %q", i, got.OutboundTag, w.out)
		}
		if w.domain0 != "" && (len(got.Domain) == 0 || got.Domain[0] != w.domain0) {
			t.Errorf("rule %d: domain = %v, want first %q", i, got.Domain, w.domain0)
		}
		if w.ip0 != "" && (len(got.IP) == 0 || got.IP[0] != w.ip0) {
			t.Errorf("rule %d: ip = %v, want first %q", i, got.IP, w.ip0)
		}
	}
	// Last rule is the catch-all.
	if last := rules[4]; last.Network != "tcp,udp" {
		t.Errorf("default rule network = %q, want tcp,udp", last.Network)
	}
}

func TestBuildSidecarDefaultActionFallback(t *testing.T) {
	// Empty Default must fall back to proxy (preserves all-through behavior).
	cfg, err := BuildSidecar(10800, "172.17.0.1:1080", 0x1d, SidecarRouting{}, "")
	if err != nil {
		t.Fatalf("BuildSidecar: %v", err)
	}
	rules := cfg.Routing.Rules
	if len(rules) != 1 {
		t.Fatalf("no-policy config should have only the default rule, got %d", len(rules))
	}
	if rules[0].OutboundTag != sidecarProxyTag {
		t.Errorf("default action = %q, want %q", rules[0].OutboundTag, sidecarProxyTag)
	}
}
