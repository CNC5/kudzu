package config

import (
	"strings"
	"testing"
	"time"
)

func TestDiagnosticsDefaults(t *testing.T) {
	c, err := Parse([]byte(manifest("  links: [x]\n")))
	if err != nil {
		t.Fatal(err)
	}
	c.Defaults()
	d := c.Diagnostics
	if d.Visibility.Chosen() || !d.Visibility.Probes() || d.Visibility.InTunnel() || !d.Hold() {
		t.Errorf("unset profile: %+v", d)
	}
	if len(d.ControlHosts) != 2 || d.HeartbeatMedian != 10*time.Minute || !d.History.IsEnabled() ||
		d.History.SampleInterval != 10*time.Second || d.History.MaxSizeMB != 64 {
		t.Errorf("defaults: %+v", d)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

// Each profile allows what the one before it does, and more.
func TestVisibilityLadder(t *testing.T) {
	for _, tc := range []struct {
		v                              Visibility
		probes, inTunnel, direct, beat bool
	}{
		{VisibilityPassive, false, false, false, false},
		{VisibilityInTunnelHeartbeat, true, true, false, false},
		{VisibilityDirectOnFault, true, true, true, false},
		{VisibilityDirectHeartbeat, true, true, true, true},
	} {
		v := tc.v
		if v.Probes() != tc.probes || v.InTunnel() != tc.inTunnel || v.DirectOnFault() != tc.direct || v.DirectHeartbeat() != tc.beat {
			t.Errorf("%s: probes %v, in-tunnel %v, direct %v, heartbeat %v", v, v.Probes(), v.InTunnel(), v.DirectOnFault(), v.DirectHeartbeat())
		}
	}
}

func TestDiagnosticsValidate(t *testing.T) {
	for spec, want := range map[string]string{
		"visibility: directOnFault":       "",
		"visibility: loud":                "unknown profile",
		"visibility: DirectOnFault":       `is spelled "directOnFault"`,
		"controlHosts: [1.1.1.1]":         "not host:port",
		"benignSNI: 203.0.113.1":          "not a host name",
		"heartbeatMedian: 2h":             "heartbeatMedian",
		"history: {sampleInterval: 10ms}": "sampleInterval",
		"history: {retention: 1m}":        "retention",
	} {
		c, err := Parse([]byte(manifest("  links: [x]\n  diagnostics: {" + spec + "}\n")))
		if err != nil {
			t.Fatalf("%s: %v", spec, err)
		}
		c.Defaults()
		err = c.Validate()
		switch {
		case want == "" && err != nil:
			t.Errorf("%s: %v", spec, err)
		case want != "" && (err == nil || !strings.Contains(err.Error(), want)):
			t.Errorf("%s: %v, want %q", spec, err, want)
		}
	}
}
