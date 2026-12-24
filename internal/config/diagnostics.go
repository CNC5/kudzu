package config

import (
	"fmt"
	"net"
	"slices"
	"strings"
	"time"
)

// Visibility is the network visibility profile: what fault diagnosis (and the
// liveness probe) may send. Each profile does all the previous one does.
type Visibility string

const (
	// VisibilityPassive sends nothing at all: diagnosis reads only the
	// host's state, router counters and core logs, and the liveness probe
	// and failure localisation's prefix probes are off.
	VisibilityPassive Visibility = "passive"
	// VisibilityInTunnelHeartbeat adds checks through the tunnel, on a fault
	// and on a jittered heartbeat: a chained hop's server through the hop
	// before it, the exit's egress.
	VisibilityInTunnelHeartbeat Visibility = "inTunnelHeartbeat"
	// VisibilityDirectOnFault adds direct checks while a fault is open: the
	// gateway, control hosts, local DNS and hop 0's server.
	VisibilityDirectOnFault Visibility = "directOnFault"
	// VisibilityDirectHeartbeat adds the direct checks to the heartbeat
	// (never the unrelated-SNI handshake to a proxy server).
	VisibilityDirectHeartbeat Visibility = "directHeartbeat"
)

// Visibilities lists the profiles, least visible first.
var Visibilities = []Visibility{VisibilityPassive, VisibilityInTunnelHeartbeat, VisibilityDirectOnFault, VisibilityDirectHeartbeat}

// VisibilityHelp describes each profile in a line, for prompts.
var VisibilityHelp = map[Visibility]string{
	VisibilityPassive:           "send nothing at all: no probe, diagnosis from local state, counters and core logs only",
	VisibilityInTunnelHeartbeat: "the liveness probe and checks through the tunnel only, on faults and on a jittered heartbeat",
	VisibilityDirectOnFault:     "also check the router, the internet and hop 0's server directly, only while a fault is open",
	VisibilityDirectHeartbeat:   "also run those direct checks on the heartbeat, so history shows local and path health",
}

func (v Visibility) rank() int {
	for i, x := range Visibilities {
		if v == x {
			return i
		}
	}
	return 0
}

// Chosen reports whether the profile was set at all.
func (v Visibility) Chosen() bool { return v != "" }

// Probes reports whether the liveness probe and prefix probes may run:
// anything but an explicit passive (unset keeps them, as before profiles).
func (v Visibility) Probes() bool { return v != VisibilityPassive }

// InTunnel reports whether diagnosis may send its own checks through the
// tunnel (on a fault and on the heartbeat).
func (v Visibility) InTunnel() bool { return v.rank() >= 1 }

// DirectOnFault reports whether diagnosis may check outside the tunnel
// while a fault is open.
func (v Visibility) DirectOnFault() bool { return v.rank() >= 2 }

// DirectHeartbeat reports whether the heartbeat checks outside the tunnel
// too.
func (v Visibility) DirectHeartbeat() bool { return v.rank() >= 3 }

// ParseVisibility is the profile named s.
func ParseVisibility(s string) (Visibility, error) {
	for _, v := range Visibilities {
		if strings.EqualFold(s, string(v)) {
			return v, nil
		}
	}
	return "", fmt.Errorf("unknown visibility profile %q (want one of %s)", s, visibilityList())
}

func visibilityList() string {
	var s []string
	for _, v := range Visibilities {
		s = append(s, string(v))
	}
	return strings.Join(s, ", ")
}

// DiagnosticsConfig configures fault diagnosis and its history.
type DiagnosticsConfig struct {
	Visibility Visibility `yaml:"visibility,omitempty"`
	// HoldOnLocalFault keeps every hop on its link while the host's own
	// network is down, instead of failing over through the pools.
	HoldOnLocalFault *bool `yaml:"holdOnLocalFault,omitempty"`
	// ControlHosts are host:port pairs unrelated to any chain, dialled to
	// tell a dead uplink from a dead server.
	ControlHosts []string `yaml:"controlHosts,omitempty"`
	// BenignSNI is the unrelated server name compared with a hop's own;
	// empty picks one of the probe destinations.
	BenignSNI       string        `yaml:"benignSNI,omitempty"`
	HeartbeatMedian time.Duration `yaml:"heartbeatMedian,omitempty"`
	HeartbeatMax    time.Duration `yaml:"heartbeatMax,omitempty"`
	History         HistoryConfig `yaml:"history,omitempty"`
}

// HistoryConfig configures the stats and diagnosis history under
// <dataDir>/history.
type HistoryConfig struct {
	Enabled        *bool         `yaml:"enabled,omitempty"`
	SampleInterval time.Duration `yaml:"sampleInterval,omitempty"`
	Retention      time.Duration `yaml:"retention,omitempty"`
	MaxSizeMB      int           `yaml:"maxSizeMB,omitempty"`
}

// IsEnabled reports whether history is kept (the default).
func (h HistoryConfig) IsEnabled() bool { return h.Enabled == nil || *h.Enabled }

// Hold reports whether failover holds on a local fault (the default).
func (d DiagnosticsConfig) Hold() bool { return d.HoldOnLocalFault == nil || *d.HoldOnLocalFault }

func (d *DiagnosticsConfig) defaults() {
	if len(d.ControlHosts) == 0 {
		d.ControlHosts = []string{"1.1.1.1:443", "9.9.9.9:443"}
	}
	if d.HeartbeatMedian == 0 {
		d.HeartbeatMedian = 10 * time.Minute
	}
	if d.HeartbeatMax == 0 {
		d.HeartbeatMax = time.Hour
	}
	h := &d.History
	if h.SampleInterval == 0 {
		h.SampleInterval = 10 * time.Second
	}
	if h.Retention == 0 {
		h.Retention = 30 * 24 * time.Hour
	}
	if h.MaxSizeMB == 0 {
		h.MaxSizeMB = 64
	}
}

func (d DiagnosticsConfig) validate() error {
	if d.Visibility != "" && !slices.Contains(Visibilities, d.Visibility) {
		if v, err := ParseVisibility(string(d.Visibility)); err == nil {
			return fmt.Errorf("visibility: %q is spelled %q", d.Visibility, v)
		}
		return fmt.Errorf("visibility: unknown profile %q (want one of %s)", d.Visibility, visibilityList())
	}
	for _, h := range d.ControlHosts {
		if host, port, err := net.SplitHostPort(h); err != nil || host == "" || port == "" {
			return fmt.Errorf("controlHosts: %q is not host:port", h)
		}
	}
	if d.BenignSNI != "" && (strings.ContainsAny(d.BenignSNI, " /:") || net.ParseIP(d.BenignSNI) != nil) {
		return fmt.Errorf("benignSNI: %q is not a host name", d.BenignSNI)
	}
	if d.HeartbeatMedian <= 0 || d.HeartbeatMax < d.HeartbeatMedian {
		return fmt.Errorf("require 0 < heartbeatMedian (%s) <= heartbeatMax (%s)", d.HeartbeatMedian, d.HeartbeatMax)
	}
	h := d.History
	if h.SampleInterval < time.Second {
		return fmt.Errorf("history.sampleInterval must be at least 1s")
	}
	if h.Retention < time.Hour {
		return fmt.Errorf("history.retention must be at least 1h")
	}
	if h.MaxSizeMB < 1 {
		return fmt.Errorf("history.maxSizeMB must be at least 1")
	}
	return nil
}
