package config

import (
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"gopkg.in/yaml.v3"
	"kudzu/internal/filter"
)

type Config struct {
	XrayBinary           string               `yaml:"xray_binary"`
	XrayVersion          string               `yaml:"xray_version"`
	XraySHA256           string               `yaml:"xray_sha256,omitempty"`
	TrustTunnelBinary    string               `yaml:"trusttunnel_binary,omitempty"`
	TrustTunnelVersion   string               `yaml:"trusttunnel_version,omitempty"`
	TrustTunnelSHA256    string               `yaml:"trusttunnel_sha256,omitempty"`
	Listen               ListenConfig         `yaml:"listen"`
	TUN                  TUNConfig            `yaml:"tun"`
	Subscriptions        []SubscriptionConfig `yaml:"subscriptions"`
	Links                []string             `yaml:"links,omitempty"`
	RefreshInterval      time.Duration        `yaml:"refresh_interval"`
	CacheFile            string               `yaml:"cache_file"`
	StallDetectionWindow int                  `yaml:"stall_detection_window"`
	LogLevel             string               `yaml:"log_level"`
	DataDir              string               `yaml:"data_dir"`
	ControlSocket        string               `yaml:"control_socket,omitempty"`
	Probe                ProbeConfig          `yaml:"probe"`
}

type TUNConfig struct {
	Enabled bool   `yaml:"enabled"`
	Name    string `yaml:"name"`
	Address string `yaml:"address"`
	MTU     int    `yaml:"mtu"`
	Bridge  string `yaml:"bridge"`
}

// ProbeConfig configures the active liveness probe. The probe drives synthetic
// traffic through the active proxy shaped like real web browsing: bursts of a few
// requests (fast intra-page frequency) separated by long, heavy-tailed think-time
// gaps (slow inter-page frequency). It stays silent while real user traffic flows
// and triggers failover after FailureThreshold consecutive failed requests.
type ProbeConfig struct {
	Enabled          *bool         `yaml:"enabled"`
	ThinkMedian      time.Duration `yaml:"think_median"`
	ThinkMax         time.Duration `yaml:"think_max"`
	BurstMin         int           `yaml:"burst_min"`
	BurstMax         int           `yaml:"burst_max"`
	IntraMean        time.Duration `yaml:"intra_mean"`
	IdleGrace        time.Duration `yaml:"idle_grace"`
	Timeout          time.Duration `yaml:"timeout"`
	FailureThreshold int           `yaml:"failure_threshold"`
	Destinations     []string      `yaml:"destinations,omitempty"`
}

// IsEnabled reports whether the probe should run, defaulting to true when the
// user leaves `enabled` unset.
func (p ProbeConfig) IsEnabled() bool { return p.Enabled == nil || *p.Enabled }

type ListenConfig struct {
	HTTP   string `yaml:"http"`
	SOCKS5 string `yaml:"socks5"`
}

type SubscriptionConfig struct {
	URL       string            `yaml:"url"`
	Name      string            `yaml:"name"`
	UserAgent string            `yaml:"user_agent"`
	Headers   map[string]string `yaml:"headers,omitempty"`
	Filter    *filter.Filter    `yaml:"filter,omitempty"`
}

func (c *Config) Defaults() {
	if c.XrayBinary == "" {
		c.XrayBinary = "./xray-bin"
	}
	if c.XrayVersion == "" {
		c.XrayVersion = "v26.9.30"
	}
	// trusttunnel_client is only downloaded once a tt:// link becomes active.
	if c.TrustTunnelBinary == "" {
		c.TrustTunnelBinary = "./trusttunnel_client"
	}
	if c.TrustTunnelVersion == "" {
		c.TrustTunnelVersion = "v1.1.7"
	}
	if c.RefreshInterval == 0 {
		c.RefreshInterval = 24 * time.Hour
	}
	if c.CacheFile == "" {
		c.CacheFile = "./kudzu-cache.json"
	}
	if c.StallDetectionWindow == 0 {
		c.StallDetectionWindow = 50
	}
	if c.LogLevel == "" {
		c.LogLevel = "info"
	}
	if c.DataDir == "" {
		c.DataDir = "."
	}
	if c.Listen.HTTP == "" {
		c.Listen.HTTP = "127.0.0.1:8080"
	}
	if c.Listen.SOCKS5 == "" {
		c.Listen.SOCKS5 = "127.0.0.1:1080"
	}
	if c.TUN.Name == "" {
		c.TUN.Name = "tun0"
	}
	if c.TUN.Address == "" {
		c.TUN.Address = "10.0.0.1/24"
	}
	if c.TUN.MTU == 0 {
		c.TUN.MTU = 1500
	}
	c.Probe.defaults()
}

func (p *ProbeConfig) defaults() {
	if p.ThinkMedian == 0 {
		p.ThinkMedian = 45 * time.Second
	}
	if p.ThinkMax == 0 {
		p.ThinkMax = 300 * time.Second
	}
	if p.BurstMin == 0 {
		p.BurstMin = 1
	}
	if p.BurstMax == 0 {
		p.BurstMax = 4
	}
	if p.IntraMean == 0 {
		p.IntraMean = 1200 * time.Millisecond
	}
	if p.IdleGrace == 0 {
		p.IdleGrace = 8 * time.Second
	}
	if p.Timeout == 0 {
		p.Timeout = 10 * time.Second
	}
	if p.FailureThreshold == 0 {
		p.FailureThreshold = 3
	}
}

func (c *Config) Validate() error {
	if len(c.Subscriptions) == 0 && len(c.Links) == 0 {
		return fmt.Errorf("at least one subscription or link is required")
	}
	for _, addr := range []string{c.Listen.HTTP, c.Listen.SOCKS5} {
		if _, _, err := net.SplitHostPort(addr); err != nil {
			return fmt.Errorf("invalid listen address %q: %w", addr, err)
		}
	}
	for name, addr := range map[string]string{"http": c.Listen.HTTP, "socks5": c.Listen.SOCKS5} {
		if !isLoopbackAddr(addr) {
			slog.Warn("listener is not loopback-only; the proxy inbound is unauthenticated, so anyone who can reach it can relay traffic", "inbound", name, "addr", addr)
		}
	}
	if c.TUN.Enabled {
		if _, _, err := net.ParseCIDR(c.TUN.Address); err != nil {
			return fmt.Errorf("tun address %q must be a valid CIDR: %w", c.TUN.Address, err)
		}
	}
	for _, sub := range c.Subscriptions {
		if err := sub.Filter.Validate(); err != nil {
			return fmt.Errorf("subscription %q filter: %w", sub.Name, err)
		}
	}
	if err := c.Probe.validate(); err != nil {
		return fmt.Errorf("probe: %w", err)
	}
	return nil
}

func (p ProbeConfig) validate() error {
	if !p.IsEnabled() {
		return nil
	}
	for name, d := range map[string]time.Duration{
		"think_median": p.ThinkMedian, "think_max": p.ThinkMax,
		"intra_mean": p.IntraMean, "idle_grace": p.IdleGrace, "timeout": p.Timeout,
	} {
		if d <= 0 {
			return fmt.Errorf("%s must be positive", name)
		}
	}
	if p.ThinkMedian > p.ThinkMax {
		return fmt.Errorf("think_median (%s) must not exceed think_max (%s)", p.ThinkMedian, p.ThinkMax)
	}
	if p.BurstMin < 1 || p.BurstMax < p.BurstMin {
		return fmt.Errorf("require 1 <= burst_min (%d) <= burst_max (%d)", p.BurstMin, p.BurstMax)
	}
	if p.FailureThreshold < 1 {
		return fmt.Errorf("failure_threshold must be >= 1")
	}
	for _, dst := range p.Destinations {
		u, err := url.Parse(dst)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return fmt.Errorf("destination %q must be an https:// URL", dst)
		}
	}
	return nil
}

// ControlSocketPath returns the daemon's control socket path: the configured
// override if set, otherwise a per-user default. Root uses /run/kudzu so it
// lines up with the systemd RuntimeDirectory; other users use XDG_RUNTIME_DIR
// (falling back to /tmp keyed by uid).
func (c *Config) ControlSocketPath() string {
	if c != nil && c.ControlSocket != "" {
		return c.ControlSocket
	}
	return DefaultControlSocket()
}

// DefaultControlSocket returns the conventional control socket path for the
// current user, independent of any config file. Shared by the daemon and the
// `kudzu status` client so both agree on where to look.
func DefaultControlSocket() string {
	if os.Getuid() == 0 {
		return "/run/kudzu/kudzu.sock"
	}
	if dir := os.Getenv("XDG_RUNTIME_DIR"); dir != "" {
		return filepath.Join(dir, "kudzu", "kudzu.sock")
	}
	return filepath.Join(os.TempDir(), fmt.Sprintf("kudzu-%d.sock", os.Getuid()))
}

// ParseLevel maps a config log_level string to an slog.Level, defaulting to
// info for unrecognized values.
func ParseLevel(level string) slog.Level {
	switch level {
	case "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

func Load(path string) (*Config, error) {
	cfg, err := LoadRaw(path)
	if err != nil {
		return nil, err
	}
	cfg.Defaults()
	return cfg, nil
}

// LoadRaw decodes the config without applying defaults, so callers that want to
// see only the fields the user actually set (e.g. to merge and re-serialize
// without writing back every default) can do so.
func LoadRaw(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var cfg Config
	dec := yaml.NewDecoder(f)
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	return &cfg, nil
}

// isLoopbackAddr reports whether a host:port binds only to the loopback
// interface. Empty hosts and wildcards bind everywhere and so are not loopback.
func isLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
