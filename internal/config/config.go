package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
	"kudzu/internal/filter"
)

// APIVersion is the manifest version of the config and of core manifests.
const APIVersion = "kudzu/v1alpha1"

// Manifest kinds a config file may hold: one NodeConfig, plus Core and
// CoreConfig documents defining cores inline.
const (
	KindNodeConfig = "NodeConfig"
	KindCore       = "Core"
	KindCoreConfig = "CoreConfig"
)

// Config is a NodeConfig's spec: everything one kudzu node runs.
type Config struct {
	// Name is the NodeConfig's metadata.name.
	Name string `yaml:"-"`

	Cores                CoresConfig           `yaml:"cores,omitempty"`
	Listeners            ListenersConfig       `yaml:"listeners"`
	Subscriptions        []SubscriptionConfig  `yaml:"subscriptions"`
	Links                []string              `yaml:"links,omitempty"`
	Pools                map[string]PoolConfig `yaml:"pools,omitempty"`
	Chain                []string              `yaml:"chain,omitempty"`
	RefreshInterval      time.Duration         `yaml:"refreshInterval"`
	CacheFile            string                `yaml:"cacheFile"`
	StallDetectionWindow int                   `yaml:"stallDetectionWindow"`
	LogLevel             string                `yaml:"logLevel"`
	DataDir              string                `yaml:"dataDir"`
	ControlSocket        string                `yaml:"controlSocket,omitempty"`
	Probe                ProbeConfig           `yaml:"probe"`
}

// CoresConfig selects the proxy cores. The defaults (xray, trusttunnel) are
// compiled in; Files adds or replaces Core/CoreConfig manifests, Prefer picks
// the core for an outbound type several cores declare, and Binaries points a
// core at an executable the operator provides instead of the verified
// download (or the copy bundled into kudzu).
type CoresConfig struct {
	Files    []string          `yaml:"files,omitempty"`
	Prefer   map[string]string `yaml:"prefer,omitempty"`
	Binaries map[string]string `yaml:"binaries,omitempty"`
	// Inline is the config file's own Core and CoreConfig documents, as a
	// multi-document YAML stream; they load after Files.
	Inline []byte `yaml:"-"`
}

// ListenersConfig holds the user-facing inbounds. Every listener is optional and
// handled the same way: a listener is on when its block is present (unless it
// sets `enabled: false`) and off when absent. If the whole section is omitted,
// http and socks are on with their defaults.
type ListenersConfig struct {
	HTTP   *ListenerConfig `yaml:"http,omitempty"`
	SOCKS  *ListenerConfig `yaml:"socks,omitempty"`
	TUN    *TUNConfig      `yaml:"tun,omitempty"`
	Bridge *BridgeConfig   `yaml:"bridge,omitempty"`
}

// ListenerConfig is a host:port proxy listener (http or socks).
type ListenerConfig struct {
	Enabled *bool  `yaml:"enabled,omitempty"`
	Listen  string `yaml:"listen"`
}

// IsEnabled reports whether the listener is configured and not switched off.
func (l *ListenerConfig) IsEnabled() bool { return l != nil && (l.Enabled == nil || *l.Enabled) }

// Addr returns the listen address, or "" when the listener is off.
func (l *ListenerConfig) Addr() string {
	if !l.IsEnabled() {
		return ""
	}
	return l.Listen
}

// TUNConfig configures the tun listener.
type TUNConfig struct {
	Enabled *bool  `yaml:"enabled,omitempty"`
	Name    string `yaml:"name"`
	Address string `yaml:"address"`
	MTU     int    `yaml:"mtu"`
	// Bridge is no longer supported: a TUN device is L3 and the kernel refuses to
	// enslave it to a bridge. Kept only so Validate can point at listeners.bridge.
	Bridge string `yaml:"bridge,omitempty"`
}

// DefaultRouteTable is the policy-routing table (and ip rule priority) used to
// route a sealed bridge into the tun device when routeTable is unset.
const DefaultRouteTable = 7100

// BridgeConfig makes kudzu an L3 endpoint on a host bridge: it owns the bridge
// address (the gateway for guests) and optionally serves DHCP on it. The bridge
// is always sealed into the tun device (see internal/seal), so it requires
// listeners.tun. It is not a proxy inbound, so it does not count towards the
// "at least one listener" rule.
type BridgeConfig struct {
	Enabled *bool  `yaml:"enabled,omitempty"`
	Name    string `yaml:"name"`
	Address string `yaml:"address"`
	Create  bool   `yaml:"create,omitempty"`
	// RouteTable is the routing table holding the bridge's default route via the
	// tun device. The ip rules use RouteTable and RouteTable+1 as priorities.
	RouteTable int         `yaml:"routeTable,omitempty"`
	DHCP       *DHCPConfig `yaml:"dhcp,omitempty"`
}

// DHCPConfig configures the DHCP server bound to the bridge.
type DHCPConfig struct {
	Range        string            `yaml:"range"`
	DNS          []string          `yaml:"dns,omitempty"`
	Lease        time.Duration     `yaml:"lease"`
	MTU          int               `yaml:"mtu,omitempty"`
	Reservations map[string]string `yaml:"reservations,omitempty"`
}

// IsEnabled reports whether the bridge listener is configured and not switched off.
func (b *BridgeConfig) IsEnabled() bool { return b != nil && (b.Enabled == nil || *b.Enabled) }

// ParseAddress returns the bridge's own IP and its subnet.
func (b *BridgeConfig) ParseAddress() (net.IP, *net.IPNet, error) {
	ip, subnet, err := net.ParseCIDR(b.Address)
	if err != nil {
		return nil, nil, fmt.Errorf("bridge address %q must be a valid CIDR: %w", b.Address, err)
	}
	if ip.To4() == nil {
		return nil, nil, fmt.Errorf("bridge address %q must be IPv4", b.Address)
	}
	return ip.To4(), subnet, nil
}

// ParseRange returns the first and last address of the DHCP range ("a.b.c.d-w.x.y.z").
func (d *DHCPConfig) ParseRange() (first, last net.IP, err error) {
	lo, hi, ok := strings.Cut(d.Range, "-")
	if !ok {
		return nil, nil, fmt.Errorf("dhcp range %q must look like 10.0.0.100-10.0.0.200", d.Range)
	}
	first, last = net.ParseIP(strings.TrimSpace(lo)).To4(), net.ParseIP(strings.TrimSpace(hi)).To4()
	if first == nil || last == nil {
		return nil, nil, fmt.Errorf("dhcp range %q must be two IPv4 addresses", d.Range)
	}
	return first, last, nil
}

// ParseReservations returns the static MAC -> IP reservations, keyed by the
// normalized (lowercase, colon-separated) MAC.
func (d *DHCPConfig) ParseReservations() (map[string]net.IP, error) {
	out := make(map[string]net.IP, len(d.Reservations))
	for m, s := range d.Reservations {
		mac, err := net.ParseMAC(m)
		if err != nil {
			return nil, fmt.Errorf("reservation MAC %q: %w", m, err)
		}
		ip := net.ParseIP(s).To4()
		if ip == nil {
			return nil, fmt.Errorf("reservation %s: %q is not an IPv4 address", m, s)
		}
		if _, dup := out[mac.String()]; dup {
			return nil, fmt.Errorf("reservation MAC %s listed twice", mac)
		}
		out[mac.String()] = ip
	}
	return out, nil
}

// ProbeConfig configures the active liveness probe. The probe drives synthetic
// traffic through the chain shaped like real web browsing: bursts of a few
// requests (fast intra-page frequency) separated by long, heavy-tailed think-time
// gaps (slow inter-page frequency). It stays silent while real user traffic flows
// and triggers failover after FailureThreshold consecutive failed requests.
type ProbeConfig struct {
	Enabled          *bool         `yaml:"enabled"`
	ThinkMedian      time.Duration `yaml:"thinkMedian"`
	ThinkMax         time.Duration `yaml:"thinkMax"`
	BurstMin         int           `yaml:"burstMin"`
	BurstMax         int           `yaml:"burstMax"`
	IntraMean        time.Duration `yaml:"intraMean"`
	IdleGrace        time.Duration `yaml:"idleGrace"`
	Timeout          time.Duration `yaml:"timeout"`
	FailureThreshold int           `yaml:"failureThreshold"`
	Destinations     []string      `yaml:"destinations,omitempty"`
}

// IsEnabled reports whether the probe should run, defaulting to true when the
// user leaves `enabled` unset.
func (p ProbeConfig) IsEnabled() bool { return p.Enabled == nil || *p.Enabled }

// IsEnabled reports whether the tun listener is configured and not switched off.
func (t *TUNConfig) IsEnabled() bool { return t != nil && (t.Enabled == nil || *t.Enabled) }

// PoolConfig is one named failover group of links: a chain hop draws its
// proxy from a pool and fails over within it.
type PoolConfig struct {
	// Subscriptions name entries of the top-level subscriptions list.
	Subscriptions []string `yaml:"subscriptions,omitempty"`
	Links         []string `yaml:"links,omitempty"`
	// Filter applies to the pool's subscription links after each
	// subscription's own filter; its standalone links are kept as given.
	Filter *filter.Filter `yaml:"filter,omitempty"`
}

// DefaultPool is the implicit pool holding every subscription and link when
// no pools are configured.
const DefaultPool = "default"

// MaxHops bounds a chain.
const MaxHops = 8

// ResolvedPools returns the pools and the chain the daemon runs: the
// configured ones, or (with no pools) a single DefaultPool holding every
// subscription and link, alone in the chain.
func (c *Config) ResolvedPools() (map[string]PoolConfig, []string) {
	if len(c.Pools) > 0 {
		return c.Pools, c.Chain
	}
	p := PoolConfig{Links: c.Links}
	for _, s := range c.Subscriptions {
		p.Subscriptions = append(p.Subscriptions, s.Name)
	}
	return map[string]PoolConfig{DefaultPool: p}, []string{DefaultPool}
}

// PoolSubscriptions returns the subscription configs pool p names.
func (c *Config) PoolSubscriptions(p PoolConfig) []SubscriptionConfig {
	var out []SubscriptionConfig
	for _, name := range p.Subscriptions {
		for _, s := range c.Subscriptions {
			if s.Name == name {
				out = append(out, s)
			}
		}
	}
	return out
}

func (c *Config) validatePools() error {
	if len(c.Pools) == 0 {
		if len(c.Chain) > 0 && !(len(c.Chain) == 1 && c.Chain[0] == DefaultPool) {
			return fmt.Errorf("chain names pools, but no pools are configured")
		}
		return nil
	}
	if len(c.Links) > 0 {
		return fmt.Errorf("links: with pools configured, standalone links go in a pool's links")
	}
	if len(c.Chain) == 0 {
		return fmt.Errorf("chain: required when pools are configured (hop order, entry first)")
	}
	if len(c.Chain) > MaxHops {
		return fmt.Errorf("chain: %d hops, at most %d", len(c.Chain), MaxHops)
	}
	subs := map[string]bool{}
	for i, s := range c.Subscriptions {
		if s.Name == "" {
			return fmt.Errorf("subscriptions[%d]: name is required when pools are configured", i)
		}
		if subs[s.Name] {
			return fmt.Errorf("subscriptions: name %q used twice", s.Name)
		}
		subs[s.Name] = true
	}
	used := map[string]bool{}
	for name, p := range c.Pools {
		if len(p.Subscriptions) == 0 && len(p.Links) == 0 {
			return fmt.Errorf("pools.%s: needs subscriptions or links", name)
		}
		for _, s := range p.Subscriptions {
			if !subs[s] {
				return fmt.Errorf("pools.%s: no subscription named %q", name, s)
			}
			used[s] = true
		}
		if err := p.Filter.Validate(); err != nil {
			return fmt.Errorf("pools.%s filter: %w", name, err)
		}
	}
	for s := range subs {
		if !used[s] {
			return fmt.Errorf("subscriptions: %q is in no pool", s)
		}
	}
	for i, name := range c.Chain {
		if _, ok := c.Pools[name]; !ok {
			return fmt.Errorf("chain[%d]: no pool named %q", i, name)
		}
	}
	return nil
}

type SubscriptionConfig struct {
	URL       string            `yaml:"url"`
	Name      string            `yaml:"name"`
	UserAgent string            `yaml:"userAgent"`
	Headers   map[string]string `yaml:"headers,omitempty"`
	Filter    *filter.Filter    `yaml:"filter,omitempty"`
}

func (c *Config) Defaults() {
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
	l := &c.Listeners
	if l.HTTP == nil && l.SOCKS == nil && l.TUN == nil && l.Bridge == nil {
		l.HTTP, l.SOCKS = &ListenerConfig{}, &ListenerConfig{}
	}
	if l.HTTP != nil && l.HTTP.Listen == "" {
		l.HTTP.Listen = "127.0.0.1:8080"
	}
	if l.SOCKS != nil && l.SOCKS.Listen == "" {
		l.SOCKS.Listen = "127.0.0.1:1080"
	}
	if t := l.TUN; t != nil {
		if t.Name == "" {
			t.Name = "tun0"
		}
		if t.Address == "" {
			t.Address = "10.0.0.1/24"
		}
		if t.MTU == 0 {
			t.MTU = 1500
		}
	}
	if l.Bridge.IsEnabled() && l.Bridge.RouteTable == 0 {
		l.Bridge.RouteTable = DefaultRouteTable
	}
	if d := l.Bridge.dhcp(); d != nil {
		if d.Lease == 0 {
			d.Lease = 12 * time.Hour
		}
		if len(d.DNS) == 0 {
			d.DNS = []string{"1.1.1.1"}
		}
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
	poolLinks := 0
	for _, p := range c.Pools {
		poolLinks += len(p.Links)
	}
	if len(c.Subscriptions) == 0 && len(c.Links) == 0 && poolLinks == 0 {
		return fmt.Errorf("at least one subscription or link is required")
	}
	l := c.Listeners
	if !l.HTTP.IsEnabled() && !l.SOCKS.IsEnabled() && !l.TUN.IsEnabled() {
		return fmt.Errorf("at least one proxy listener (http, socks, tun) must be enabled; the bridge is not a proxy inbound")
	}
	for name, ln := range map[string]*ListenerConfig{"http": l.HTTP, "socks": l.SOCKS} {
		addr := ln.Addr()
		if addr == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(addr); err != nil {
			return fmt.Errorf("invalid %s listen address %q: %w", name, addr, err)
		}
		if !isLoopbackAddr(addr) {
			slog.Warn("listener is not loopback-only; the proxy inbound is unauthenticated, so anyone who can reach it can relay traffic", "inbound", name, "addr", addr)
		}
	}
	if l.TUN.IsEnabled() {
		if _, _, err := net.ParseCIDR(l.TUN.Address); err != nil {
			return fmt.Errorf("tun address %q must be a valid CIDR: %w", l.TUN.Address, err)
		}
	}
	if l.TUN != nil && l.TUN.Bridge != "" {
		return fmt.Errorf("listeners.tun.bridge is no longer supported (a TUN device cannot be a bridge port); use listeners.bridge")
	}
	if l.Bridge.IsEnabled() {
		if !l.TUN.IsEnabled() {
			return fmt.Errorf("bridge: listeners.bridge is always sealed into the tun device, so listeners.tun must be enabled")
		}
		if err := l.Bridge.validate(); err != nil {
			return fmt.Errorf("bridge: %w", err)
		}
	}
	for _, sub := range c.Subscriptions {
		if err := sub.Filter.Validate(); err != nil {
			return fmt.Errorf("subscription %q filter: %w", sub.Name, err)
		}
	}
	if err := c.validatePools(); err != nil {
		return err
	}
	if err := c.Probe.validate(); err != nil {
		return fmt.Errorf("probe: %w", err)
	}
	return nil
}

// dhcp returns the DHCP block of a possibly nil or disabled bridge.
func (b *BridgeConfig) dhcp() *DHCPConfig {
	if !b.IsEnabled() {
		return nil
	}
	return b.DHCP
}

func (b *BridgeConfig) validate() error {
	if b.Name == "" || len(b.Name) > 15 || strings.ContainsAny(b.Name, "/ \t") {
		return fmt.Errorf("name %q must be 1-15 characters without spaces or slashes", b.Name)
	}
	gw, subnet, err := b.ParseAddress()
	if err != nil {
		return err
	}
	// The ip rules sit at priorities RouteTable and RouteTable+1, which must stay
	// below the main table's rule (32766); 253-255 are reserved kernel tables.
	if t := b.RouteTable; t < 1 || t > 32764 || (t >= 253 && t <= 255) {
		return fmt.Errorf("routeTable %d must be between 1 and 32764 and not 253-255", t)
	}
	d := b.DHCP
	if d == nil {
		return nil
	}
	first, last, err := d.ParseRange()
	if err != nil {
		return err
	}
	if bytes.Compare(first, last) > 0 {
		return fmt.Errorf("dhcp range %q starts after it ends", d.Range)
	}
	if !subnet.Contains(first) || !subnet.Contains(last) {
		return fmt.Errorf("dhcp range %q is outside the bridge subnet %s", d.Range, subnet)
	}
	if bytes.Compare(gw, first) >= 0 && bytes.Compare(gw, last) <= 0 {
		return fmt.Errorf("dhcp range %q contains the bridge address %s", d.Range, gw)
	}
	if d.Lease < time.Minute {
		return fmt.Errorf("dhcp lease must be at least 1m")
	}
	if d.MTU != 0 && (d.MTU < 576 || d.MTU > 65535) {
		return fmt.Errorf("dhcp mtu %d must be between 576 and 65535", d.MTU)
	}
	for _, s := range d.DNS {
		if net.ParseIP(s) == nil {
			return fmt.Errorf("dhcp dns %q is not an IP address", s)
		}
	}
	res, err := d.ParseReservations()
	if err != nil {
		return err
	}
	seen := make(map[string]string, len(res))
	for m, ip := range res {
		if !subnet.Contains(ip) {
			return fmt.Errorf("reservation %s: %s is outside the bridge subnet %s", m, ip, subnet)
		}
		if ip.Equal(gw) {
			return fmt.Errorf("reservation %s: %s is the bridge address", m, ip)
		}
		if other, dup := seen[ip.String()]; dup {
			return fmt.Errorf("reservations %s and %s both use %s", other, m, ip)
		}
		seen[ip.String()] = m
	}
	return nil
}

func (p ProbeConfig) validate() error {
	if !p.IsEnabled() {
		return nil
	}
	for name, d := range map[string]time.Duration{
		"thinkMedian": p.ThinkMedian, "thinkMax": p.ThinkMax,
		"intraMean": p.IntraMean, "idleGrace": p.IdleGrace, "timeout": p.Timeout,
	} {
		if d <= 0 {
			return fmt.Errorf("%s must be positive", name)
		}
	}
	if p.ThinkMedian > p.ThinkMax {
		return fmt.Errorf("thinkMedian (%s) must not exceed thinkMax (%s)", p.ThinkMedian, p.ThinkMax)
	}
	if p.BurstMin < 1 || p.BurstMax < p.BurstMin {
		return fmt.Errorf("require 1 <= burstMin (%d) <= burstMax (%d)", p.BurstMin, p.BurstMax)
	}
	if p.FailureThreshold < 1 {
		return fmt.Errorf("failureThreshold must be >= 1")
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

// ParseLevel maps a config logLevel string to an slog.Level, defaulting to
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
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg, err := Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, nil
}

// envelope is one manifest document.
type envelope struct {
	APIVersion string `yaml:"apiVersion"`
	Kind       string `yaml:"kind"`
	Metadata   struct {
		Name string `yaml:"name"`
	} `yaml:"metadata"`
	Spec yaml.Node `yaml:"spec"`
}

var nameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// errFlat explains how to convert a config from before manifests.
var errFlat = fmt.Errorf("this is a flat config; wrap it as a manifest (apiVersion: %s, kind: %s, metadata: {name: ...}, spec: <the old content, keys in camelCase>; see example-config.yaml)", APIVersion, KindNodeConfig)

// Parse reads a config file: exactly one NodeConfig document, and any number
// of Core and CoreConfig documents, which go to Cores.Inline unparsed.
func Parse(raw []byte) (*Config, error) {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	var cfg *Config
	var inline [][]byte
	for i := 1; ; i++ {
		var n yaml.Node
		err := dec.Decode(&n)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("document %d: %w", i, err)
		}
		if isFlat(&n) {
			return nil, errFlat
		}
		var env envelope
		if err := decodeStrict(&n, &env); err != nil {
			return nil, fmt.Errorf("document %d: %w", i, err)
		}
		if env.APIVersion == "" && env.Kind == "" {
			continue // an empty document
		}
		if env.APIVersion != APIVersion {
			return nil, fmt.Errorf("document %d: apiVersion %q, want %s", i, env.APIVersion, APIVersion)
		}
		if !nameRE.MatchString(env.Metadata.Name) {
			return nil, fmt.Errorf("document %d: metadata.name %q: want a lowercase DNS label", i, env.Metadata.Name)
		}
		switch env.Kind {
		case KindNodeConfig:
			if cfg != nil {
				return nil, fmt.Errorf("document %d: a second %s; a file holds one", i, KindNodeConfig)
			}
			cfg = &Config{}
			if err := decodeStrict(&env.Spec, cfg); err != nil {
				return nil, fmt.Errorf("%s %q: spec: %w", KindNodeConfig, env.Metadata.Name, err)
			}
			cfg.Name = env.Metadata.Name
		case KindCore, KindCoreConfig:
			b, err := yaml.Marshal(&n)
			if err != nil {
				return nil, err
			}
			inline = append(inline, b)
		default:
			return nil, fmt.Errorf("document %d: kind %q, want %s, %s or %s", i, env.Kind, KindNodeConfig, KindCore, KindCoreConfig)
		}
	}
	if cfg == nil {
		return nil, fmt.Errorf("no %s document", KindNodeConfig)
	}
	if len(inline) > 0 {
		cfg.Cores.Inline = bytes.Join(inline, []byte("---\n"))
	}
	return cfg, nil
}

// isFlat reports whether a document is a config from before manifests: a
// mapping with config keys and no apiVersion or kind.
func isFlat(n *yaml.Node) bool {
	if n.Kind == yaml.DocumentNode && len(n.Content) == 1 {
		n = n.Content[0]
	}
	if n.Kind != yaml.MappingNode {
		return false
	}
	flat := false
	for i := 0; i+1 < len(n.Content); i += 2 {
		switch n.Content[i].Value {
		case "apiVersion", "kind":
			return false
		case "listeners", "subscriptions", "links", "pools", "chain", "cores", "probe",
			"refresh_interval", "cache_file", "data_dir", "log_level", "refreshInterval", "dataDir":
			flat = true
		}
	}
	return flat
}

// decodeStrict decodes n into v refusing unknown fields, which
// yaml.Node.Decode alone does not.
func decodeStrict(n *yaml.Node, v any) error {
	if n.IsZero() {
		return nil
	}
	b, err := yaml.Marshal(n)
	if err != nil {
		return err
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(v); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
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
