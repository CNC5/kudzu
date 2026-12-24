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
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
	"kudzu/internal/filter"
)

// APIVersion is the manifest version of the config and of core manifests.
const APIVersion = "kudzu/v1"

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
	Listeners            []ListenerConfig      `yaml:"listeners,omitempty"`
	Subscriptions        []SubscriptionConfig  `yaml:"subscriptions"`
	Links                []string              `yaml:"links,omitempty"`
	Pools                map[string]PoolConfig `yaml:"pools,omitempty"`
	Chains               map[string][]string   `yaml:"chains,omitempty"`
	RefreshInterval      time.Duration         `yaml:"refreshInterval"`
	CacheFile            string                `yaml:"cacheFile"`
	StallDetectionWindow int                   `yaml:"stallDetectionWindow"`
	LogLevel             string                `yaml:"logLevel"`
	DataDir              string                `yaml:"dataDir"`
	ControlSocket        string                `yaml:"controlSocket,omitempty"`
	Probe                ProbeConfig           `yaml:"probe"`
	Diagnostics          DiagnosticsConfig     `yaml:"diagnostics,omitempty"`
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

// ListenerConfig is one user-facing inbound: an http or socks proxy on a
// host:port, a tun device kudzu owns, or a host bridge sealed into a tun
// device of its own. Route picks where its traffic leaves: a chain's exit
// ("<chain>") or the hop after which it leaves ("<chain>/<i>").
type ListenerConfig struct {
	Name    string `yaml:"name"`
	Type    string `yaml:"type"`
	Enabled *bool  `yaml:"enabled,omitempty"`
	// Listen is the host:port of an http or socks listener.
	Listen string `yaml:"listen,omitempty"`
	// Device, Address and MTU configure a tun listener. On a bridge they are
	// the bridge device, kudzu's address on it (the guests' gateway) and the
	// MTU of the bridge's tun device.
	Device  string `yaml:"device,omitempty"`
	Address string `yaml:"address,omitempty"`
	MTU     int    `yaml:"mtu,omitempty"`
	Route   string `yaml:"route,omitempty"`

	// The rest is for bridges. Tun is the bridge's own tun device, named
	// from the bridge when unset (see bridgeDefaults). Create makes the
	// bridge if it does not exist. RouteTable holds the bridge's default route
	// via the tun; the ip rules use RouteTable and RouteTable+1 as priorities.
	Tun        string      `yaml:"tun,omitempty"`
	Create     bool        `yaml:"create,omitempty"`
	RouteTable int         `yaml:"routeTable,omitempty"`
	DHCP       *DHCPConfig `yaml:"dhcp,omitempty"`
}

// Listener types.
const (
	ListenerHTTP   = "http"
	ListenerSOCKS  = "socks"
	ListenerTUN    = "tun"
	ListenerBridge = "bridge"
)

// IsEnabled reports whether the listener is not switched off.
func (l *ListenerConfig) IsEnabled() bool { return l != nil && (l.Enabled == nil || *l.Enabled) }

// Addr returns what the listener binds: the listen address, or the tun or
// bridge device, or "" when the listener is off.
func (l *ListenerConfig) Addr() string {
	switch {
	case !l.IsEnabled():
		return ""
	case l.IsDevice():
		return l.Device
	}
	return l.Listen
}

// IsDevice reports a listener that owns network devices (tun, bridge) rather
// than binding a host:port.
func (l *ListenerConfig) IsDevice() bool { return l.Type == ListenerTUN || l.Type == ListenerBridge }

// devices returns the network device names the listener owns.
func (l *ListenerConfig) devices() []string {
	switch l.Type {
	case ListenerTUN:
		return []string{l.Device}
	case ListenerBridge:
		return []string{l.Device, l.Tun}
	}
	return nil
}

// EnabledListeners returns the listeners that are on, in config order.
func (c *Config) EnabledListeners() []ListenerConfig {
	var out []ListenerConfig
	for _, l := range c.Listeners {
		if l.IsEnabled() {
			out = append(out, l)
		}
	}
	return out
}

// FirstListener returns the first enabled listener of type typ, or nil.
func (c *Config) FirstListener(typ string) *ListenerConfig {
	for i := range c.Listeners {
		if l := &c.Listeners[i]; l.IsEnabled() && l.Type == typ {
			return l
		}
	}
	return nil
}

// Route is a parsed listener route: a chain, and the hop after which traffic
// leaves (Hop < 0 is the chain's exit).
type Route struct {
	Chain string
	Hop   int
}

// ParseRoute parses "<chain>" or "<chain>/<i>" against the resolved chains. A
// hop naming the chain's last hop is its exit.
func (c *Config) ParseRoute(s string) (Route, error) {
	_, chains := c.ResolvedChains()
	name, hop, hasHop := strings.Cut(s, "/")
	pools, ok := chains[name]
	if !ok {
		return Route{}, fmt.Errorf("route %q: no chain named %q", s, name)
	}
	r := Route{Chain: name, Hop: -1}
	if hasHop {
		i, err := strconv.Atoi(hop)
		if err != nil || i < 0 || i >= len(pools) {
			return Route{}, fmt.Errorf("route %q: hop must be 0..%d", s, len(pools)-1)
		}
		if i < len(pools)-1 {
			r.Hop = i
		}
	}
	return r, nil
}

// DefaultRouteTable is the first policy-routing table (and ip rule priority)
// given to a bridge listener whose routeTable is unset; later bridges take the
// next free even one.
const DefaultRouteTable = 7100

// bridgeTunPrefix starts the names given to bridges' tun devices.
const bridgeTunPrefix = "kzb-"

// DHCPConfig configures the DHCP server bound to a bridge.
type DHCPConfig struct {
	Range        string            `yaml:"range"`
	DNS          []string          `yaml:"dns,omitempty"`
	Lease        time.Duration     `yaml:"lease,omitempty"`
	MTU          int               `yaml:"mtu,omitempty"`
	Reservations map[string]string `yaml:"reservations,omitempty"`
}

// ParseAddress returns a bridge's own IP and its subnet.
func (b *ListenerConfig) ParseAddress() (net.IP, *net.IPNet, error) {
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

// DefaultChain names the implicit chain when no chains are configured.
const DefaultChain = "default"

// ResolvedChains returns the pools and chains the daemon runs: the configured
// ones, or (with no pools) a single DefaultPool holding every subscription and
// link, alone in the chain DefaultChain.
func (c *Config) ResolvedChains() (map[string]PoolConfig, map[string][]string) {
	if len(c.Pools) > 0 {
		return c.Pools, c.Chains
	}
	p := PoolConfig{Links: c.Links}
	for _, s := range c.Subscriptions {
		p.Subscriptions = append(p.Subscriptions, s.Name)
	}
	return map[string]PoolConfig{DefaultPool: p}, map[string][]string{DefaultChain: {DefaultPool}}
}

// ChainNames returns the resolved chains' names, sorted.
func (c *Config) ChainNames() []string {
	_, chains := c.ResolvedChains()
	names := make([]string, 0, len(chains))
	for n := range chains {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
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
		if len(c.Chains) > 0 {
			return fmt.Errorf("chains name pools, but no pools are configured")
		}
		return nil
	}
	if len(c.Links) > 0 {
		return fmt.Errorf("links: with pools configured, standalone links go in a pool's links")
	}
	if len(c.Chains) == 0 {
		return fmt.Errorf("chains: required when pools are configured (name -> pools in hop order, entry first)")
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
	inChain := map[string]bool{}
	for cn, hops := range c.Chains {
		if !NameRE.MatchString(cn) {
			return fmt.Errorf("chains: name %q: want a lowercase DNS label", cn)
		}
		if len(hops) == 0 {
			return fmt.Errorf("chains.%s: needs at least one pool", cn)
		}
		if len(hops) > MaxHops {
			return fmt.Errorf("chains.%s: %d hops, at most %d", cn, len(hops), MaxHops)
		}
		for i, name := range hops {
			if _, ok := c.Pools[name]; !ok {
				return fmt.Errorf("chains.%s[%d]: no pool named %q", cn, i, name)
			}
			inChain[name] = true
		}
	}
	for name := range c.Pools {
		if !inChain[name] {
			return fmt.Errorf("pools.%s: in no chain", name)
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
	if c.Listeners == nil {
		c.Listeners = []ListenerConfig{
			{Name: ListenerHTTP, Type: ListenerHTTP},
			{Name: ListenerSOCKS, Type: ListenerSOCKS},
		}
	}
	chains := c.ChainNames()
	for i := range c.Listeners {
		l := &c.Listeners[i]
		if l.Name == "" {
			l.Name = l.Type
		}
		if l.Route == "" && len(chains) == 1 {
			l.Route = chains[0]
		}
		switch l.Type {
		case ListenerHTTP:
			if l.Listen == "" {
				l.Listen = "127.0.0.1:8080"
			}
		case ListenerSOCKS:
			if l.Listen == "" {
				l.Listen = "127.0.0.1:1080"
			}
		case ListenerTUN:
			if l.Device == "" {
				l.Device = "tun0"
			}
			if l.Address == "" {
				l.Address = "10.0.0.1/24"
			}
			if l.MTU == 0 {
				l.MTU = 1500
			}
		case ListenerBridge:
			if l.MTU == 0 {
				l.MTU = 1500
			}
			if d := l.DHCP; d != nil {
				if d.Lease == 0 {
					d.Lease = 12 * time.Hour
				}
				if len(d.DNS) == 0 {
					d.DNS = []string{"1.1.1.1"}
				}
			}
		}
	}
	c.bridgeDefaults()
	c.Probe.defaults()
	c.Diagnostics.defaults()
}

// bridgeDefaults names the bridges' tun devices and picks their route tables
// where the config leaves them unset. Both only depend on the config (every
// listener counts, switched off or not), so a restart or an unrelated edit
// picks the same ones and the seals stay as they are. A tun name the host
// already uses for something else is bumped at runtime (TunCandidates).
func (c *Config) bridgeDefaults() {
	taken, tables := map[string]bool{}, map[int]bool{}
	for _, l := range c.Listeners {
		for _, dev := range l.devices() {
			taken[dev] = true
		}
		if l.Type == ListenerBridge && l.RouteTable != 0 {
			tables[l.RouteTable] = true
		}
	}
	for i := range c.Listeners {
		l := &c.Listeners[i]
		if l.Type != ListenerBridge {
			continue
		}
		if l.Tun == "" && l.Device != "" {
			for _, name := range TunCandidates(l.Device) {
				if !taken[name] {
					l.Tun, taken[name] = name, true
					break
				}
			}
		}
		if l.RouteTable == 0 {
			t := DefaultRouteTable
			for tables[t-1] || tables[t] || tables[t+1] {
				t += 2
			}
			l.RouteTable, tables[t] = t, true
		}
	}
}

// TunCandidates returns the names a bridge's tun device may take, in order:
// kzb-<bridge>, then kzb-<bridge>-2, -3, ..., each cut to the 15 characters
// of a device name.
func TunCandidates(bridge string) []string {
	out := make([]string, 0, 99)
	for n := 1; n < 100; n++ {
		suffix := ""
		if n > 1 {
			suffix = "-" + strconv.Itoa(n)
		}
		base := bridgeTunPrefix + bridge
		if len(base)+len(suffix) > 15 {
			base = base[:15-len(suffix)]
		}
		out = append(out, base+suffix)
	}
	return out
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
	if err := c.validatePools(); err != nil {
		return err
	}
	if err := c.validateListeners(); err != nil {
		return err
	}
	for _, sub := range c.Subscriptions {
		if err := sub.Filter.Validate(); err != nil {
			return fmt.Errorf("subscription %q filter: %w", sub.Name, err)
		}
	}
	if err := c.Probe.validate(); err != nil {
		return fmt.Errorf("probe: %w", err)
	}
	if err := c.Diagnostics.validate(); err != nil {
		return fmt.Errorf("diagnostics: %w", err)
	}
	return nil
}

func (c *Config) validateListeners() error {
	names, binds := map[string]bool{}, map[string]string{}
	type sub struct {
		name string
		net  *net.IPNet
	}
	var subnets []sub
	tables := map[int]string{}
	on := 0
	for i, l := range c.Listeners {
		where := fmt.Sprintf("listeners[%d]", i)
		if l.Name != "" {
			where = "listeners." + l.Name
		}
		if !NameRE.MatchString(l.Name) {
			return fmt.Errorf("%s: name %q: want a lowercase DNS label", where, l.Name)
		}
		if names[l.Name] {
			return fmt.Errorf("listeners: name %q used twice", l.Name)
		}
		names[l.Name] = true
		if l.Type != ListenerBridge && (l.Tun != "" || l.Create || l.RouteTable != 0 || l.DHCP != nil) {
			return fmt.Errorf("%s: tun, create, routeTable and dhcp are for bridge listeners", where)
		}
		switch l.Type {
		case ListenerHTTP, ListenerSOCKS:
			if l.Device != "" || l.Address != "" || l.MTU != 0 {
				return fmt.Errorf("%s: device, address and mtu are for tun and bridge listeners", where)
			}
			if _, _, err := net.SplitHostPort(l.Listen); err != nil {
				return fmt.Errorf("%s: invalid listen address %q: %w", where, l.Listen, err)
			}
		case ListenerTUN, ListenerBridge:
			if l.Listen != "" {
				return fmt.Errorf("%s: listen is for http and socks listeners", where)
			}
			for what, dev := range map[string]string{"device": l.Device, "tun": l.Tun} {
				if (what == "device" || l.Type == ListenerBridge) && !validDevice(dev) {
					return fmt.Errorf("%s: %s %q must be 1-15 characters without spaces or slashes", where, what, dev)
				}
			}
			if l.Type == ListenerTUN {
				if _, _, err := net.ParseCIDR(l.Address); err != nil {
					return fmt.Errorf("%s: address %q must be a valid CIDR: %w", where, l.Address, err)
				}
			} else if l.Tun == l.Device {
				return fmt.Errorf("%s: tun %q is the bridge device", where, l.Tun)
			} else if err := l.validateBridge(); err != nil {
				return fmt.Errorf("%s: %w", where, err)
			}
			if l.MTU < 576 || l.MTU > 65535 {
				return fmt.Errorf("%s: mtu %d must be between 576 and 65535", where, l.MTU)
			}
		default:
			return fmt.Errorf("%s: type %q, want http, socks, tun or bridge", where, l.Type)
		}
		if l.Route == "" {
			return fmt.Errorf("%s: route is required when there are several chains (one of %s)", where, strings.Join(c.ChainNames(), ", "))
		}
		if _, err := c.ParseRoute(l.Route); err != nil {
			return fmt.Errorf("%s: %w", where, err)
		}
		if !l.IsEnabled() {
			continue
		}
		on++
		if !l.IsDevice() {
			key := "tcp " + l.Listen
			if other, dup := binds[key]; dup {
				return fmt.Errorf("listeners %s and %s both bind %s", other, l.Name, l.Listen)
			}
			binds[key] = l.Name
			if !isLoopbackAddr(l.Listen) {
				slog.Warn("listener is not loopback-only; the proxy inbound is unauthenticated, so anyone who can reach it can relay traffic", "listener", l.Name, "addr", l.Listen)
			}
			continue
		}
		// Tun devices, bridges and bridges' tuns share one namespace.
		for _, dev := range l.devices() {
			key := "dev " + dev
			if other, dup := binds[key]; dup {
				return fmt.Errorf("listeners %s and %s both use device %s", other, l.Name, dev)
			}
			binds[key] = l.Name
		}
		_, subnet, _ := net.ParseCIDR(l.Address)
		for _, o := range subnets {
			if o.net.Contains(subnet.IP) || subnet.Contains(o.net.IP) {
				return fmt.Errorf("listeners %s and %s have overlapping subnets %s and %s", o.name, l.Name, o.net, subnet)
			}
		}
		subnets = append(subnets, sub{l.Name, subnet})
		if l.Type == ListenerBridge {
			for _, t := range []int{l.RouteTable - 1, l.RouteTable, l.RouteTable + 1} {
				if other, dup := tables[t]; dup {
					return fmt.Errorf("bridges %s and %s: routeTables %d and %d are less than 2 apart (each uses two ip rule priorities)", other, l.Name, t, l.RouteTable)
				}
			}
			tables[l.RouteTable] = l.Name
		}
	}
	if on == 0 {
		return fmt.Errorf("listeners: at least one listener must be enabled")
	}
	return nil
}

func validDevice(name string) bool {
	return name != "" && len(name) <= 15 && !strings.ContainsAny(name, "/ \t")
}

func (b *ListenerConfig) validateBridge() error {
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

// NameRE matches a lowercase DNS label, the shape of every name in a config.
var NameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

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
		if !NameRE.MatchString(env.Metadata.Name) {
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
