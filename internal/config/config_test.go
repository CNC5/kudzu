package config

import (
	"strings"
	"testing"
	"time"
)

func TestListenersOptional(t *testing.T) {
	c := &Config{Links: []string{"x"}, Listeners: []ListenerConfig{{Type: ListenerTUN}}}
	c.Defaults()
	if len(c.Listeners) != 1 || c.Listeners[0].Name != "tun" || c.Listeners[0].Device != "tun0" || c.Listeners[0].Route != DefaultChain {
		t.Errorf("tun-only config = %+v", c.Listeners)
	}
	if err := c.Validate(); err != nil {
		t.Errorf("tun-only config should validate: %v", err)
	}
	c = &Config{Links: []string{"x"}}
	c.Defaults()
	if c.FirstListener(ListenerHTTP).Listen != "127.0.0.1:8080" || c.FirstListener(ListenerSOCKS).Listen != "127.0.0.1:1080" {
		t.Errorf("default listeners = %+v", c.Listeners)
	}
	off := false
	c = &Config{Links: []string{"x"}, Listeners: []ListenerConfig{{Type: ListenerHTTP, Enabled: &off}}}
	c.Defaults()
	if err := c.Validate(); err == nil {
		t.Errorf("no enabled listener should fail validation")
	}
}

func TestListenersValidate(t *testing.T) {
	base := func() *Config {
		return &Config{
			Subscriptions: []SubscriptionConfig{{URL: "u1", Name: "a"}, {URL: "u2", Name: "b"}},
			Pools:         map[string]PoolConfig{"entry": {Subscriptions: []string{"a"}}, "exit": {Subscriptions: []string{"b"}}},
			Chains:        map[string][]string{"main": {"entry", "exit"}, "short": {"exit"}},
			Listeners: []ListenerConfig{
				{Name: "full", Type: ListenerSOCKS, Listen: "127.0.0.1:1080", Route: "main"},
				{Name: "entry", Type: ListenerSOCKS, Listen: "127.0.0.1:1081", Route: "main/0"},
				{Name: "web", Type: ListenerHTTP, Listen: "127.0.0.1:8080", Route: "short"},
			},
		}
	}
	c := base()
	c.Defaults()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	for route, want := range map[string]Route{"main": {"main", -1}, "main/0": {"main", 0}, "main/1": {"main", -1}, "short/0": {"short", -1}} {
		if r, err := c.ParseRoute(route); err != nil || r != want {
			t.Errorf("ParseRoute(%s) = %+v, %v; want %+v", route, r, err, want)
		}
	}
	for name, edit := range map[string]func(*Config){
		"no route":       func(c *Config) { c.Listeners[0].Route = "" },
		"unknown chain":  func(c *Config) { c.Listeners[0].Route = "nope" },
		"hop past end":   func(c *Config) { c.Listeners[0].Route = "main/2" },
		"bad hop":        func(c *Config) { c.Listeners[0].Route = "main/x" },
		"duplicate name": func(c *Config) { c.Listeners[1].Name = "full" },
		"duplicate bind": func(c *Config) { c.Listeners[1].Listen = "127.0.0.1:1080" },
		"bad type":       func(c *Config) { c.Listeners[0].Type = "ftp" },
		"bad listen":     func(c *Config) { c.Listeners[0].Listen = "1080" },
		"tun fields":     func(c *Config) { c.Listeners[0].Device = "tun0" },
		"bad name":       func(c *Config) { c.Listeners[0].Name = "Full" },
	} {
		c := base()
		edit(c)
		c.Defaults()
		if err := c.Validate(); err == nil {
			t.Errorf("%s: validated", name)
		}
	}
}

func bridgeCfg(mut func(*ListenerConfig)) *Config {
	b := ListenerConfig{
		Type:    ListenerBridge,
		Device:  "br-kz",
		Address: "10.77.0.1/24",
		DHCP:    &DHCPConfig{Range: "10.77.0.100-10.77.0.200"},
	}
	if mut != nil {
		mut(&b)
	}
	c := &Config{Links: []string{"x"}, Listeners: []ListenerConfig{b}}
	c.Defaults()
	return c
}

func TestBridgeValidation(t *testing.T) {
	// A bridge alone is a complete listener: no tun listener needed.
	c := bridgeCfg(nil)
	if err := c.Validate(); err != nil {
		t.Fatalf("valid bridge rejected: %v", err)
	}
	b := c.Listeners[0]
	if b.Name != "bridge" || b.Route != DefaultChain || b.MTU != 1500 || b.Tun != "kzb-br-kz" || b.RouteTable != DefaultRouteTable {
		t.Errorf("bridge defaults not applied: %+v", b)
	}
	if d := b.DHCP; d.Lease != 12*time.Hour || len(d.DNS) != 1 {
		t.Errorf("dhcp defaults not applied: %+v", d)
	}

	bad := map[string]func(*ListenerConfig){
		"no device":        func(b *ListenerConfig) { b.Device = "" },
		"long device":      func(b *ListenerConfig) { b.Device = "a-very-long-bridge" },
		"bad tun":          func(b *ListenerConfig) { b.Tun = "a/b" },
		"tun is bridge":    func(b *ListenerConfig) { b.Tun = "br-kz" },
		"listen":           func(b *ListenerConfig) { b.Listen = "127.0.0.1:1" },
		"bad address":      func(b *ListenerConfig) { b.Address = "10.77.0.1" },
		"ipv6 address":     func(b *ListenerConfig) { b.Address = "fd00::1/64" },
		"no range":         func(b *ListenerConfig) { b.DHCP.Range = "" },
		"reversed range":   func(b *ListenerConfig) { b.DHCP.Range = "10.77.0.200-10.77.0.100" },
		"range off subnet": func(b *ListenerConfig) { b.DHCP.Range = "10.78.0.100-10.78.0.200" },
		"range has gw":     func(b *ListenerConfig) { b.DHCP.Range = "10.77.0.1-10.77.0.200" },
		"short lease":      func(b *ListenerConfig) { b.DHCP.Lease = time.Second },
		"bad dns":          func(b *ListenerConfig) { b.DHCP.DNS = []string{"nope"} },
		"bad mac":          func(b *ListenerConfig) { b.DHCP.Reservations = map[string]string{"zz": "10.77.0.50"} },
		"reservation gw":   func(b *ListenerConfig) { b.DHCP.Reservations = map[string]string{"aa:bb:cc:dd:ee:ff": "10.77.0.1"} },
		"reservation off":  func(b *ListenerConfig) { b.DHCP.Reservations = map[string]string{"aa:bb:cc:dd:ee:ff": "10.9.0.5"} },
		"reservation dup ip": func(b *ListenerConfig) {
			b.DHCP.Reservations = map[string]string{"aa:bb:cc:dd:ee:01": "10.77.0.50", "aa:bb:cc:dd:ee:02": "10.77.0.50"}
		},
	}
	for name, mut := range bad {
		if err := bridgeCfg(mut).Validate(); err == nil {
			t.Errorf("%s: expected validation error", name)
		}
	}
	// Bridge fields on other listeners are refused.
	c = &Config{Links: []string{"x"}, Listeners: []ListenerConfig{{Type: ListenerTUN, Create: true}}}
	c.Defaults()
	if err := c.Validate(); err == nil {
		t.Errorf("create on a tun listener validated")
	}
}

func TestBridgeRouteTable(t *testing.T) {
	for _, tbl := range []int{-1, 253, 254, 255, 32765, 40000} {
		c := bridgeCfg(func(b *ListenerConfig) { b.RouteTable = tbl })
		if err := c.Validate(); err == nil {
			t.Errorf("routeTable %d should be rejected", tbl)
		}
	}
	if err := bridgeCfg(func(b *ListenerConfig) { b.RouteTable = 9000 }).Validate(); err != nil {
		t.Errorf("routeTable 9000 should be fine: %v", err)
	}
}

// twoBridges is two bridge listeners and a tun listener, before Defaults.
func twoBridges() *Config {
	return &Config{Links: []string{"x"}, Listeners: []ListenerConfig{
		{Name: "a", Type: ListenerBridge, Device: "br-a", Address: "10.77.0.1/24"},
		{Name: "b", Type: ListenerBridge, Device: "br-b", Address: "10.78.0.1/24"},
		{Name: "t", Type: ListenerTUN},
	}}
}

func TestSeveralBridges(t *testing.T) {
	c := twoBridges()
	c.Defaults()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	a, b := c.Listeners[0], c.Listeners[1]
	if a.Tun != "kzb-br-a" || b.Tun != "kzb-br-b" || a.RouteTable != 7100 || b.RouteTable != 7102 {
		t.Errorf("a %s/%d, b %s/%d", a.Tun, a.RouteTable, b.Tun, b.RouteTable)
	}

	// An explicit table steers the automatic ones around it.
	c = twoBridges()
	c.Listeners[1].RouteTable = 7101
	c.Defaults()
	if got := c.Listeners[0].RouteTable; got != 7104 {
		t.Errorf("auto table next to 7101 = %d, want 7104", got)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}

	for name, edit := range map[string]func(*Config){
		"tables too close":  func(c *Config) { c.Listeners[0].RouteTable, c.Listeners[1].RouteTable = 9000, 9001 },
		"same subnet":       func(c *Config) { c.Listeners[1].Address = "10.77.0.2/24" },
		"nested subnet":     func(c *Config) { c.Listeners[1].Address = "10.77.0.129/25" },
		"tun subnet":        func(c *Config) { c.Listeners[2].Address = "10.78.0.5/16" },
		"same device":       func(c *Config) { c.Listeners[1].Device = "br-a" },
		"explicit tun dupe": func(c *Config) { c.Listeners[1].Tun = "tun0" },
	} {
		c := twoBridges()
		edit(c)
		c.Defaults()
		if err := c.Validate(); err == nil {
			t.Errorf("%s: validated", name)
		}
	}
}

func TestBridgeTunNames(t *testing.T) {
	// A tun listener already called kzb-br-a pushes the bridge's tun on.
	c := twoBridges()
	c.Listeners[2].Device = "kzb-br-a"
	c.Defaults()
	if got := c.Listeners[0].Tun; got != "kzb-br-a-2" {
		t.Errorf("tun next to a taken name = %q", got)
	}
	// Long bridge names are cut to 15 characters, suffix included, and two
	// bridges cut to the same prefix still get distinct tuns.
	c = &Config{Links: []string{"x"}, Listeners: []ListenerConfig{
		{Name: "a", Type: ListenerBridge, Device: "bridge-guests-1", Address: "10.77.0.1/24"},
		{Name: "b", Type: ListenerBridge, Device: "bridge-guests-2", Address: "10.78.0.1/24"},
	}}
	c.Defaults()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if a, b := c.Listeners[0].Tun, c.Listeners[1].Tun; a != "kzb-bridge-gues" || b != "kzb-bridge-gu-2" {
		t.Errorf("tuns %q %q", a, b)
	}
	for _, n := range TunCandidates("bridge-guests-1") {
		if len(n) > 15 {
			t.Fatalf("candidate %q too long", n)
		}
	}
}

func TestTopLevelBridgeRefused(t *testing.T) {
	_, err := Parse([]byte("apiVersion: kudzu/v1\nkind: NodeConfig\nmetadata: {name: n}\nspec:\n  links: [x]\n  bridge: {name: br0, address: 10.0.0.1/24}\n"))
	if err == nil || !strings.Contains(err.Error(), "bridge") {
		t.Errorf("top-level bridge: %v", err)
	}
}

func TestExampleConfigLoads(t *testing.T) {
	c, err := Load("../../example-config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if len(c.Subscriptions) == 0 || c.FirstListener(ListenerHTTP) == nil || c.FirstListener(ListenerSOCKS) == nil {
		t.Errorf("example config lost sections: subs=%d listeners=%+v", len(c.Subscriptions), c.Listeners)
	}
}

// manifest wraps spec (YAML at spec's indentation) as a NodeConfig.
func manifest(spec string) string {
	return "apiVersion: kudzu/v1\nkind: NodeConfig\nmetadata: {name: test}\nspec:\n" + spec
}

func TestManifest(t *testing.T) {
	coreDoc := "apiVersion: kudzu/v1\nkind: Core\nmetadata: {name: mine}\nspec: {version: v1}\n"
	cfg, err := Parse([]byte(manifest("  links: [\"vless://u@h:1\"]\n  refreshInterval: 2h\n  dataDir: /d\n") + "---\n" + coreDoc))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Name != "test" || cfg.RefreshInterval.Hours() != 2 || cfg.DataDir != "/d" || len(cfg.Links) != 1 {
		t.Fatalf("parsed %+v", cfg)
	}
	if !strings.Contains(string(cfg.Cores.Inline), "kind: Core") || !strings.Contains(string(cfg.Cores.Inline), "name: mine") {
		t.Fatalf("inline cores = %q", cfg.Cores.Inline)
	}

	for name, tc := range map[string]struct{ src, want string }{
		"no envelope":     {"links: [\"vless://u@h:1\"]\n", "field links not found"},
		"no NodeConfig":   {coreDoc, "no NodeConfig"},
		"two NodeConfigs": {manifest("  links: []\n") + "---\n" + manifest("  links: []\n"), "second NodeConfig"},
		"unknown kind":    {"apiVersion: kudzu/v1\nkind: Pool\nmetadata: {name: p}\nspec: {}\n", `kind "Pool"`},
		"apiVersion":      {"apiVersion: v1\nkind: NodeConfig\nmetadata: {name: n}\nspec: {}\n", "apiVersion"},
		"v1alpha1":        {"apiVersion: kudzu/v1alpha1\nkind: NodeConfig\nmetadata: {name: n}\nspec: {}\n", "apiVersion"},
		"bad name":        {"apiVersion: kudzu/v1\nkind: NodeConfig\nmetadata: {name: My_Node}\nspec: {}\n", "metadata.name"},
		"unknown field":   {"apiVersion: kudzu/v1\nkind: NodeConfig\nmetadata: {name: n}\nstatus: {}\nspec: {}\n", "status"},
	} {
		if _, err := Parse([]byte(tc.src)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
		}
	}
}

func TestImplicitDefaultPool(t *testing.T) {
	c := &Config{Subscriptions: []SubscriptionConfig{{URL: "u", Name: "a"}}, Links: []string{"vless://x@h:1"}}
	c.Defaults()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	pools, chains := c.ResolvedChains()
	if len(chains) != 1 || len(chains[DefaultChain]) != 1 || chains[DefaultChain][0] != DefaultPool {
		t.Fatalf("chains = %v", chains)
	}
	p := pools[DefaultPool]
	if len(p.Subscriptions) != 1 || p.Subscriptions[0] != "a" || len(p.Links) != 1 {
		t.Fatalf("default pool = %+v", p)
	}
}

func TestPoolsValidate(t *testing.T) {
	base := func() *Config {
		c := &Config{
			Subscriptions: []SubscriptionConfig{{URL: "u1", Name: "a"}, {URL: "u2", Name: "b"}},
			Pools:         map[string]PoolConfig{"entry": {Subscriptions: []string{"a"}}, "exit": {Subscriptions: []string{"b"}, Links: []string{"vless://x@h:1"}}},
			Chains:        map[string][]string{"main": {"entry", "exit"}},
		}
		c.Defaults()
		return c
	}
	if err := base().Validate(); err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(*Config){
		"no chain":            func(c *Config) { c.Chains = nil },
		"unknown pool":        func(c *Config) { c.Chains["main"] = []string{"entry", "nope"} },
		"pool in no chain":    func(c *Config) { c.Chains["main"] = []string{"exit"} },
		"empty chain":         func(c *Config) { c.Chains["other"] = nil },
		"bad chain name":      func(c *Config) { c.Chains["Main"] = []string{"exit"} },
		"unknown sub":         func(c *Config) { c.Pools["entry"] = PoolConfig{Subscriptions: []string{"zzz"}} },
		"unpooled sub":        func(c *Config) { c.Pools["entry"] = PoolConfig{Links: []string{"vless://x@h:1"}} },
		"empty pool":          func(c *Config) { c.Pools["entry"] = PoolConfig{} },
		"unnamed sub":         func(c *Config) { c.Subscriptions[0].Name = "" },
		"duplicate sub names": func(c *Config) { c.Subscriptions[1].Name = "a" },
		"top-level links":     func(c *Config) { c.Links = []string{"vless://x@h:1"} },
		"too long": func(c *Config) {
			c.Chains["main"] = []string{"entry", "exit", "entry", "exit", "entry", "exit", "entry", "exit", "entry"}
		},
	} {
		c := base()
		edit(c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: validated", name)
		}
	}
	c := &Config{Links: []string{"x"}, Chains: map[string][]string{"main": {"entry"}}}
	c.Defaults()
	if err := c.Validate(); err == nil {
		t.Error("chain without pools validated")
	}
}
