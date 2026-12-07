package config

import (
	"strings"
	"testing"
	"time"
)

func TestListenersOptional(t *testing.T) {
	c := &Config{Links: []string{"x"}, Listeners: ListenersConfig{TUN: &TUNConfig{}}}
	c.Defaults()
	if c.Listeners.HTTP != nil || c.Listeners.SOCKS != nil {
		t.Errorf("tun-only config must not gain http/socks")
	}
	if err := c.Validate(); err != nil {
		t.Errorf("tun-only config should validate: %v", err)
	}
	off := false
	c = &Config{Links: []string{"x"}, Listeners: ListenersConfig{HTTP: &ListenerConfig{Enabled: &off}}}
	c.Defaults()
	if err := c.Validate(); err == nil {
		t.Errorf("no enabled listener should fail validation")
	}
}

func bridgeCfg(mut func(*BridgeConfig)) *Config {
	b := &BridgeConfig{
		Name:    "br-kz",
		Address: "10.77.0.1/24",
		DHCP:    &DHCPConfig{Range: "10.77.0.100-10.77.0.200"},
	}
	if mut != nil {
		mut(b)
	}
	c := &Config{Links: []string{"x"}, Listeners: ListenersConfig{TUN: &TUNConfig{}, Bridge: b}}
	c.Defaults()
	return c
}

func TestBridgeValidation(t *testing.T) {
	if err := bridgeCfg(nil).Validate(); err != nil {
		t.Fatalf("valid bridge rejected: %v", err)
	}
	c := bridgeCfg(nil)
	if d := c.Listeners.Bridge.DHCP; d.Lease != 12*time.Hour || len(d.DNS) != 1 {
		t.Errorf("dhcp defaults not applied: %+v", d)
	}

	bad := map[string]func(*BridgeConfig){
		"no name":          func(b *BridgeConfig) { b.Name = "" },
		"bad address":      func(b *BridgeConfig) { b.Address = "10.77.0.1" },
		"ipv6 address":     func(b *BridgeConfig) { b.Address = "fd00::1/64" },
		"no range":         func(b *BridgeConfig) { b.DHCP.Range = "" },
		"reversed range":   func(b *BridgeConfig) { b.DHCP.Range = "10.77.0.200-10.77.0.100" },
		"range off subnet": func(b *BridgeConfig) { b.DHCP.Range = "10.78.0.100-10.78.0.200" },
		"range has gw":     func(b *BridgeConfig) { b.DHCP.Range = "10.77.0.1-10.77.0.200" },
		"short lease":      func(b *BridgeConfig) { b.DHCP.Lease = time.Second },
		"bad dns":          func(b *BridgeConfig) { b.DHCP.DNS = []string{"nope"} },
		"bad mac":          func(b *BridgeConfig) { b.DHCP.Reservations = map[string]string{"zz": "10.77.0.50"} },
		"reservation gw":   func(b *BridgeConfig) { b.DHCP.Reservations = map[string]string{"aa:bb:cc:dd:ee:ff": "10.77.0.1"} },
		"reservation off":  func(b *BridgeConfig) { b.DHCP.Reservations = map[string]string{"aa:bb:cc:dd:ee:ff": "10.9.0.5"} },
		"reservation dup ip": func(b *BridgeConfig) {
			b.DHCP.Reservations = map[string]string{"aa:bb:cc:dd:ee:01": "10.77.0.50", "aa:bb:cc:dd:ee:02": "10.77.0.50"}
		},
	}
	for name, mut := range bad {
		if err := bridgeCfg(mut).Validate(); err == nil {
			t.Errorf("%s: expected validation error", name)
		}
	}
}

func TestBridgeRouteTableAndTun(t *testing.T) {
	c := bridgeCfg(nil)
	if got := c.Listeners.Bridge.RouteTable; got != DefaultRouteTable {
		t.Errorf("routeTable default = %d, want %d", got, DefaultRouteTable)
	}
	for _, tbl := range []int{-1, 253, 254, 255, 32765, 40000} {
		c := bridgeCfg(func(b *BridgeConfig) { b.RouteTable = tbl })
		if err := c.Validate(); err == nil {
			t.Errorf("routeTable %d should be rejected", tbl)
		}
	}
	if err := bridgeCfg(func(b *BridgeConfig) { b.RouteTable = 9000 }).Validate(); err != nil {
		t.Errorf("routeTable 9000 should be fine: %v", err)
	}

	// The bridge is always sealed into the tun device, so tun is mandatory.
	noTun := bridgeCfg(nil)
	noTun.Listeners.TUN = nil
	noTun.Listeners.HTTP = &ListenerConfig{Listen: "127.0.0.1:8080"}
	if err := noTun.Validate(); err == nil || !strings.Contains(err.Error(), "tun") {
		t.Errorf("bridge without tun must be rejected with a tun hint, got %v", err)
	}
	off := false
	offTun := bridgeCfg(nil)
	offTun.Listeners.TUN.Enabled = &off
	offTun.Listeners.HTTP = &ListenerConfig{Listen: "127.0.0.1:8080"}
	if err := offTun.Validate(); err == nil {
		t.Errorf("bridge with tun disabled must be rejected")
	}
}

func TestBridgeOnlyRejected(t *testing.T) {
	c := &Config{Links: []string{"x"}, Listeners: ListenersConfig{Bridge: &BridgeConfig{Name: "br0", Address: "10.0.0.1/24"}}}
	c.Defaults()
	if c.Listeners.HTTP != nil || c.Listeners.SOCKS != nil {
		t.Errorf("bridge-only config must not gain http/socks")
	}
	if err := c.Validate(); err == nil {
		t.Errorf("bridge is not a proxy inbound; bridge-only must fail")
	}
}

func TestTUNBridgeRejected(t *testing.T) {
	c := &Config{Links: []string{"x"}, Listeners: ListenersConfig{TUN: &TUNConfig{Bridge: "br0"}}}
	c.Defaults()
	err := c.Validate()
	if err == nil || !strings.Contains(err.Error(), "listeners.bridge") {
		t.Errorf("tun.bridge should be rejected with a pointer to listeners.bridge, got %v", err)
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
	if len(c.Subscriptions) == 0 || c.Listeners.HTTP == nil || c.Listeners.SOCKS == nil {
		t.Errorf("example config lost sections: subs=%d listeners=%+v", len(c.Subscriptions), c.Listeners)
	}
}

// manifest wraps spec (YAML at spec's indentation) as a NodeConfig.
func manifest(spec string) string {
	return "apiVersion: kudzu/v1alpha1\nkind: NodeConfig\nmetadata: {name: test}\nspec:\n" + spec
}

// The xray_* and trusttunnel_* keys are gone (cores replaced them), and so
// are the snake_case spellings; a config still carrying one is refused rather
// than silently ignored.
func TestLegacyKeysRejected(t *testing.T) {
	for _, key := range []string{"xray_binary", "xray_version", "xray_sha256", "trusttunnel_binary", "trusttunnel_version", "trusttunnel_sha256", "refresh_interval", "data_dir"} {
		if _, err := Parse([]byte(manifest("  " + key + ": x\n  links: [\"vless://u@h:1\"]\n"))); err == nil || !strings.Contains(err.Error(), key) {
			t.Errorf("%s: err = %v", key, err)
		}
	}
}

func TestManifest(t *testing.T) {
	coreDoc := "apiVersion: kudzu/v1alpha1\nkind: Core\nmetadata: {name: mine}\nspec: {version: v1}\n"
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
		"flat":            {"links: [\"vless://u@h:1\"]\nrefresh_interval: 6h\n", "flat config"},
		"no NodeConfig":   {coreDoc, "no NodeConfig"},
		"two NodeConfigs": {manifest("  links: []\n") + "---\n" + manifest("  links: []\n"), "second NodeConfig"},
		"unknown kind":    {"apiVersion: kudzu/v1alpha1\nkind: Pool\nmetadata: {name: p}\nspec: {}\n", `kind "Pool"`},
		"apiVersion":      {"apiVersion: v1\nkind: NodeConfig\nmetadata: {name: n}\nspec: {}\n", "apiVersion"},
		"bad name":        {"apiVersion: kudzu/v1alpha1\nkind: NodeConfig\nmetadata: {name: My_Node}\nspec: {}\n", "metadata.name"},
		"unknown field":   {"apiVersion: kudzu/v1alpha1\nkind: NodeConfig\nmetadata: {name: n}\nstatus: {}\nspec: {}\n", "status"},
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
	pools, chain := c.ResolvedPools()
	if len(chain) != 1 || chain[0] != DefaultPool {
		t.Fatalf("chain = %v", chain)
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
			Chain:         []string{"entry", "exit"},
		}
		c.Defaults()
		return c
	}
	if err := base().Validate(); err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(*Config){
		"no chain":            func(c *Config) { c.Chain = nil },
		"unknown pool":        func(c *Config) { c.Chain = []string{"entry", "nope"} },
		"unknown sub":         func(c *Config) { c.Pools["entry"] = PoolConfig{Subscriptions: []string{"zzz"}} },
		"unpooled sub":        func(c *Config) { c.Pools["entry"] = PoolConfig{Links: []string{"vless://x@h:1"}} },
		"empty pool":          func(c *Config) { c.Pools["entry"] = PoolConfig{} },
		"unnamed sub":         func(c *Config) { c.Subscriptions[0].Name = "" },
		"duplicate sub names": func(c *Config) { c.Subscriptions[1].Name = "a" },
		"top-level links":     func(c *Config) { c.Links = []string{"vless://x@h:1"} },
		"too long": func(c *Config) {
			c.Chain = []string{"entry", "exit", "entry", "exit", "entry", "exit", "entry", "exit", "entry"}
		},
	} {
		c := base()
		edit(c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: validated", name)
		}
	}
	c := &Config{Links: []string{"x"}, Chain: []string{"entry"}}
	c.Defaults()
	if err := c.Validate(); err == nil {
		t.Error("chain without pools validated")
	}
}
