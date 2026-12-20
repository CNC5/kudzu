package main

import (
	"kudzu/internal/config"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
	"kudzu/internal/filter"
)

func TestMergeLinkDedup(t *testing.T) {
	cfg := &useConfigFile{}
	mergeLink(cfg, "vless://a@host:443")
	mergeLink(cfg, "vless://a@host:443") // duplicate
	mergeLink(cfg, "trojan://b@host:443")
	if len(cfg.Links) != 2 {
		t.Fatalf("expected 2 links after dedup, got %d: %v", len(cfg.Links), cfg.Links)
	}
}

func TestMergeSubscriptionAppendAndReplace(t *testing.T) {
	cfg := &useConfigFile{}
	a := config.SubscriptionConfig{Name: "default", URL: "https://x/sub"}
	mergeSubscription(cfg, a)
	if len(cfg.Subscriptions) != 1 {
		t.Fatalf("expected 1 subscription, got %d", len(cfg.Subscriptions))
	}

	// Identical entry is a no-op.
	mergeSubscription(cfg, a)
	if len(cfg.Subscriptions) != 1 {
		t.Fatalf("identical merge should be a no-op, got %d", len(cfg.Subscriptions))
	}

	// Same URL, different content: confirmReplace returns true with no TTY, so
	// the entry is replaced in place (not appended).
	b := config.SubscriptionConfig{Name: "default", URL: "https://x/sub", Filter: &filter.Filter{Field: "name", Op: "contains", Value: "US"}}
	mergeSubscription(cfg, b)
	if len(cfg.Subscriptions) != 1 {
		t.Fatalf("conflicting same-URL merge should replace, not append; got %d", len(cfg.Subscriptions))
	}
	if cfg.Subscriptions[0].Filter == nil {
		t.Fatalf("expected replacement to carry the new filter")
	}
}

func TestBackfillPreservesExistingListeners(t *testing.T) {
	var cfg useConfigFile
	if err := yaml.Unmarshal([]byte("listeners:\n  - {name: tun, type: tun, device: tun9}\n"), &cfg); err != nil {
		t.Fatal(err)
	}
	cfg.backfillDefaults("/etc/kudzu/config.yaml")
	out, err := yaml.Marshal(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "tun9") || strings.Contains(string(out), "8080") {
		t.Errorf("backfill must keep an existing listeners block untouched:\n%s", out)
	}
}

func TestBackfillDefaultListeners(t *testing.T) {
	cfg := &useConfigFile{}
	cfg.backfillDefaults("/etc/kudzu/config.yaml")
	out, _ := yaml.Marshal(cfg)
	if !strings.Contains(string(out), "8080") || !strings.Contains(string(out), "1080") {
		t.Errorf("fresh config should get default http+socks listeners:\n%s", out)
	}
}

func TestConfirmConfigWrite(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "nope.yaml")
	if !confirmConfigWrite(missing, false) {
		t.Errorf("missing file should be writable")
	}

	exists := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(exists, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if confirmConfigWrite(exists, false) {
		t.Errorf("existing file with no TTY and no force should be preserved")
	}
	if !confirmConfigWrite(exists, true) {
		t.Errorf("--force should overwrite an existing file")
	}
}

// Every key the daemon's config accepts must survive a `use` merge, or merging
// silently deletes the user's settings for it.
func TestUseConfigFileCoversConfig(t *testing.T) {
	keys := func(typ reflect.Type) map[string]bool {
		m := map[string]bool{}
		for i := 0; i < typ.NumField(); i++ {
			if k := strings.Split(typ.Field(i).Tag.Get("yaml"), ",")[0]; k != "" && k != "-" {
				m[k] = true
			}
		}
		return m
	}
	have := keys(reflect.TypeOf(useConfigFile{}))
	for k := range keys(reflect.TypeOf(config.Config{})) {
		if !have[k] {
			t.Errorf("config key %q is missing from useConfigFile and would be dropped on merge", k)
		}
	}
	spec := keys(reflect.TypeOf(config.Config{}))
	for k := range have {
		if !spec[k] {
			t.Errorf("useConfigFile key %q is not a config key and would fail to load", k)
		}
	}
}

func TestMergePreservesProbe(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	orig := `apiVersion: kudzu/v1alpha1
kind: NodeConfig
metadata: {name: n}
spec:
  links: ["vless://a@host:443"]
  probe:
    enabled: false
    thinkMedian: 90s
    destinations:
      - https://example.com/
`
	if err := os.WriteFile(path, []byte(orig), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := loadForMerge(path)
	cfg.backfillDefaults(path)
	mergeLink(cfg, "trojan://b@host:443")
	out, err := marshalUseConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(out), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := config.LoadRaw(path)
	if err != nil {
		t.Fatalf("merged config no longer loads: %v\n%s", err, out)
	}
	p := got.Probe
	if p.IsEnabled() || p.ThinkMedian != 90*time.Second || len(p.Destinations) != 1 || p.Destinations[0] != "https://example.com/" {
		t.Errorf("probe block not preserved: %+v\n%s", p, out)
	}

	// A config without a probe block must not grow one.
	cfg = &useConfigFile{}
	mergeLink(cfg, "trojan://b@host:443")
	if out, _ := marshalUseConfig(cfg); strings.Contains(out, "probe") {
		t.Errorf("empty probe should be omitted:\n%s", out)
	}
}

// A merge keeps pools and chains exactly as written.
func TestMergeKeepsPoolsAndChains(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	orig := "apiVersion: kudzu/v1alpha1\nkind: NodeConfig\nmetadata: {name: n}\nspec:\n  pools:\n    exit:\n      links: [\"vless://a@h:1\"]\n  chains: {main: [exit]}\n"
	os.WriteFile(path, []byte(orig), 0o600)
	cfg := loadForMerge(path)
	if cfg.Pools.IsZero() || cfg.Chains.IsZero() {
		t.Fatal("pools/chain not loaded")
	}
	out, err := marshalUseConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "pools:") || !strings.Contains(out, "chains:") || !strings.Contains(out, "vless://a@h:1") {
		t.Fatalf("pools/chain lost:\n%s", out)
	}
}

// A merge writes the spec back inside the manifest: the envelope and inline
// Core documents survive, and a new file gets an envelope.
func TestMergeKeepsManifest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	core := `apiVersion: kudzu/v1alpha1
kind: Core
metadata:
  name: mine # an inline core
spec:
  version: v1.0.0
`
	orig := "apiVersion: kudzu/v1alpha1\nkind: NodeConfig\nmetadata:\n  name: edge-1\nspec:\n  links: [\"vless://a@h:1\"]\n---\n" + core
	os.WriteFile(path, []byte(orig), 0o600)
	cfg := loadForMerge(path)
	mergeLink(cfg, "trojan://b@h:2")
	out, err := marshalUseConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	got, err := config.Parse([]byte(out))
	if err != nil {
		t.Fatalf("merged config does not parse: %v\n%s", err, out)
	}
	if got.Name != "edge-1" || len(got.Links) != 2 {
		t.Fatalf("merged %+v\n%s", got, out)
	}
	if !strings.HasSuffix(out, "---\n"+core) {
		t.Fatalf("inline core changed:\n%s", out)
	}

	fresh := &useConfigFile{}
	fresh.backfillDefaults(path)
	mergeLink(fresh, "trojan://b@h:2")
	out, _ = marshalUseConfig(fresh)
	if got, err := config.Parse([]byte(out)); err != nil || got.Name != "kudzu" {
		t.Fatalf("fresh config: %v\n%s", err, out)
	}
}

func TestUseFreshConfigLoads(t *testing.T) {
	cfg := &useConfigFile{}
	cfg.backfillDefaults(filepath.Join(t.TempDir(), "config.yaml"))
	sub := defaultSubscription("https://example.com/sub")
	addEntry(cfg, &sub, "https://example.com/sub", true)
	addEntry(cfg, nil, "vless://uuid@host.example:443?security=tls", false)
	out, err := marshalUseConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	got, err := config.Parse([]byte(out))
	if err != nil {
		t.Fatalf("use output does not parse: %v\n%s", err, out)
	}
	got.Defaults()
	if err := got.Validate(); err != nil {
		t.Fatalf("use output does not validate: %v\n%s", err, out)
	}
	assertLoopbackListeners(t, got)
	if len(got.Subscriptions) != 1 || len(got.Links) != 1 {
		t.Fatalf("subscriptions=%d links=%d, want 1 and 1", len(got.Subscriptions), len(got.Links))
	}
}

// TestUseMergeRoundTripsExample merges nothing into the example config: what
// `use` writes back must parse to the same config, so no field is dropped or
// altered on the way through useConfigFile.
func TestUseMergeRoundTripsExample(t *testing.T) {
	raw, err := os.ReadFile("../../example-config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := loadForMerge(path)
	if cfg.ed == nil {
		t.Fatal("example config was not loaded for merging")
	}
	out, err := marshalUseConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	want, err := config.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	got, err := config.Parse([]byte(out))
	if err != nil {
		t.Fatalf("merged example does not parse: %v\n%s", err, out)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("round trip changed the config\n got: %+v\nwant: %+v", got, want)
	}
}

