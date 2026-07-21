package main

import (
	"kudzu/internal/config"
	"os"
	"path/filepath"
	"testing"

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

func TestBackfillPreservesExistingListen(t *testing.T) {
	cfg := &useConfigFile{Listen: config.ListenConfig{HTTP: "0.0.0.0:9999"}}
	cfg.backfillDefaults("/etc/kudzu/config.yaml")
	if cfg.Listen.HTTP != "0.0.0.0:9999" {
		t.Errorf("backfill overwrote a set listen: %q", cfg.Listen.HTTP)
	}
	if cfg.Listen.SOCKS5 == "" {
		t.Errorf("backfill should fill the empty socks5 listen")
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
