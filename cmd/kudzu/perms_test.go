package main

import (
	"kudzu/internal/config"
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestSkeletonConfigLoadsLoopbackAndPrivate(t *testing.T) {
	root := t.TempDir()
	host := "/etc/kudzu/config.yaml"
	dest := filepath.Join(root, host)
	if err := writeSkeletonConfig(dest, host); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(dest); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v", st.Mode().Perm())
	}
	cfg, err := config.Load(dest)
	if err != nil {
		t.Fatalf("skeleton does not load: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("skeleton does not validate: %v", err)
	}
	assertLoopbackListeners(t, cfg)
	// Paths in the config are the host's, not under the bootstrap root.
	if want := filepath.Dir(host); cfg.DataDir != want {
		t.Fatalf("dataDir = %q, want %q", cfg.DataDir, want)
	}
}

// assertLoopbackListeners fails when an enabled http or socks listener binds
// anything but loopback: the inbounds are unauthenticated.
func assertLoopbackListeners(t *testing.T, cfg *config.Config) {
	t.Helper()
	if len(cfg.EnabledListeners()) == 0 {
		t.Fatal("no enabled listeners")
	}
	for _, l := range cfg.EnabledListeners() {
		if l.Type == config.ListenerTUN {
			continue
		}
		host, _, err := net.SplitHostPort(l.Listen)
		if ip := net.ParseIP(host); err != nil || ip == nil || !ip.IsLoopback() {
			t.Errorf("listener %s binds %q, want loopback", l.Name, l.Listen)
		}
	}
}
