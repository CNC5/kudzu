package main

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kudzu/internal/config"
)

// The prompt has no default: it asks until it gets a profile, by number or
// name.
func TestAskVisibility(t *testing.T) {
	in := bufio.NewReader(strings.NewReader("\nmaybe\n3\n"))
	v, err := askVisibility(in, io.Discard)
	if err != nil || v != config.VisibilityDirectOnFault {
		t.Fatalf("%q %v", v, err)
	}
	if v, _ = askVisibility(bufio.NewReader(strings.NewReader("Passive\n")), io.Discard); v != config.VisibilityPassive {
		t.Fatalf("by name: %q", v)
	}
	if _, err = askVisibility(bufio.NewReader(strings.NewReader("")), io.Discard); err == nil {
		t.Fatal("end of input chose a profile")
	}
}

// Setting the profile keeps the rest of the file: comments, other
// diagnostics keys, inline cores.
func TestEnsureVisibilityKeepsTheFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	orig := `apiVersion: kudzu/v1
kind: NodeConfig
metadata: {name: n}
spec:
  # my links
  links: ["vless://00000000-0000-4000-8000-000000000000@a.example:443?security=tls#A"]
  diagnostics:
    controlHosts: ["192.0.2.1:443"]
`
	os.WriteFile(path, []byte(orig), 0o600)
	if err := ensureVisibility(path, "inTunnelHeartbeat"); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Diagnostics.Visibility != config.VisibilityInTunnelHeartbeat || cfg.Diagnostics.ControlHosts[0] != "192.0.2.1:443" {
		t.Fatalf("%+v", cfg.Diagnostics)
	}
	b, _ := os.ReadFile(path)
	if !strings.Contains(string(b), "# my links") {
		t.Errorf("comment lost:\n%s", b)
	}
	// Set already, no flag: untouched (and no prompt off a terminal).
	if err := ensureVisibility(path, ""); err != nil {
		t.Fatal(err)
	}
	if b2, _ := os.ReadFile(path); string(b2) != string(b) {
		t.Error("rewrote a config that has a profile")
	}
	if err := ensureVisibility(path, "loud"); err == nil {
		t.Error("took an unknown profile")
	}
}

func TestPickVisibilityNewConfig(t *testing.T) {
	cfg := &useConfigFile{}
	cfg.backfillDefaults(filepath.Join(t.TempDir(), "config.yaml"))
	addEntry(cfg, nil, "vless://00000000-0000-4000-8000-000000000000@a.example:443?security=tls#A", false)
	pickVisibility(cfg, "directHeartbeat")
	out, err := marshalUseConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c, err := config.Parse([]byte(out))
	if err != nil {
		t.Fatal(err)
	}
	if c.Diagnostics.Visibility != config.VisibilityDirectHeartbeat {
		t.Fatalf("visibility %q in\n%s", c.Diagnostics.Visibility, out)
	}
}
