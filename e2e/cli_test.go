//go:build e2e

package e2e

import (
	"path/filepath"
	"strings"
	"testing"
)

// testConfig is a config for `kudzu test`, which reads only cores and dataDir.
func testConfig(t *testing.T) string {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	writeManifest(t, path, map[string]any{
		"cores":   map[string]any{"binaries": map[string]any{"xray": xrayBin}},
		"dataDir": dir,
	})
	return path
}

func TestCLITestOneHop(t *testing.T) {
	a := startServer(t, "A")
	out, code := kudzu(t, "test", "--config", testConfig(t), "--url", dest, a.link)
	if code != 0 || !strings.Contains(out, "OK") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if !strings.Contains(a.AccessLog(), "e2e.invalid:80") {
		t.Errorf("A did not see the request:\n%s", a.AccessLog())
	}
}

func TestCLITestChained(t *testing.T) {
	a, b := startServer(t, "A"), startServer(t, "B")
	out, code := kudzu(t, "test", "--config", testConfig(t), "--url", dest, "--via", a.link, b.link)
	if code != 0 || !strings.Contains(out, "OK") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if !strings.Contains(a.AccessLog(), b.Addr()) {
		t.Errorf("entry A did not carry the hop to B (%s):\n%s", b.Addr(), a.AccessLog())
	}
	if !strings.Contains(b.AccessLog(), "e2e.invalid:80") {
		t.Errorf("exit B did not see the request:\n%s", b.AccessLog())
	}
}

func TestCLITestDeadServerFails(t *testing.T) {
	out, code := kudzu(t, "test", "--config", testConfig(t), "--url", dest, "--timeout", "5s", deadLink(t))
	if code != 1 || !strings.Contains(out, "FAIL") {
		t.Fatalf("exit %d, want 1 with FAIL:\n%s", code, out)
	}
}
