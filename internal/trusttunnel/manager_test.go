package trusttunnel

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"kudzu/internal/link"
)

// fakeClient installs a stand-in trusttunnel_client that records its pid and
// sleeps, and returns the binary path and a func listing recorded pids.
func fakeClient(t *testing.T) (string, func() []int) {
	t.Helper()
	dir := t.TempDir()
	pidFile := filepath.Join(dir, "pids")
	bin := filepath.Join(dir, "trusttunnel_client")
	script := "#!/bin/sh\necho $$ >> " + pidFile + "\nexec sleep 60\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin, func() []int {
		data, _ := os.ReadFile(pidFile)
		var pids []int
		for _, f := range strings.Fields(string(data)) {
			if p, err := strconv.Atoi(f); err == nil {
				pids = append(pids, p)
			}
		}
		return pids
	}
}

func alive(pid int) bool { return syscall.Kill(pid, 0) == nil }

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestManagerActivateDrainRestart(t *testing.T) {
	bin, pids := fakeClient(t)
	m := NewManager(func() (string, error) { return bin, nil }, "info")
	m.portWait = 0 // the fake never binds its SOCKS port

	a := ttLink()
	b := ttLink()
	b.Host = "5.6.7.8"

	if err := m.Activate(t.Context(), a, 0); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "client A", func() bool { return len(pids()) == 1 })
	pidA := pids()[0]

	// Re-activating the same link must not spawn another client.
	if err := m.Activate(t.Context(), a, 0); err != nil {
		t.Fatal(err)
	}

	// Switching to B starts B now and stops A only after the drain.
	if err := m.Activate(t.Context(), b, 300*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "client B", func() bool { return len(pids()) == 2 })
	pidB := pids()[1]
	if !alive(pidA) {
		t.Error("client A stopped before the drain elapsed")
	}
	waitFor(t, "client A to stop after drain", func() bool { return !alive(pidA) })

	// An unexpected exit is restarted by the supervisor.
	syscall.Kill(pidB, syscall.SIGKILL)
	waitFor(t, "client B restart", func() bool { return len(pids()) == 3 })
	pidB2 := pids()[2]

	m.Stop()
	if alive(pidB2) {
		t.Error("Stop left the active client running")
	}
	if _, ok := m.Port(&link.ProxyLink{Protocol: "ss"}); ok {
		t.Error("non-tt link should have no port")
	}
}
