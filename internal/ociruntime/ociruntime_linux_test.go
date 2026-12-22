package ociruntime

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestNetnsOwner(t *testing.T) {
	self, err := netnsID(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	child := exec.Command("sleep", "30")
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { child.Process.Kill(); child.Wait() })
	if id, err := netnsID(child.Process.Pid); err != nil || id != self {
		t.Fatalf("child netns = %v (%v), want %v", id, err, self)
	}

	dir := t.TempDir()
	touch := func(pid int) {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("sidecar-%d.json", pid)), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if got := netnsOwner(dir, os.Getpid(), self); got != 0 {
		t.Fatalf("empty dir: owner = %d", got)
	}
	touch(os.Getpid())
	if got := netnsOwner(dir, os.Getpid(), self); got != 0 {
		t.Fatalf("own conf counted as owner: %d", got)
	}
	touch(1 << 30) // no such pid
	if got := netnsOwner(dir, os.Getpid(), self); got != 0 {
		t.Fatalf("dead pid counted as owner: %d", got)
	}
	touch(child.Process.Pid)
	if got := netnsOwner(dir, os.Getpid(), self); got != child.Process.Pid {
		t.Fatalf("owner = %d, want %d", got, child.Process.Pid)
	}
	if got := netnsOwner(dir, os.Getpid(), nsID{dev: self.dev, ino: self.ino + 1}); got != 0 {
		t.Fatalf("other netns: owner = %d", got)
	}
}
