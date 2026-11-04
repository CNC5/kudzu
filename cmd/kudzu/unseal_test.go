package main

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestDaemonRunning(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "k.sock")
	if daemonRunning(sock) {
		t.Errorf("missing socket must not count as a running daemon")
	}
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	if !daemonRunning(sock) {
		t.Errorf("listening socket must count as a running daemon")
	}
	// Closing the listener leaves the socket file behind, as an unclean exit does.
	l.Close()
	if _, err := os.Stat(sock); err == nil && daemonRunning(sock) {
		t.Errorf("stale socket file must not count as a running daemon")
	}
}
