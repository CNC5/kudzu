//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"kudzu/internal/history"
)

// middlebox stands in front of nothing: it accepts every connection, swallows
// what the client sends and resets it, the way DPI kills a protocol it has
// recognised while the server's port stays open.
func middlebox(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				c.SetReadDeadline(time.Now().Add(time.Second))
				io.Copy(io.Discard, c)
				c.(*net.TCPConn).SetLinger(0)
				c.Close()
			}()
		}
	}()
	return ln.Addr().String()
}

// controlHost is a local stand-in for the internet past the router, so the
// diagnosis never leaves the machine.
func controlHost(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	return ln.Addr().String()
}

// A hop whose server's port answers but whose tunnel is cut is diagnosed as
// DPI on the protocol, failed over, and the diagnosis outlives the daemon in
// its history.
func TestDaemonDiagnosesAndRecords(t *testing.T) {
	box := middlebox(t)
	b := startServer(t, "B")
	cut := fmt.Sprintf("vless://%s@%s?security=none&type=tcp#cut", uuid(), box)
	spec := subscribed(serveSubscription(t, cut, b.link))
	spec["diagnostics"] = map[string]any{"visibility": "directOnFault", "controlHosts": []any{controlHost(t)}}
	d := newDaemon(t, spec)
	d.waitUp("default")

	// Flows through the cut hop get nothing back; enough of them fail it
	// over to B.
	expectServer(t, d.listeners["http"], "B", 90*time.Second)

	out, code := kudzu(t, "status", "--socket", d.socket)
	if code != 0 || !strings.Contains(out, "visibility:    directOnFault") || !strings.Contains(out, "local:") {
		t.Errorf("kudzu status exit %d:\n%s", code, out)
	}
	d.stop()

	out, code = kudzu(t, "history", "--data-dir", d.dir, "--kind", "event", "-o", "json")
	if code != 0 {
		t.Fatalf("kudzu history exit %d:\n%s", code, out)
	}
	var recs []history.Record
	if err := json.Unmarshal([]byte(out), &recs); err != nil {
		t.Fatalf("history output: %v\n%s", err, out)
	}
	var found *history.Record
	for i, r := range recs {
		if r.What == "fault" && r.Series.Link == "cut" {
			found = &recs[i]
		}
	}
	if found == nil || found.Cause != "dpi-protocol" || found.Series.Hop != 0 || found.Addr != box {
		t.Fatalf("no dpi-protocol fault on the cut hop in the history:\n%s", out)
	}
	table, _ := kudzu(t, "history", "--data-dir", d.dir, "--cause", "dpi-protocol")
	if !strings.Contains(table, "dpi-protocol") || !strings.Contains(table, "default hop 0 (cut)") {
		t.Errorf("history table:\n%s", table)
	}
}
