//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"kudzu/internal/control"
	"kudzu/internal/history"
	"kudzu/internal/postmortem"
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
	if found.Attrs["trigger"] == "" || found.Attrs["evidence"] == "" {
		t.Errorf("the fault lacks its trigger or evidence: %v", found.Attrs)
	}

	// The post-mortem export: the fault with what noticed it, and the
	// failover away from the cut link.
	prefix := filepath.Join(t.TempDir(), "pm")
	out, code = kudzu(t, "history", "export", "--data-dir", d.dir, "--prefix", prefix)
	if code != 0 {
		t.Fatalf("kudzu history export exit %d:\n%s", code, out)
	}
	var rep postmortem.Report
	doc, err := os.ReadFile(prefix + ".json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(doc, &rep); err != nil {
		t.Fatalf("export json: %v\n%s", err, doc)
	}
	var fault *postmortem.Fault
	for i, f := range rep.Faults {
		if f.Cause == "dpi-protocol" && f.Link == "cut" {
			fault = &rep.Faults[i]
		}
	}
	if fault == nil || fault.Trigger == "" || fault.Structured == nil {
		t.Fatalf("no dpi-protocol fault with its trigger and measurements in the export:\n%s", doc)
	}
	failedOver := false
	for _, e := range rep.Events {
		failedOver = failedOver || e.What == "failover" && e.Attrs["from"] == "cut" && e.Attrs["to"] != ""
	}
	if !failedOver || rep.Summary.Failovers == 0 {
		t.Errorf("no failover from the cut link in the export:\n%s", doc)
	}
	md, err := os.ReadFile(prefix + ".md")
	if err != nil || !strings.Contains(string(md), "dpi-protocol at default hop 0") || !strings.Contains(string(md), "## Timeline") {
		t.Errorf("export markdown (%v):\n%s", err, md)
	}
}

// freezeBox forwards connections to upstream until one has carried budget
// bytes either way, then silently drops everything on it: the TSPU volume
// cut-off.
func freezeBox(t *testing.T, upstream string, budget int64) string {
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
				up, err := net.Dial("tcp", upstream)
				if err != nil {
					c.Close()
					return
				}
				t.Cleanup(func() { c.Close(); up.Close() })
				var used atomic.Int64
				pass := func(dst, src net.Conn) {
					buf := make([]byte, 1024)
					for {
						n, err := src.Read(buf)
						if err != nil {
							return
						}
						if used.Add(int64(n)) > budget {
							continue // dropped, no RST
						}
						dst.Write(buf[:n])
					}
				}
				go pass(up, c)
				pass(c, up)
			}()
		}
	}()
	return ln.Addr().String()
}

// Downloads through a hop whose connections freeze after 16 KB are
// diagnosed as a volume cut-off while they hang, and the stall they leave
// fails the hop over (confirmed by the flows: the probe is off here).
func TestDaemonDiagnosesVolumeCutoff(t *testing.T) {
	a, b := startServer(t, "A"), startServer(t, "B")
	box := freezeBox(t, a.Addr(), 16<<10)
	capped := strings.Replace(a.link, a.Addr(), box, 1)
	spec := subscribed(serveSubscription(t, capped, b.link))
	spec["diagnostics"] = map[string]any{"visibility": "directOnFault", "controlHosts": []any{controlHost(t)}}
	d := newDaemon(t, spec)
	d.waitUp("default")
	expectServer(t, d.listeners["http"], "A", 10*time.Second) // small answers fit the budget

	proxy, _ := url.Parse(d.listeners["http"])
	for i := 0; i < 3; i++ {
		c := &http.Client{Timeout: time.Minute, Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}}
		go func() {
			if resp, err := c.Get(dest + bigPath[1:]); err == nil {
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
		}()
	}
	time.Sleep(4 * time.Second) // past cutoffIdle with the downloads hanging

	out, code := kudzu(t, "diag", "--socket", d.socket, "--json")
	if code != 0 {
		t.Fatalf("kudzu diag exit %d:\n%s", code, out)
	}
	var res control.DiagnoseResult
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("diag output: %v\n%s", err, out)
	}
	if res.Fault.Cause != "dpi-volume-cutoff" || res.Fault.Hop != 0 {
		t.Fatalf("diagnosis %+v", res.Fault)
	}
	table, _ := kudzu(t, "history", "--socket", d.socket, "--cause", "dpi-volume-cutoff")
	if !strings.Contains(table, "diagnose") || !strings.Contains(table, "froze after") {
		t.Errorf("history:\n%s", table)
	}
	// Wait without traffic of our own: requests that keep working would keep
	// the route from going silent.
	eventually(t, 30*time.Second, func() error {
		if h := d.chain("default").Hops[0]; h.Index != 1 {
			return fmt.Errorf("hop on link %d", h.Index)
		}
		return nil
	})
	expectServer(t, d.listeners["http"], "B", 10*time.Second)
	table, _ = kudzu(t, "history", "--socket", d.socket, "--cause", "dpi-volume-cutoff")
	if !strings.Contains(table, "trigger: stall") {
		t.Errorf("no stall-triggered fault in the history:\n%s", table)
	}
}
