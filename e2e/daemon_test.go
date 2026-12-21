//go:build e2e

package e2e

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

func subscribed(sub *subscription) map[string]any {
	return map[string]any{"subscriptions": []any{map[string]any{"name": "sub", "url": sub.URL()}}}
}

func TestDaemonServesThroughSubscription(t *testing.T) {
	a, b := startServer(t, "A"), startServer(t, "B")
	d := newDaemon(t, subscribed(serveSubscription(t, a.link, b.link)))
	c := d.waitUp("default")
	if h := c.Hops[0]; h.Index != 0 || h.Size != 2 || h.Core != "xray" {
		t.Errorf("hop = %+v, want index 0 of 2 on xray", h)
	}
	expectServer(t, d.listeners["http"], "A", 10*time.Second)
	expectServer(t, d.listeners["socks"], "A", 10*time.Second)

	out, code := kudzu(t, "status", "--socket", d.socket)
	if code != 0 || !strings.Contains(out, "A") {
		t.Errorf("kudzu status exit %d:\n%s", code, out)
	}
}

func TestDaemonFailsOverWhenServerDies(t *testing.T) {
	a, b := startServer(t, "A"), startServer(t, "B")
	d := newDaemon(t, subscribed(serveSubscription(t, a.link, b.link)))
	d.waitUp("default")
	expectServer(t, d.listeners["http"], "A", 10*time.Second)

	a.Stop()
	// Flows through the dead server close without a byte back; enough of them
	// in a row fail the hop over to B.
	expectServer(t, d.listeners["http"], "B", 60*time.Second)
	if h := d.chain("default").Hops[0]; h.Index != 1 {
		t.Errorf("hop index = %d after failover, want 1", h.Index)
	}
}

func TestDaemonControlActions(t *testing.T) {
	a, b := startServer(t, "A"), startServer(t, "B")
	d := newDaemon(t, subscribed(serveSubscription(t, a.link, b.link)))
	d.waitUp("default")
	expectServer(t, d.listeners["http"], "A", 10*time.Second)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if _, err := d.client().Failover(ctx, "default", 0); err != nil {
		t.Fatalf("failover: %v", err)
	}
	expectServer(t, d.listeners["http"], "B", 30*time.Second)

	if _, err := d.client().Select(ctx, "default", 0, 0); err != nil {
		t.Fatalf("select: %v", err)
	}
	expectServer(t, d.listeners["http"], "A", 30*time.Second)
}

func TestDaemonTwoHopChain(t *testing.T) {
	a, b := startServer(t, "A"), startServer(t, "B")
	d := newDaemon(t, map[string]any{
		"subscriptions": []any{},
		"pools": map[string]any{
			"entry": map[string]any{"links": []any{a.link}},
			"exit":  map[string]any{"links": []any{b.link}},
		},
		"chains": map[string]any{"main": []any{"entry", "exit"}},
	},
		listener{name: "full", typ: "http", route: "main"},
		listener{name: "short", typ: "socks", route: "main/0"},
	)
	c := d.waitUp("main")
	if len(c.Hops) != 2 {
		t.Fatalf("hops = %+v, want 2", c.Hops)
	}
	expectServer(t, d.listeners["full"], "B", 10*time.Second)
	if !strings.Contains(a.AccessLog(), b.Addr()) {
		t.Errorf("entry A did not carry the hop to B (%s):\n%s", b.Addr(), a.AccessLog())
	}
	expectServer(t, d.listeners["short"], "A", 10*time.Second)
}

func TestDaemonFailsClosed(t *testing.T) {
	d := newDaemon(t, subscribed(serveSubscription(t, deadLink(t))))
	// Let the daemon try the link and settle.
	eventually(t, 30*time.Second, func() error {
		_, err := d.status()
		return err
	})
	time.Sleep(3 * time.Second)
	for i := 0; i < 3; i++ {
		if body, err := get(d.listeners["http"]); err == nil {
			t.Fatalf("request with no live link answered %q", body)
		}
	}
	// The unit runs (its core cannot tell the server is gone) but every
	// flow through it is dead.
	if c := d.chain("default"); c.OK != 0 || c.Dead == 0 {
		t.Errorf("chain with no live link counted ok=%d dead=%d", c.OK, c.Dead)
	}
}

func TestDaemonHotReload(t *testing.T) {
	a := startServer(t, "A")
	d := newDaemon(t, subscribed(serveSubscription(t, a.link)))
	d.waitUp("default")
	expectServer(t, d.listeners["http"], "A", 10*time.Second)

	// An invalid file is ignored; the running listeners carry on.
	if err := os.WriteFile(d.config, []byte("apiVersion: kudzu/v1alpha1\nkind: NodeConfig\nspec: {bogus: 1}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Second)
	expectServer(t, d.listeners["http"], "A", 5*time.Second)

	// A valid one adding a listener is applied.
	d.spec["listeners"] = append(d.spec["listeners"].([]any), d.listenerConfig(listener{name: "extra", typ: "socks"}))
	d.writeConfig()
	expectServer(t, d.listeners["extra"], "A", 20*time.Second)
	expectServer(t, d.listeners["http"], "A", 5*time.Second)
}

func TestDaemonStartsFromCache(t *testing.T) {
	a := startServer(t, "A")
	sub := serveSubscription(t, a.link)
	d := newDaemon(t, subscribed(sub))
	d.waitUp("default")
	expectServer(t, d.listeners["http"], "A", 10*time.Second)

	d.stop()
	sub.srv.Close()
	d.start()
	d.waitUp("default")
	expectServer(t, d.listeners["http"], "A", 10*time.Second)
}
