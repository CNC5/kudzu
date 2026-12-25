package daemon

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"kudzu/internal/config"
	"kudzu/internal/control"
	"kudzu/internal/diag"
	"kudzu/internal/history"
)

// routerDown is a Wi-Fi laptop whose router stopped answering.
func routerDown(context.Context, string, bool) diag.LocalEvidence {
	return diag.LocalEvidence{Checked: true, Iface: "wlan0", Wireless: true, Oper: "up", Quality: 40,
		Gateway: "192.168.1.1", Neigh: "FAILED"}
}

func healthy(context.Context, string, bool) diag.LocalEvidence {
	return diag.LocalEvidence{Checked: true, Iface: "wlan0", Oper: "up", Quality: -1, Gateway: "192.168.1.1", Neigh: "REACHABLE"}
}

// failoverNow runs one failover of the main chain to its verdict.
func failoverNow(t *testing.T, d *Daemon, f failReq) {
	t.Helper()
	out := make(chan localized, 1)
	d.failover(context.Background(), f, out)
	select {
	case l := <-out:
		d.verdict(context.Background(), l)
	case <-time.After(5 * time.Second):
		t.Fatal("no verdict")
	}
}

// A local fault holds failover: the hop keeps its link, its pool is not
// refreshed, later triggers and core exits do nothing; once the local
// network is back the hold lifts and the probe is nudged.
func TestLocalFaultHoldsFailover(t *testing.T) {
	d, _ := chainDaemon(t, map[string][]string{"p": {"a", "b"}}, "p")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d.start(ctx)
	localPoll = 10 * time.Millisecond
	defer func() { localPoll = 2 * time.Second }()
	var back atomic.Bool
	d.localCheck = func(ctx context.Context, s string, a bool) diag.LocalEvidence {
		if back.Load() {
			return healthy(ctx, s, a)
		}
		return routerDown(ctx, s, a)
	}

	failoverNow(t, d, failReq{chain: "main", upTo: -1, trigger: "stall"})
	h := d.held.Load()
	if h == nil || h.diag.Cause != diag.GatewayUnreachable {
		t.Fatalf("held = %+v", h)
	}
	if got := strings.Join(d.running(), ","); got != "a" {
		t.Fatalf("failed over while held: %s", got)
	}
	select {
	case p := <-d.refreshCh:
		t.Fatalf("refreshed pool %q while held", p)
	default:
	}
	// Held: a new trigger starts nothing, and a core that keeps exiting
	// stays on its link.
	d.failover(ctx, failReq{chain: "main", upTo: -1}, make(chan localized, 1))
	if d.main().localizing {
		t.Fatal("investigating while held")
	}
	for i := 0; i < deathLimit+1; i++ {
		d.onDeath(ctx, hopDeath{hopRef: hopRef{"main", 0}, unit: d.main().hops[0].unit})
	}
	if got := strings.Join(d.running(), ","); got != "a" {
		t.Fatalf("core exits failed over while held: %s", got)
	}
	st := d.localStatus(false)
	if st == nil || !st.Held || st.Hold.Cause != "gateway-unreachable" || st.Iface != "wlan0" {
		t.Fatalf("status %+v", st)
	}

	// The watcher sees the router back.
	back.Store(true)
	select {
	case <-d.recoverCh:
	case <-time.After(5 * time.Second):
		t.Fatal("watcher never reported the local network back")
	}
	// The nudge would wake the probe; stop it to see the nudge.
	d.main().stopProbe()
	time.Sleep(10 * time.Millisecond)
	d.endHold("test")
	if d.held.Load() != nil {
		t.Fatal("still held")
	}
	select {
	case <-d.main().nudge:
	default:
		t.Fatal("probe not nudged")
	}
	// Failover works again.
	failoverNow(t, d, failReq{chain: "main", upTo: -1})
	if got := strings.Join(d.running(), ","); got != "b" {
		t.Fatalf("running %s after recovery", got)
	}
}

func TestHoldOff(t *testing.T) {
	d, _ := chainDaemon(t, map[string][]string{"p": {"a", "b"}}, "p")
	off := false
	d.config().Diagnostics.HoldOnLocalFault = &off
	d.start(context.Background())
	d.localCheck = routerDown
	failoverNow(t, d, failReq{chain: "main", upTo: -1})
	if d.held.Load() != nil || strings.Join(d.running(), ",") != "b" {
		t.Fatalf("held %v, running %v", d.held.Load(), d.running())
	}
	if f := d.main().fault.Load(); f == nil || f.Cause != diag.GatewayUnreachable {
		t.Fatalf("fault %+v", f)
	}
}

// The passive profile sends nothing: no prefix probes, the route's last hop
// takes the blame.
func TestPassiveSendsNoProbes(t *testing.T) {
	d, _ := chainDaemon(t, map[string][]string{"a": {"a1", "a2"}, "b": {"b1", "b2"}}, "a", "b")
	d.config().Diagnostics.Visibility = config.VisibilityPassive
	d.start(context.Background())
	d.probeHop = func(context.Context, string, int) diag.ProbeResult {
		t.Error("passive profile probed a prefix")
		return diag.ProbeResult{}
	}
	var active []bool
	d.localCheck = func(_ context.Context, _ string, a bool) diag.LocalEvidence {
		active = append(active, a)
		return diag.LocalEvidence{Quality: -1}
	}
	failoverNow(t, d, failReq{chain: "main", upTo: -1})
	if got := strings.Join(d.running(), ","); got != "a1,b2" {
		t.Fatalf("running %s", got)
	}
	for _, a := range active {
		if a {
			t.Error("passive profile read the local network actively")
		}
	}
}

// recordedEvents opens a history for d (before d.start) and returns a func
// reading back its events as "what:attr=value,..." of the attrs named.
func recordedEvents(t *testing.T, d *Daemon, attrs ...string) func() []string {
	t.Helper()
	d.config().DataDir = t.TempDir()
	d.openHistory(d.config())
	return func() []string {
		t.Helper()
		d.hist.Load().Flush()
		r, err := history.OpenReadOnly(filepath.Join(d.config().DataDir, "history"))
		if err != nil {
			t.Fatal(err)
		}
		recs, _, err := r.Query(history.Query{Kinds: []history.Kind{history.Event}})
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, e := range recs {
			var kv []string
			for _, a := range attrs {
				if v, ok := e.Attrs[a]; ok {
					kv = append(kv, a+"="+v)
				}
			}
			out = append(out, e.What+":"+strings.Join(kv, ","))
		}
		return out
	}
}

// Diagnoses, holds and their end are kept in the history, and a fault
// clears once traffic works.
func TestDiagnosisHistory(t *testing.T) {
	d, _ := chainDaemon(t, map[string][]string{"p": {"a", "b"}}, "p")
	d.config().DataDir = t.TempDir()
	d.openHistory(d.config())
	d.start(context.Background())

	d.localCheck = routerDown
	failoverNow(t, d, failReq{chain: "main", upTo: -1, trigger: "probe"})
	d.endHold("test")
	d.localCheck = healthy
	failoverNow(t, d, failReq{chain: "main", upTo: -1, trigger: "dead-flows"})
	d.clearFault(d.main(), "probe")
	if d.main().fault.Load() != nil {
		t.Fatal("fault not cleared")
	}
	h := d.hist.Load()
	h.Flush()
	r, err := history.OpenReadOnly(filepath.Join(d.config().DataDir, "history"))
	if err != nil {
		t.Fatal(err)
	}
	recs, _, err := r.Query(history.Query{Kinds: []history.Kind{history.Event}})
	if err != nil {
		t.Fatal(err)
	}
	var whats []string
	for _, e := range recs {
		whats = append(whats, e.What+":"+e.Cause)
	}
	want := "fault:gateway-unreachable,hold:gateway-unreachable,recover:gateway-unreachable,fault:unknown,failover:,clear:unknown"
	if got := strings.Join(whats, ","); got != want {
		t.Fatalf("events %s\nwant   %s", got, want)
	}
	fault := recs[3]
	if s := fault.Series; s.Chain != "main" || s.Hop != 0 || s.Link == "" {
		t.Errorf("fault series %+v", s)
	}
	// A diagnosis keeps its trigger and structured evidence.
	if fault.Attrs["trigger"] != "dead-flows" || fault.Attrs["hops"] != "1" {
		t.Errorf("fault attrs %v", fault.Attrs)
	}
	if snap, err := diag.ParseSnapshot(fault.Attrs["evidence"]); err != nil || snap.Trigger != "dead-flows" || snap.Local == nil {
		t.Errorf("fault evidence %q: %+v, %v", fault.Attrs["evidence"], snap, err)
	}
	if recs[1].Attrs["trigger"] != "probe" {
		t.Errorf("hold attrs %v", recs[1].Attrs)
	}
	// The failover names the links it left and took, under the old one.
	fo := recs[4]
	if fo.Series.Link != "a" || fo.Attrs["from"] != "a" || fo.Attrs["to"] != "b" || fo.Attrs["fromIndex"] != "0" || fo.Attrs["toIndex"] != "1" ||
		fo.Attrs["cause"] != "unknown" || fo.Attrs["trigger"] != "dead-flows" || fo.Attrs["pool"] != "p" {
		t.Errorf("failover %+v", fo)
	}
}

// /history serves the records, without server addresses unless the reader
// owns the daemon; /diagnose reports without failing anything over.
func TestHistoryAndDiagnoseEndpoints(t *testing.T) {
	d, _ := chainDaemon(t, map[string][]string{"p": {"a", "b"}}, "p")
	d.config().DataDir = t.TempDir()
	d.openHistory(d.config())
	d.start(context.Background())
	d.localCheck = routerDown
	mux := d.controlMux()
	stranger, me := os.Geteuid()+4242, os.Geteuid()

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, asPeer(httptest.NewRequest("POST", "/diagnose", nil), me))
	var res control.DiagnoseResult
	if err := json.Unmarshal(rec.Body.Bytes(), &res); rec.Code != 200 || err != nil {
		t.Fatalf("diagnose: %d %s", rec.Code, rec.Body)
	}
	if res.Chain != "main" || res.Fault.Cause != "gateway-unreachable" || res.Local == nil || res.Local.Iface != "wlan0" {
		t.Fatalf("diagnose: %+v", res)
	}
	if got := strings.Join(d.running(), ","); got != "a" || d.held.Load() != nil {
		t.Fatalf("diagnose acted: running %s, held %v", got, d.held.Load())
	}

	d.record(history.Record{Kind: history.Event, Series: d.seriesOf(d.main(), 0), What: "fault",
		Cause: "server-unreachable", Addr: "203.0.113.9:443"})
	get := func(path string, uid int) []history.Record {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, asPeer(httptest.NewRequest("GET", path, nil), uid))
		if rec.Code != 200 {
			t.Fatalf("%s: %d %s", path, rec.Code, rec.Body)
		}
		var out []history.Record
		json.Unmarshal(rec.Body.Bytes(), &out)
		return out
	}
	if r := get("/history?cause=server-unreachable", me); len(r) != 1 || r[0].Addr != "203.0.113.9:443" {
		t.Errorf("owner: %+v", r)
	}
	if r := get("/history?cause=server-unreachable", stranger); len(r) != 1 || r[0].Addr != "" {
		t.Errorf("stranger: %+v", r)
	}
	if r := get("/history?kind=event", stranger); len(r) != 2 || r[0].What != "diagnose" {
		t.Errorf("events: %+v", r)
	}
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/history?cause=bogus", nil))
	if rec.Code != 400 {
		t.Errorf("bad cause: %d", rec.Code)
	}
}
