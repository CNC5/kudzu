package postmortem

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"

	"kudzu/internal/control"
	"kudzu/internal/diag"
	"kudzu/internal/history"
)

var t0 = time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)

func at(m int) time.Time { return t0.Add(time.Duration(m) * time.Minute) }

var hop1 = history.Series{Chain: "main", Hop: 1, Pool: "exit", Link: "x1"}

func ev(m int, s history.Series, what, cause string, detail ...string) history.Record {
	return history.Record{Time: at(m), Kind: history.Event, Series: s, What: what, Cause: cause, Detail: detail}
}

// scenario: a fault replaced by another, cleared 5 minutes after the first
// (one incident, with a failover in it); a local hold; a fault with no end.
func scenario() Input {
	snap := diag.SnapshotOf(diag.Evidence{Trigger: "stall", Hop: 1, Hops: 2,
		Prefix: []diag.ProbeResult{{OK: true, Stage: diag.StageDone, TTFB: 90 * time.Millisecond}, {Stage: diag.StageTLS, Outcome: diag.Reset}}})
	f1 := ev(0, hop1, "fault", "dpi-sni-filter", "server (through hop 0): TLS with its SNI reset")
	f1.Confidence, f1.Addr = "high", "203.0.113.7:443"
	f1.Attrs = map[string]string{"trigger": "stall", "hops": "2", "evidence": snap.JSON()}
	fo := ev(1, hop1, "failover", "")
	fo.Attrs = map[string]string{"from": "x1", "to": "x2", "cause": "dpi-sni-filter", "trigger": "stall", "pool": "exit"}
	events := []history.Record{
		f1, fo,
		ev(2, hop1, "fault", "dpi-tls-block"),
		ev(5, hop1, "clear", "dpi-tls-block", "probe ok"),
		ev(20, history.HostSeries, "hold", "link-down"),
		ev(21, history.HostSeries, "recover", "link-down", "local read ok"),
		ev(30, hop1, "fault", "auth-rejected"),
	}
	var samples []history.Record
	for m := -10; m < 60; m++ {
		st := history.Stats{ProbeOK: 4, TTFB: 80 * time.Millisecond, Down: 1 << 20, OK: 10}
		if m >= 0 && m < 5 {
			st = history.Stats{ProbeFail: 4, Dead: 5}
		}
		samples = append(samples, history.Record{Time: at(m), Kind: history.Sample, Series: hop1, Stats: st},
			history.Record{Time: at(m), Kind: history.Sample, Series: history.HostSeries, Stats: history.Stats{GatewayRTT: 2 * time.Millisecond, Quality: 70}})
	}
	return Input{From: at(-10), To: at(60), Step: time.Minute, Events: events, Samples: samples, Node: "node", Version: "v1.2.3"}
}

func TestPair(t *testing.T) {
	rows := Pair(scenario().Events)
	ends := map[int]int{0: 2, 2: 3, 4: 5} // row -> index of its end
	for i, r := range rows {
		want, ok := ends[i]
		switch {
		case !ok && r.End != nil:
			t.Errorf("row %d (%s) ended at %v", i, r.Rec.What, r.End.Time)
		case ok && (r.End == nil || !r.End.Time.Equal(scenario().Events[want].Time)):
			t.Errorf("row %d (%s) end %v, want event %d", i, r.Rec.What, r.End, want)
		}
	}
}

func TestBuild(t *testing.T) {
	rep := Build(scenario())
	if len(rep.Faults) != 4 {
		t.Fatalf("faults %d", len(rep.Faults))
	}
	f1, f2, hold, f3 := rep.Faults[0], rep.Faults[1], rep.Faults[2], rep.Faults[3]
	if f1.ID != "F1" || f1.Outcome.Kind != "replaced" || f1.Outcome.By != "dpi-tls-block" || f1.DurationSeconds != 120 {
		t.Errorf("F1 %+v", f1)
	}
	if f1.Layer != "path" || f1.Trigger != "stall" || f1.Server == "" || f1.Structured == nil || len(f1.Structured.Prefix) != 2 {
		t.Errorf("F1 detail %+v", f1)
	}
	if len(f1.Actions) != 1 || f1.Actions[0].Attrs["to"] != "x2" {
		t.Errorf("F1 actions %+v", f1.Actions)
	}
	// Its samples run from 10 minutes before it to 10 after (its end is
	// sooner than 5 before that).
	if n := len(f1.Samples); n != 21 || !f1.Samples[0].Time.Equal(at(-10)) || f1.Samples[10].ProbeFail != 4 {
		t.Errorf("F1 samples %d from %v", n, f1.Samples[0].Time)
	}
	if f2.Outcome.Kind != "cleared" || f2.Outcome.Reason != "probe ok" || f2.DurationSeconds != 180 {
		t.Errorf("F2 %+v", f2)
	}
	if hold.Kind != "hold" || hold.Outcome.Kind != "recovered" || len(hold.Samples) == 0 || hold.Samples[0].WifiQuality == nil {
		t.Errorf("hold %+v", hold)
	}
	if f3.Outcome.Kind != "unknown" || f3.End != nil {
		t.Errorf("F3 %+v", f3)
	}

	s := rep.Summary
	if s.Faults != 3 || s.Holds != 1 || s.Failovers != 1 || s.HeldSeconds != 60 || s.ByCause["auth-rejected"] != 1 || s.ByLayer["path"] != 2 {
		t.Errorf("summary %+v", s)
	}
	if len(s.Chains) != 1 {
		t.Fatalf("chains %+v", s.Chains)
	}
	c := s.Chains[0]
	// Two incidents (F1+F2, F3); 300s faulty of 4200s; the one that ended
	// took 5 minutes.
	if c.Incidents != 2 || c.FaultSeconds != 300 || math.Abs(c.AvailabilityPct-100*(1-300.0/4200)) > 1e-9 || c.MTTRSeconds != 300 || c.LongestSeconds != 300 {
		t.Errorf("chain %+v", c)
	}
	if rep.Events[0].Fault != "F1" || rep.Events[0].Structured == nil || rep.Events[0].Attrs["evidence"] != "" || !rep.AddressesIncluded {
		t.Errorf("event 0 %+v", rep.Events[0])
	}
	if len(rep.Samples) != 2 || rep.Samples[0].Chain != "" || rep.Samples[1].Chain != "main" || len(rep.Samples[1].Buckets) != 70 {
		t.Errorf("samples %+v", rep.Samples)
	}

	// With the daemon's status, a fault still in force is open.
	in := scenario()
	in.Status = &control.Status{Visibility: "directOnFault", Chains: []control.ChainStatus{{Name: "main",
		Hops: []control.HopStatus{{Pool: "entry"}, {Pool: "exit", Link: "x2", Up: true}}, Fault: &control.Fault{Cause: "auth-rejected"}}}}
	rep = Build(in)
	if f := rep.Faults[3]; f.Outcome.Kind != "open" || f.DurationSeconds != 1800 {
		t.Errorf("open F3 %+v", f)
	}
	if len(rep.Topology) != 1 || rep.Topology[0].Hops[1].Link != "x2" || rep.Visibility != "directOnFault" {
		t.Errorf("topology %+v", rep.Topology)
	}
}

// Only keeps one fault and what surrounds it.
func TestBuildOnly(t *testing.T) {
	in := scenario()
	in.Only = Key(in.Events[2])
	rep := Build(in)
	if len(rep.Faults) != 1 || rep.Faults[0].Cause != "dpi-tls-block" {
		t.Fatalf("faults %+v", rep.Faults)
	}
	for _, e := range rep.Events {
		if e.Time.Before(at(-8)) || e.Time.After(at(10)) {
			t.Errorf("event %s at %v outside the fault's window", e.What, e.Time)
		}
	}
	if b := rep.Samples[1].Buckets; !b[0].Time.Equal(at(-8)) || !b[len(b)-1].Time.Equal(at(10)) {
		t.Errorf("samples %v .. %v", b[0].Time, b[len(b)-1].Time)
	}
}

func TestWriters(t *testing.T) {
	rep := Build(scenario())
	var j bytes.Buffer
	if err := rep.WriteJSON(&j); err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(j.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc["apiVersion"] != "kudzu/v1" || doc["kind"] != "HealthReport" {
		t.Errorf("envelope %v %v", doc["apiVersion"], doc["kind"])
	}
	f0 := doc["faults"].([]any)[0].(map[string]any)
	if f0["outcome"].(map[string]any)["kind"] != "replaced" || f0["structured"].(map[string]any)["trigger"] != "stall" {
		t.Errorf("fault 0 %v", f0)
	}

	var md bytes.Buffer
	if err := rep.WriteMarkdown(&md); err != nil {
		t.Fatal(err)
	}
	out := md.String()
	for _, want := range []string{
		"# kudzu health report: node", "kudzu v1.2.3", "| Faults | 3 |", "| main | 3 | 2 | 5m | 92.86% | 5m | 5m | 1 |",
		"| dpi-sni-filter | path | 1 |", "| auth-rejected | hop | 1 | the server refuses the credential |", "## Timeline", "| 2026-12-20 10:01:00 | main hop 1 | failover |  | x1 → x2; cause dpi-sni-filter; trigger stall |",
		"### F1 · dpi-sni-filter at main hop 1 · 2026-12-20 10:00:00 · 2m", "replaced after 2m by a new diagnosis: dpi-tls-block",
		"- **Noticed by:** stall", "**Prefix probes**", "| 0-1 | fail | tls | reset |", "**While it lasted**", "▲",
		"held 1m, the local network recovered (local read ok)", "no end recorded",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("markdown lacks %q", want)
		}
	}
	if t.Failed() {
		t.Log(out)
	}
}

// fakeSource answers queries from records held in memory.
type fakeSource struct {
	recs    []history.Record
	queries []control.HistoryQuery
}

func (f *fakeSource) History(_ context.Context, q control.HistoryQuery) ([]history.Record, error) {
	f.queries = append(f.queries, q)
	var out []history.Record
	for _, r := range f.recs {
		if r.Kind.String() == q.Kind && (q.Hop == nil || r.Series.Hop == *q.Hop) && !r.Time.Before(q.From) && !r.Time.After(q.To) {
			out = append(out, r)
		}
	}
	return history.Downsample(out, q.Step), nil
}

// A span longer than a day samples coarser, and fetches each fault's
// window by the minute.
func TestCollect(t *testing.T) {
	in := scenario()
	src := &fakeSource{recs: append(in.Events, in.Samples...)}
	got, err := Collect(context.Background(), src, at(-3*24*60), at(60), "")
	if err != nil {
		t.Fatal(err)
	}
	if got.Step != StepFor(3*24*time.Hour+70*time.Minute) || got.Step <= time.Minute {
		t.Fatalf("step %v", got.Step)
	}
	// Events, samples, the samples as recorded once per run of overlapping
	// fault windows (F1 and F2 overlap), then one window per fault or hold.
	if len(src.queries) != 2+3+4 || len(got.Windows) != 4 {
		t.Fatalf("%d queries, %d windows", len(src.queries), len(got.Windows))
	}
	for _, q := range src.queries[2:5] {
		if q.Step != 0 {
			t.Errorf("fine query step %v", q.Step)
		}
	}
	f1 := Build(got).Faults[0]
	if len(f1.Samples) != 21 {
		t.Errorf("F1 has %d minute samples", len(f1.Samples))
	}
	// FineBefore it to FineAfter its end (F2, at 2): minutes -2..3.
	if len(f1.Fine) != 6 || !f1.Fine[0].Time.Equal(at(-2)) {
		t.Errorf("F1 fine samples %+v", f1.Fine)
	}
	if StepFor(time.Hour) != time.Minute || StepFor(30*24*time.Hour) != 30*time.Minute {
		t.Errorf("StepFor")
	}
}

// Faults count from their onset, overlapping ones once; availability is
// over what the history covers; the report says which builds recorded it
// and where its counts fall short.
func TestOnsetCoverageNotes(t *testing.T) {
	fault := func(m int, onset time.Duration) history.Record {
		r := ev(m, hop1, "fault", "dpi-tls-block")
		r.Attrs = map[string]string{"trigger": "stall", "onset": at(m).Add(-onset).Format(time.RFC3339Nano)}
		return r
	}
	start := ev(-10, history.HostSeries, "start", "")
	start.Attrs = map[string]string{"version": "v9"}
	events := []history.Record{
		start,
		fault(10, time.Minute), ev(12, hop1, "clear", "dpi-tls-block", "user traffic"),
		ev(30, hop1, "fault", "dpi-volume-cutoff"), ev(31, hop1, "clear", "dpi-volume-cutoff", "probe"),
		fault(40, 30*time.Second), fault(41, 30*time.Second), ev(42, hop1, "clear", "dpi-tls-block", "user traffic"),
	}
	x2 := hop1
	x2.Link = "x2"
	samples := []history.Record{
		{Time: at(-10), Kind: history.Sample, Series: hop1},
		{Time: at(50), Kind: history.Sample, Series: x2},
	}
	rep := Build(Input{From: at(-60), To: at(60), Step: time.Minute, Events: events, Samples: samples,
		Version: "v1", Status: &control.Status{Version: "v9"}})
	if rep.KudzuVersion != "v9" || rep.ExporterVersion != "v1" {
		t.Errorf("versions %q %q", rep.KudzuVersion, rep.ExporterVersion)
	}
	if len(rep.Builds) != 1 || rep.Builds[0].Version != "v9" || !rep.Builds[0].Time.Equal(at(-10)) {
		t.Errorf("builds %+v", rep.Builds)
	}
	if c := rep.Coverage; c == nil || !c.From.Equal(at(-10)) || !c.To.Equal(at(50)) {
		t.Errorf("coverage %+v", c)
	}
	f1 := rep.Faults[0]
	if f1.Onset == nil || !f1.Onset.Equal(at(9)) || f1.DurationSeconds != 180 {
		t.Errorf("F1 onset %v, %vs", f1.Onset, f1.DurationSeconds)
	}
	c := rep.Summary.Chains[0]
	// 3m + 1m + 39:30-42:00 merged.
	if c.FaultSeconds != 390 || c.Incidents != 3 || c.MTTRSeconds != 130 || c.LongestSeconds != 180 {
		t.Errorf("chain %+v", c)
	}
	if want := 100 * (1 - 390.0/4200); math.Abs(c.AvailabilityPct-want) > 1e-9 {
		t.Errorf("availability %v, want %v", c.AvailabilityPct, want)
	}
	notes := strings.Join(rep.Summary.Notes, "\n")
	for _, w := range []string{"the history starts at 2026-12-20 09:50:00 UTC, 50m after the span", "1 of 4 faults were recorded by an older kudzu build", "1 faults have no recorded onset"} {
		if !strings.Contains(notes, w) {
			t.Errorf("notes lack %q:\n%s", w, notes)
		}
	}
	if s := rep.Samples[0]; strings.Join(s.Links, ",") != "x1,x2" {
		t.Errorf("series links %v", s.Links)
	}
	var md bytes.Buffer
	if err := rep.WriteMarkdown(&md); err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"(exported by v1)", "| Daemon started | 2026-12-20 09:50:00 UTC, kudzu v9 |", "> **Note:**", "- **Began:** 2026-12-20 10:09:00, 1m before the diagnosis"} {
		if !strings.Contains(md.String(), w) {
			t.Errorf("markdown lacks %q", w)
		}
	}
}
