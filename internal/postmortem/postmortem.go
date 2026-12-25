// Package postmortem turns the recorded health history into a report for
// after-the-fact analysis: a JSON document for tools and a Markdown one for
// people, both built from the same Report. `kudzu history export` and the
// TUI's Health tab write them.
package postmortem

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"time"

	"kudzu/internal/control"
	"kudzu/internal/diag"
	"kudzu/internal/history"
)

const (
	// Before and After are how far around a fault its samples reach (past
	// its end, After).
	Before = 10 * time.Minute
	After  = 5 * time.Minute
	// maxWindows caps the per-fault sample fetches when the span's buckets
	// are coarser than a minute, and the fetches of fine samples.
	maxWindows = 100
	// FineBefore and FineAfter are how far around a fault (past its end,
	// FineAfter) its samples are kept as recorded, unbucketed.
	FineBefore = 2 * time.Minute
	FineAfter  = time.Minute
)

// Row is one recorded event and, for a fault or a hold, the event that
// ended it (nil: none in the history read).
type Row struct {
	Rec history.Record
	End *history.Record
}

// Pair gives every event (oldest first) its end: a fault ends at its
// chain's next clear or fault (which replaces it), a hold at the next
// recover.
func Pair(recs []history.Record) []Row {
	rows := make([]Row, len(recs))
	for i, r := range recs {
		rows[i].Rec = r
		var ends func(history.Record) bool
		switch r.What {
		case "fault":
			ends = func(e history.Record) bool {
				return e.Series.Chain == r.Series.Chain && (e.What == "clear" || e.What == "fault")
			}
		case "hold":
			ends = func(e history.Record) bool { return e.What == "recover" }
		default:
			continue
		}
		for _, e := range recs[i+1:] {
			if ends(e) {
				rows[i].End = &e
				break
			}
		}
	}
	return rows
}

// Key names an event, for the samples fetched around it.
func Key(r history.Record) string {
	return fmt.Sprintf("%d/%s/%d/%s", r.Time.UnixNano(), r.Series.Chain, r.Series.Hop, r.What)
}

// Open reports whether a fault or hold with no end is still in force by s
// (nil: unknown, so not open).
func (r Row) Open(s *control.Status) bool {
	if r.End != nil || s == nil {
		return false
	}
	switch r.Rec.What {
	case "fault":
		c := s.Chain(r.Rec.Series.Chain)
		return c != nil && c.Fault != nil && c.Fault.Cause == r.Rec.Cause
	case "hold":
		return s.Local != nil && s.Local.Held
	}
	return false
}

// Window is the span of samples a fault's analysis shows: Before it to
// After its end (to until while open).
func (r Row) Window(open bool, until time.Time) (from, to time.Time) {
	from, to = r.Rec.Time.Add(-Before), r.Rec.Time.Add(Before)
	switch {
	case r.End != nil:
		if t := r.End.Time.Add(After); t.After(to) {
			to = t
		}
	case open:
		to = until
	}
	if to.After(until) {
		to = until
	}
	return from, to
}

// Source is where the history comes from: the daemon (*control.Client) or
// its files.
type Source interface {
	History(ctx context.Context, q control.HistoryQuery) ([]history.Record, error)
}

// Input is what a report is built from.
type Input struct {
	From, To time.Time
	// Step is the samples' bucket length.
	Step            time.Duration
	Events, Samples []history.Record
	// Windows are finer samples around faults, by Key, when Step is
	// coarser than a minute.
	Windows map[string][]history.Record
	// Fine are the samples as recorded (unbucketed) around the faults.
	Fine []history.Record
	// Status is the daemon's, when it answered (nil: read from files).
	Status *control.Status
	// Node and Version name the node and the exporting kudzu build (the
	// daemon's comes from Status).
	Node, Version string
	// Only keeps a single fault (its Key), with what surrounds it.
	Only string
}

// StepFor is the sample bucket for a span: a minute up to a day, else as
// many buckets as a day has minutes.
func StepFor(span time.Duration) time.Duration {
	if span <= 24*time.Hour {
		return time.Minute
	}
	return (span / 1440).Truncate(time.Minute)
}

// Collect reads what a report of [from, to] needs from src.
func Collect(ctx context.Context, src Source, from, to time.Time, chain string) (Input, error) {
	in := Input{From: from, To: to, Step: StepFor(to.Sub(from))}
	var err error
	if in.Events, err = src.History(ctx, control.HistoryQuery{From: from, To: to, Chain: chain, Kind: "event"}); err != nil {
		return in, err
	}
	if in.Samples, err = src.History(ctx, control.HistoryQuery{From: from, To: to, Chain: chain, Kind: "sample", Step: in.Step}); err != nil {
		return in, err
	}
	if err := collectFine(ctx, src, &in, chain); err != nil {
		return in, err
	}
	if in.Step <= time.Minute {
		return in, nil
	}
	in.Windows = map[string][]history.Record{}
	for _, r := range Pair(in.Events) {
		if !isFault(r.Rec.What) || len(in.Windows) >= maxWindows {
			continue
		}
		wf, wt := r.Window(r.End == nil, to)
		s := r.Rec.Series
		hop := s.Hop
		smp, err := src.History(ctx, control.HistoryQuery{From: wf, To: wt, Chain: s.Chain, Hop: &hop, Kind: "sample", Step: time.Minute})
		if err != nil {
			return in, err
		}
		in.Windows[Key(r.Rec)] = smp
	}
	return in, nil
}

// collectFine reads the samples as recorded around every fault, one query
// per run of overlapping windows.
func collectFine(ctx context.Context, src Source, in *Input, chain string) error {
	var spans [][2]time.Time
	for _, r := range Pair(in.Events) {
		if !isFault(r.Rec.What) {
			continue
		}
		wf, wt := r.fineWindow(r.End == nil, in.To)
		if n := len(spans); n > 0 && !wf.After(spans[n-1][1]) {
			if wt.After(spans[n-1][1]) {
				spans[n-1][1] = wt
			}
			continue
		}
		spans = append(spans, [2]time.Time{wf, wt})
	}
	for i, sp := range spans {
		if i >= maxWindows {
			break
		}
		smp, err := src.History(ctx, control.HistoryQuery{From: sp[0], To: sp[1], Chain: chain, Kind: "sample"})
		if err != nil {
			return err
		}
		in.Fine = append(in.Fine, smp...)
	}
	return nil
}

// fineWindow is the span of a fault's samples kept as recorded: FineBefore
// its onset (else start) to FineAfter its end.
func (r Row) fineWindow(open bool, until time.Time) (from, to time.Time) {
	start := r.Rec.Time
	if t, ok := onsetOf(r.Rec); ok {
		start = t
	}
	from, to = start.Add(-FineBefore), r.Rec.Time.Add(FineAfter)
	switch {
	case r.End != nil:
		to = r.End.Time.Add(FineAfter)
	case open:
		to = until
	}
	if to.After(until) {
		to = until
	}
	return from, to
}

// onsetOf is when what a fault's trigger noticed began, when recorded.
func onsetOf(r history.Record) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339Nano, r.Attrs["onset"])
	if err != nil || !t.Before(r.Time) {
		return time.Time{}, false
	}
	return t, true
}

func isFault(what string) bool { return what == "fault" || what == "hold" }

// Report is a post-mortem of a span of the history.
type Report struct {
	APIVersion  string    `json:"apiVersion"`
	Kind        string    `json:"kind"`
	GeneratedAt time.Time `json:"generatedAt"`
	Node        string    `json:"node,omitempty"`
	// KudzuVersion is the daemon's build when it answered, else the
	// exporter's; ExporterVersion the exporter's when they differ.
	KudzuVersion    string `json:"kudzuVersion,omitempty"`
	ExporterVersion string `json:"exporterVersion,omitempty"`
	Span            Span   `json:"span"`
	// Coverage is the time the history read actually covers (absent: it
	// holds nothing in the span).
	Coverage *Coverage `json:"coverage,omitempty"`
	// Builds are the daemon starts in the span and the build each ran.
	Builds            []DaemonStart `json:"builds,omitempty"`
	Visibility        string        `json:"visibility,omitempty"`
	AddressesIncluded bool          `json:"addressesIncluded"`
	// Topology and Local are the daemon's state as the report was made
	// (absent when it was read from files).
	Topology []Chain              `json:"topology,omitempty"`
	Local    *control.LocalHealth `json:"local,omitempty"`
	Summary  Summary              `json:"summary"`
	Faults   []Fault              `json:"faults"`
	Events   []Event              `json:"events"`
	Samples  []Series             `json:"samples"`
}

type Span struct {
	From        time.Time `json:"from"`
	To          time.Time `json:"to"`
	StepSeconds float64   `json:"stepSeconds"`
}

type Coverage struct {
	From time.Time `json:"from"`
	To   time.Time `json:"to"`
}

type DaemonStart struct {
	Time    time.Time `json:"time"`
	Version string    `json:"version"`
}

type Chain struct {
	Name string `json:"name"`
	Hops []Hop  `json:"hops"`
}

type Hop struct {
	Pool  string `json:"pool"`
	Link  string `json:"link,omitempty"`
	Core  string `json:"core,omitempty"`
	Up    bool   `json:"up"`
	Index int    `json:"index"`
	Size  int    `json:"size"`
}

// Summary counts the span's faults and how long each chain was faulty.
type Summary struct {
	Faults    int            `json:"faults"`
	Holds     int            `json:"holds"`
	Diagnoses int            `json:"diagnoses"`
	Failovers int            `json:"failovers"`
	UnitExits int            `json:"unitExits"`
	ByCause   map[string]int `json:"byCause"`
	ByLayer   map[string]int `json:"byLayer"`
	Chains    []ChainSummary `json:"chains"`
	// HeldSeconds is how long failover was held for local faults.
	HeldSeconds float64 `json:"heldSeconds"`
	// Notes say where the counts above fall short of what happened.
	Notes []string `json:"notes,omitempty"`
}

// ChainSummary is one chain's faults: an incident is a run of faults each
// replacing the one before, until one clears.
type ChainSummary struct {
	Name         string  `json:"name"`
	Faults       int     `json:"faults"`
	Incidents    int     `json:"incidents"`
	FaultSeconds float64 `json:"faultSeconds"`
	// AvailabilityPct is the share of the covered time without a fault.
	AvailabilityPct float64 `json:"availabilityPct"`
	// MTTRSeconds is the mean length of the incidents that ended.
	MTTRSeconds    float64 `json:"mttrSeconds"`
	LongestSeconds float64 `json:"longestSeconds"`
	Failovers      int     `json:"failovers"`
}

// Fault is a fault or a hold with all that is known of it.
type Fault struct {
	ID    string    `json:"id"`
	Kind  string    `json:"kind"`
	Start time.Time `json:"start"`
	// Onset is when what noticed it began, before the diagnosis (Start);
	// DurationSeconds counts from it when known.
	Onset           *time.Time `json:"onset,omitempty"`
	End             *time.Time `json:"end,omitempty"`
	DurationSeconds float64    `json:"durationSeconds"`
	Outcome         Outcome    `json:"outcome"`
	Chain           string     `json:"chain,omitempty"`
	Hop             int        `json:"hop"`
	Pool            string     `json:"pool,omitempty"`
	Link            string     `json:"link,omitempty"`
	Cause           string     `json:"cause"`
	Layer           string     `json:"layer"`
	Summary         string     `json:"summary"`
	Confidence      string     `json:"confidence,omitempty"`
	Server          string     `json:"server,omitempty"`
	Trigger         string     `json:"trigger,omitempty"`
	Evidence        []string   `json:"evidence,omitempty"`
	// Structured is the evidence's measurements (recorded since kudzu
	// records them).
	Structured *diag.Snapshot `json:"structured,omitempty"`
	// Actions are the failovers, link changes and core exits on the chain
	// while it lasted.
	Actions []Event  `json:"actions,omitempty"`
	Samples []Bucket `json:"samples,omitempty"`
	// Fine are its samples as recorded, FineBefore its onset to FineAfter
	// its end.
	Fine []Bucket `json:"fine,omitempty"`
	key  string
}

// Outcome is how a fault ended: cleared, replaced (by a later fault on the
// chain, By its cause), recovered (a hold), open, or unknown (no end in
// the history: the daemon restarted, or the span stops).
type Outcome struct {
	Kind   string `json:"kind"`
	Reason string `json:"reason,omitempty"`
	By     string `json:"by,omitempty"`
}

// Event is one recorded event.
type Event struct {
	Time       time.Time         `json:"time"`
	What       string            `json:"what"`
	Chain      string            `json:"chain,omitempty"`
	Hop        int               `json:"hop"`
	Pool       string            `json:"pool,omitempty"`
	Link       string            `json:"link,omitempty"`
	Cause      string            `json:"cause,omitempty"`
	Confidence string            `json:"confidence,omitempty"`
	Detail     []string          `json:"detail,omitempty"`
	Server     string            `json:"server,omitempty"`
	Attrs      map[string]string `json:"attrs,omitempty"`
	Structured *diag.Snapshot    `json:"structured,omitempty"`
	// Fault is the ID of the fault this event starts, if any.
	Fault string `json:"fault,omitempty"`
}

// Series is one series' samples.
type Series struct {
	Chain string `json:"chain,omitempty"`
	Hop   int    `json:"hop"`
	Pool  string `json:"pool,omitempty"`
	Link  string `json:"link,omitempty"`
	// Links are every link the hop ran in the span, first seen first.
	Links   []string `json:"links,omitempty"`
	Buckets []Bucket `json:"buckets"`
}

// Bucket is one bucket of samples; timings in milliseconds.
type Bucket struct {
	Time         time.Time `json:"time"`
	Up           int64     `json:"up"`
	Down         int64     `json:"down"`
	OK           int64     `json:"ok"`
	Dead         int64     `json:"dead"`
	ProbeOK      int64     `json:"probeOk"`
	ProbeFail    int64     `json:"probeFail"`
	ConnectMs    float64   `json:"connectMs,omitempty"`
	TLSms        float64   `json:"tlsMs,omitempty"`
	TTFBms       float64   `json:"ttfbMs,omitempty"`
	GatewayRTTms float64   `json:"gatewayRttMs,omitempty"`
	WifiQuality  *int      `json:"wifiQuality,omitempty"`
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

func bucketOf(r history.Record) Bucket {
	s := r.Stats
	b := Bucket{Time: r.Time.UTC(), Up: s.Up, Down: s.Down, OK: s.OK, Dead: s.Dead, ProbeOK: s.ProbeOK, ProbeFail: s.ProbeFail,
		ConnectMs: ms(s.Connect), TLSms: ms(s.TLS), TTFBms: ms(s.TTFB), GatewayRTTms: ms(s.GatewayRTT)}
	if r.Series.Chain == "" && s.Quality >= 0 {
		q := s.Quality
		b.WifiQuality = &q
	}
	return b
}

// merged sums samples of one series filter per bucket time (a hop that
// ran several links in one bucket): counts add up, timings keep the worst.
func merged(smp []history.Record, keep func(history.Series) bool) []Bucket {
	var out []Bucket
	idx := map[int64]int{}
	for _, r := range smp {
		if r.Kind != history.Sample || !keep(r.Series) {
			continue
		}
		b := bucketOf(r)
		i, ok := idx[b.Time.UnixNano()]
		if !ok {
			idx[b.Time.UnixNano()] = len(out)
			out = append(out, b)
			continue
		}
		o := &out[i]
		o.Up, o.Down, o.OK, o.Dead = o.Up+b.Up, o.Down+b.Down, o.OK+b.OK, o.Dead+b.Dead
		o.ProbeOK, o.ProbeFail = o.ProbeOK+b.ProbeOK, o.ProbeFail+b.ProbeFail
		o.ConnectMs, o.TLSms, o.TTFBms = max(o.ConnectMs, b.ConnectMs), max(o.TLSms, b.TLSms), max(o.TTFBms, b.TTFBms)
		o.GatewayRTTms = max(o.GatewayRTTms, b.GatewayRTTms)
		if b.WifiQuality != nil && (o.WifiQuality == nil || *b.WifiQuality > *o.WifiQuality) {
			o.WifiQuality = b.WifiQuality
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Time.Before(out[j].Time) })
	return out
}

// sameSeries keeps the samples of a hop (any link) or of the host.
func sameSeries(s history.Series) func(history.Series) bool {
	return func(o history.Series) bool { return o.Chain == s.Chain && o.Hop == s.Hop }
}

// EventOf is a recorded event as the report shows it: its structured
// evidence parsed, the rest of its attrs kept.
func EventOf(r history.Record) Event {
	e := Event{Time: r.Time.UTC(), What: r.What, Chain: r.Series.Chain, Hop: r.Series.Hop, Pool: r.Series.Pool, Link: r.Series.Link,
		Cause: r.Cause, Confidence: r.Confidence, Detail: r.Detail, Server: r.Addr}
	for k, v := range r.Attrs {
		if k == "evidence" {
			if s, err := diag.ParseSnapshot(v); err == nil {
				e.Structured = &s
			}
			continue
		}
		if e.Attrs == nil {
			e.Attrs = map[string]string{}
		}
		e.Attrs[k] = v
	}
	return e
}

// actions are the events that change or restart a hop.
var actions = []string{"failover", "select", "restart", "unit-exit", "refresh"}

// Build makes the report.
func Build(in Input) Report {
	rep := Report{APIVersion: "kudzu/v1", Kind: "HealthReport", GeneratedAt: time.Now().UTC(), Node: in.Node, KudzuVersion: in.Version,
		Span:    Span{From: in.From.UTC(), To: in.To.UTC(), StepSeconds: in.Step.Seconds()},
		Summary: Summary{ByCause: map[string]int{}, ByLayer: map[string]int{}}, Faults: []Fault{}, Events: []Event{}, Samples: []Series{}}
	if s := in.Status; s != nil && s.Version != "" {
		rep.KudzuVersion = s.Version
		if in.Version != "" && in.Version != s.Version {
			rep.ExporterVersion = in.Version
		}
	}
	rep.Coverage = coverage(in)
	for _, e := range in.Events {
		if e.What == "start" {
			rep.Builds = append(rep.Builds, DaemonStart{Time: e.Time.UTC(), Version: e.Attrs["version"]})
		}
	}
	if s := in.Status; s != nil {
		rep.Visibility, rep.Local = s.Visibility, s.Local
		for _, c := range s.Chains {
			ch := Chain{Name: c.Name}
			for _, h := range c.Hops {
				ch.Hops = append(ch.Hops, Hop{Pool: h.Pool, Link: h.Link, Core: h.Core, Up: h.Up, Index: h.Index, Size: h.Size})
			}
			rep.Topology = append(rep.Topology, ch)
		}
	}
	rows := Pair(in.Events)
	ids := map[string]string{}
	for _, r := range rows {
		if !isFault(r.Rec.What) {
			continue
		}
		f := buildFault(in, r)
		f.ID = fmt.Sprintf("F%d", len(rep.Faults)+1)
		ids[f.key] = f.ID
		rep.Faults = append(rep.Faults, f)
	}
	if in.Only != "" {
		rep.Faults = slices.DeleteFunc(rep.Faults, func(f Fault) bool { return f.key != in.Only })
	}
	var from, to time.Time
	if in.Only != "" && len(rep.Faults) == 1 {
		f := rep.Faults[0]
		from, to = f.Start.Add(-Before), in.To
		if f.End != nil {
			to = f.End.Add(After)
		}
	}
	keep := func(t time.Time) bool { return from.IsZero() || !t.Before(from) && !t.After(to) }
	for _, r := range in.Events {
		if !keep(r.Time) {
			continue
		}
		e := EventOf(r)
		e.Fault = ids[Key(r)]
		rep.Events = append(rep.Events, e)
		if r.Addr != "" {
			rep.AddressesIncluded = true
		}
	}
	type sk struct {
		chain string
		hop   int
	}
	seen := map[sk]*Series{}
	var order []sk
	for _, r := range in.Samples {
		if r.Kind != history.Sample || !keep(r.Time) {
			continue
		}
		k := sk{r.Series.Chain, r.Series.Hop}
		if seen[k] == nil {
			seen[k] = &Series{Chain: k.chain, Hop: k.hop}
			order = append(order, k)
		}
		seen[k].Pool, seen[k].Link = r.Series.Pool, r.Series.Link
		if l := r.Series.Link; l != "" && !slices.Contains(seen[k].Links, l) {
			seen[k].Links = append(seen[k].Links, l)
		}
	}
	sort.Slice(order, func(i, j int) bool {
		if order[i].chain != order[j].chain {
			return order[i].chain < order[j].chain
		}
		return order[i].hop < order[j].hop
	})
	for _, k := range order {
		s := seen[k]
		s.Buckets = merged(in.Samples, func(o history.Series) bool { return o.Chain == k.chain && o.Hop == k.hop })
		s.Buckets = slices.DeleteFunc(s.Buckets, func(b Bucket) bool { return !keep(b.Time) })
		rep.Samples = append(rep.Samples, *s)
	}
	rep.Summary = summarize(rep, in)
	return rep
}

func buildFault(in Input, r Row) Fault {
	e := r.Rec
	open := r.Open(in.Status)
	f := Fault{Kind: e.What, Start: e.Time.UTC(), Chain: e.Series.Chain, Hop: e.Series.Hop, Pool: e.Series.Pool, Link: e.Series.Link,
		Cause: e.Cause, Confidence: e.Confidence, Server: e.Addr, Trigger: e.Attrs["trigger"], Evidence: e.Detail, key: Key(e)}
	if c, ok := diag.ParseCause(e.Cause); ok {
		f.Layer, f.Summary = string(c.Layer()), c.Summary()
	}
	if s, err := diag.ParseSnapshot(e.Attrs["evidence"]); err == nil && e.Attrs["evidence"] != "" {
		f.Structured = &s
	}
	began := f.Start
	if t, ok := onsetOf(e); ok {
		t = t.UTC()
		f.Onset, began = &t, t
	}
	until := in.To
	switch {
	case r.End != nil:
		t := r.End.Time.UTC()
		f.End, until = &t, t
		f.DurationSeconds = t.Sub(began).Seconds()
		switch r.End.What {
		case "clear":
			f.Outcome.Kind = "cleared"
		case "recover":
			f.Outcome.Kind = "recovered"
		case "fault":
			f.Outcome = Outcome{Kind: "replaced", By: r.End.Cause}
		}
		if len(r.End.Detail) > 0 && f.Outcome.Kind != "replaced" {
			f.Outcome.Reason = r.End.Detail[0]
		}
	case open:
		f.Outcome.Kind = "open"
		f.DurationSeconds = in.To.Sub(began).Seconds()
	default:
		f.Outcome.Kind = "unknown"
	}
	for _, a := range in.Events {
		if slices.Contains(actions, a.What) && (f.Chain == "" || a.Series.Chain == f.Chain) &&
			!a.Time.Before(e.Time) && !a.Time.After(until) {
			f.Actions = append(f.Actions, EventOf(a))
		}
	}
	smp := in.Samples
	if w, ok := in.Windows[f.key]; ok {
		smp = w
	}
	wf, wt := r.Window(open, in.To)
	for _, b := range merged(smp, sameSeries(e.Series)) {
		if !b.Time.Before(wf.Truncate(time.Minute)) && !b.Time.After(wt) {
			f.Samples = append(f.Samples, b)
		}
	}
	ff, ft := r.fineWindow(open, in.To)
	for _, b := range merged(in.Fine, sameSeries(e.Series)) {
		if !b.Time.Before(ff) && !b.Time.After(ft) {
			f.Fine = append(f.Fine, b)
		}
	}
	return f
}

// coverage is the time from the first record read to the last.
func coverage(in Input) *Coverage {
	var c *Coverage
	for _, rs := range [][]history.Record{in.Events, in.Samples} {
		for _, r := range rs {
			t := r.Time.UTC()
			switch {
			case c == nil:
				c = &Coverage{From: t, To: t}
			case t.Before(c.From):
				c.From = t
			case t.After(c.To):
				c.To = t
			}
		}
	}
	return c
}

// began is when a fault began: its onset when known.
func (f Fault) began() time.Time {
	if f.Onset != nil {
		return *f.Onset
	}
	return f.Start
}

func summarize(rep Report, in Input) Summary {
	s := Summary{ByCause: map[string]int{}, ByLayer: map[string]int{}}
	span := in.To.Sub(in.From).Seconds()
	// A history that starts late covers less: availability is over what it
	// covers (its end is the span's, the last sample standing for a step).
	if c := rep.Coverage; c != nil && c.From.After(in.From) && in.To.After(c.From) {
		span = in.To.Sub(c.From).Seconds()
	}
	chains := map[string]*ChainSummary{}
	chain := func(name string) *ChainSummary {
		if chains[name] == nil {
			chains[name] = &ChainSummary{Name: name}
		}
		return chains[name]
	}
	for _, c := range rep.Topology {
		chain(c.Name)
	}
	// An incident's start, by chain, while its faults replace each other.
	incident := map[string]time.Time{}
	endedBy := map[string][]float64{}
	// faulty is when each chain had a fault: a fault's onset may reach back
	// into the one it replaces, so they are merged, not summed.
	faulty := map[string][][2]time.Time{}
	for _, f := range rep.Faults {
		if f.Kind == "hold" {
			s.Holds++
			s.HeldSeconds += f.DurationSeconds
			continue
		}
		s.Faults++
		s.ByCause[f.Cause]++
		if f.Layer != "" {
			s.ByLayer[f.Layer]++
		}
		c := chain(f.Chain)
		c.Faults++
		b := f.began()
		faulty[f.Chain] = append(faulty[f.Chain], [2]time.Time{b, b.Add(time.Duration(f.DurationSeconds * float64(time.Second)))})
		start, inRun := incident[f.Chain]
		if !inRun {
			start = b
			c.Incidents++
		}
		switch f.Outcome.Kind {
		case "replaced":
			incident[f.Chain] = start
		case "cleared":
			d := f.End.Sub(start).Seconds()
			endedBy[f.Chain] = append(endedBy[f.Chain], d)
			c.LongestSeconds = max(c.LongestSeconds, d)
			delete(incident, f.Chain)
		default:
			c.LongestSeconds = max(c.LongestSeconds, f.DurationSeconds)
			delete(incident, f.Chain)
		}
	}
	for _, e := range rep.Events {
		switch e.What {
		case "failover":
			s.Failovers++
			chain(e.Chain).Failovers++
		case "unit-exit":
			s.UnitExits++
		case "diagnose":
			s.Diagnoses++
		}
	}
	for _, c := range chains {
		c.FaultSeconds = union(faulty[c.Name])
		if span > 0 {
			c.AvailabilityPct = 100 * max(0, 1-c.FaultSeconds/span)
		}
		if ds := endedBy[c.Name]; len(ds) > 0 {
			sum := 0.0
			for _, d := range ds {
				sum += d
			}
			c.MTTRSeconds = sum / float64(len(ds))
		}
		s.Chains = append(s.Chains, *c)
	}
	sort.Slice(s.Chains, func(i, j int) bool { return s.Chains[i].Name < s.Chains[j].Name })
	if s.Chains == nil {
		s.Chains = []ChainSummary{}
	}
	s.Notes = notes(rep, in)
	return s
}

// union is how long the intervals cover together, in seconds.
func union(iv [][2]time.Time) float64 {
	sort.Slice(iv, func(i, j int) bool { return iv[i][0].Before(iv[j][0]) })
	var total time.Duration
	var end time.Time
	for _, v := range iv {
		if v[0].After(end) {
			end = v[0]
		}
		if v[1].After(end) {
			total += v[1].Sub(end)
			end = v[1]
		}
	}
	return total.Seconds()
}

// notes say where a report's counts fall short: history older than the
// build that records failovers, onsets and measurements, or a history that
// starts after the span does.
func notes(rep Report, in Input) []string {
	var out []string
	if c := rep.Coverage; c != nil && c.From.Sub(in.From) > max(in.Step, time.Minute) {
		out = append(out, fmt.Sprintf("the history starts at %s UTC, %s after the span; availability is over the %s from then",
			stamp(c.From), dur(c.From.Sub(in.From).Seconds()), dur(in.To.Sub(c.From).Seconds())))
	}
	faults, bare, noOnset := 0, 0, 0
	for _, f := range rep.Faults {
		if f.Kind != "fault" {
			continue
		}
		faults++
		if f.Trigger == "" && f.Structured == nil {
			bare++
		}
		// Only traffic triggers have an onset before their diagnosis.
		if f.Onset == nil && !slices.Contains([]string{"manual", "unit-exits", "heartbeat"}, f.Trigger) {
			noOnset++
		}
	}
	if bare > 0 {
		out = append(out, fmt.Sprintf("%d of %d faults were recorded by an older kudzu build without their trigger and measurements; "+
			"failovers, refreshes and restarts are only counted since the build that records them, so those counts are lower bounds", bare, faults))
	}
	if noOnset > 0 {
		out = append(out, fmt.Sprintf("%d faults have no recorded onset: their time counts from the diagnosis, not from when traffic stopped, "+
			"so fault time and MTTR are understated", noOnset))
	}
	return out
}
