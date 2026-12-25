package daemon

import (
	"context"
	"strings"
	"testing"
	"time"

	"kudzu/internal/config"
	"kudzu/internal/diag"
	"kudzu/internal/router"
)

// poll is one poll's user traffic on a route.
type poll struct{ up, down, ok, dead int64 }

func polls(n int, p poll) []poll {
	out := make([]poll, n)
	for i := range out {
		out[i] = p
	}
	return out
}

func seq(parts ...[]poll) []poll {
	var out []poll
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

var (
	quiet    = poll{}
	download = poll{up: 40, down: 9000}
	upload   = poll{up: 1400}
)

func TestMonitorStep(t *testing.T) {
	const window = 50
	for _, tc := range []struct {
		name  string
		polls []poll
		want  map[monitorAction]int
	}{
		{"a transfer stops", seq(polls(5, download), polls(120, quiet)), map[monitorAction]int{actStallSuspect: 1}},
		{"silence with nothing before", polls(200, quiet), nil},
		{"a small answer, then silence", seq(polls(1, poll{up: 300, down: 900}), polls(80, quiet)), nil},
		{"a burst within one poll, then silence", seq(polls(1, poll{up: 300, down: 15 << 10}), polls(80, quiet)), map[monitorAction]int{actStallSuspect: 1}},
		{"pauses shorter than the window", seq(polls(5, download), polls(40, quiet), polls(1, download), polls(40, quiet)), nil},
		{"the next silence needs its own transfer", seq(polls(5, download), polls(60, quiet), polls(1, poll{down: 900}), polls(60, quiet)), map[monitorAction]int{actStallSuspect: 1}},
		{"two stops", seq(polls(5, download), polls(60, quiet), polls(5, download), polls(60, quiet)), map[monitorAction]int{actStallSuspect: 2}},
		{"uplink, never answered", polls(rstThreshold, upload), map[monitorAction]int{actRST: 1}},
		{"uplink with pauses", seq(polls(20, upload), polls(1, quiet), polls(20, upload)), nil},
		{"uplink answered", seq(polls(20, upload), polls(1, download), polls(20, upload)), nil},
		{"dead flows", polls(deadFlowLimit, poll{dead: 1}), map[monitorAction]int{actDeadFlows: 1}},
		{"dead flows, one answered", seq(polls(4, poll{dead: 1}), polls(1, poll{ok: 1}), polls(4, poll{dead: 1})), nil},
	} {
		var st routeState
		got := map[monitorAction]int{}
		for _, p := range tc.polls {
			if a := st.step(p.up, p.down, p.ok, p.dead, window); a != actNone {
				got[a]++
			}
		}
		if len(got) != len(tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
			continue
		}
		for a, n := range tc.want {
			if got[a] != n {
				t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
			}
		}
	}
}

func TestQuietTransfer(t *testing.T) {
	now := time.Now()
	silence := 5 * time.Second
	open := router.Flow{End: now, Open: true, Down: 40 << 10, Idle: 5200 * time.Millisecond, Dur: 9 * time.Second}
	if !quietTransfer([]router.Flow{open}, silence) {
		t.Error("an open flow quiet since the route went silent")
	}
	closed := open
	closed.Open = false
	old := open
	old.Idle = 2 * time.Minute
	empty := open
	empty.Down = 0
	if quietTransfer([]router.Flow{closed, old, empty}, silence) {
		t.Error("a closed, long-idle or never-answered flow counted")
	}
}

// failoverReq returns the failover requested, if any.
func failoverReq(d *Daemon) (failReq, bool) {
	select {
	case f := <-d.failoverCh:
		return f, true
	default:
		return failReq{}, false
	}
}

// When probes may run, a probe through the route decides a stall, whatever
// the flows look like; without probes the flows' cut-off pattern confirms it
// and ordinary flows fail nothing over.
func TestConfirmStall(t *testing.T) {
	d, _ := chainDaemon(t, map[string][]string{"p": {"a", "b"}}, "p")
	ctx := context.Background()
	d.start(ctx)
	cr := d.main()
	f := failReq{chain: "main", upTo: -1, trigger: "stall"}
	now := time.Now()
	var cutoff []router.Flow
	for i := 0; i < 3; i++ {
		cutoff = append(cutoff, router.Flow{End: now, Open: true, Up: 700, Down: 15<<10 + int64(i*600), Idle: 5 * time.Second, Dur: 7 * time.Second})
	}
	ordinary := []router.Flow{{End: now, Open: true, Up: 900, Down: 300 << 10, Idle: 5 * time.Second, Dur: 9 * time.Second}}

	var probed []string
	result := diag.ProbeResult{OK: true}
	d.stallProbe = func(_ context.Context, target string) diag.ProbeResult {
		probed = append(probed, target)
		return result
	}

	d.confirmStall(ctx, cr, f, cutoff)
	if _, ok := failoverReq(d); ok || strings.Join(probed, ",") != "main/exit" {
		t.Fatalf("cut-off flows on an answering route failed over (probed %v)", probed)
	}
	d.confirmStall(ctx, cr, f, ordinary)
	if _, ok := failoverReq(d); ok || strings.Join(probed, ",") != "main/exit,main/exit" {
		t.Fatalf("answering route failed over (probed %v)", probed)
	}
	result = diag.ProbeResult{Stage: diag.StageBody, Outcome: diag.Timeout, Body: 15 << 10, At: now}
	d.confirmStall(ctx, cr, f, ordinary)
	if got, ok := failoverReq(d); !ok || got.trigger != "stall" {
		t.Fatalf("failing probe: %+v %v", got, ok)
	}
	if ps := cr.probes.since(now.Add(-time.Second)); len(ps) == 0 || ps[len(ps)-1].Stage != diag.StageBody {
		t.Errorf("probe not kept as evidence: %+v", ps)
	}
	probed = nil
	c := *d.config()
	c.Diagnostics.Visibility = config.VisibilityPassive
	d.cfg.Store(&c)
	d.confirmStall(ctx, cr, f, ordinary)
	if _, ok := failoverReq(d); ok || len(probed) != 0 {
		t.Fatalf("passive profile probed (%v) or failed over", probed)
	}
	d.confirmStall(ctx, cr, f, cutoff)
	if got, ok := failoverReq(d); !ok || got.trigger != "stall" || len(probed) != 0 {
		t.Fatalf("passive cut-off flows: %+v %v, probed %v", got, ok, probed)
	}
}

// A streamed answer waiting for its next tokens, beside an app's idle
// keep-alives of similar sizes, matches the cut-off pattern (as in a user's
// report, where it failed over every 90s and cut the stream); a probe that
// answers keeps the link.
func TestConfirmStallStreamPause(t *testing.T) {
	d, _ := chainDaemon(t, map[string][]string{"p": {"a", "b"}}, "p")
	ctx := context.Background()
	d.start(ctx)
	cr := d.main()
	now := time.Now()
	flows := []router.Flow{
		{End: now.Add(-60 * time.Second), Up: 2005, Down: 8635, Idle: 75 * time.Second, Dur: 76 * time.Second},
		{End: now.Add(-50 * time.Second), Up: 2645, Down: 8153, Idle: 4 * time.Second, Dur: 5 * time.Second},
		{End: now.Add(-10 * time.Second), Up: 2189, Down: 10057, Idle: 91 * time.Second, Dur: 92 * time.Second},
		{End: now, Open: true, Up: 2189, Down: 10057, Idle: 5200 * time.Millisecond, Dur: 6 * time.Second},
		{End: now, Open: true, Up: 9834, Down: 11212, Unanswered: 1027, Idle: 6800 * time.Millisecond, Dur: 80 * time.Second},
	}
	if !diag.VolumeCutoff(flows, nil) {
		t.Fatal("the stream and keep-alives no longer match the cut-off pattern; this test guards confirmStall against it")
	}
	probed := 0
	d.stallProbe = func(context.Context, string) diag.ProbeResult {
		probed++
		return diag.ProbeResult{At: now, OK: true, Stage: diag.StageDone, Body: 128 << 10}
	}
	d.confirmStall(ctx, cr, failReq{chain: "main", upTo: -1, trigger: "stall"}, flows)
	if _, ok := failoverReq(d); ok || probed != 1 {
		t.Fatalf("a pausing stream failed over (probed %d)", probed)
	}
}
