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

// A stall is confirmed by the flows' cut-off pattern without probing, else
// by a probe that fails; an answering route or a passive profile with
// ordinary flows fails nothing over.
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
	if got, ok := failoverReq(d); !ok || got.trigger != "stall" || len(probed) != 0 {
		t.Fatalf("cut-off flows: %+v %v, probed %v", got, ok, probed)
	}
	d.confirmStall(ctx, cr, f, ordinary)
	if _, ok := failoverReq(d); ok || strings.Join(probed, ",") != "main/exit" {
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
}
