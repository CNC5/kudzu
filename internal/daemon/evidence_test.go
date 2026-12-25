package daemon

import (
	"context"
	"strings"
	"testing"
	"time"

	"kudzu/internal/diag"
	"kudzu/internal/router"
)

// The path out changes when any hop up to the route's exit does; flows
// that opened before it went out another way.
func TestPathSince(t *testing.T) {
	d, _ := chainDaemon(t, map[string][]string{"a": {"a1", "a2"}, "b": {"b1", "b2"}}, "a", "b")
	ctx := context.Background()
	d.start(ctx)
	cr := d.main()
	entry, exit := cr.pathSince(0), cr.pathSince(-1)
	if entry.IsZero() || exit.Before(entry) {
		t.Fatalf("since %v %v", entry, exit)
	}
	time.Sleep(time.Millisecond)
	d.failHop(ctx, cr, 1, failWhy{})
	if !cr.pathSince(0).Equal(entry) || !cr.pathSince(-1).After(exit) || !cr.pathSince(1).Equal(cr.pathSince(-1)) {
		t.Errorf("after hop 1 failed over: %v %v", cr.pathSince(0), cr.pathSince(-1))
	}
	now := time.Now()
	fl := []router.Flow{{End: now, Dur: time.Hour}, {End: now, Dur: time.Millisecond}}
	if got := flowsSince(fl, now.Add(-time.Second)); len(got) != 1 || got[0].Dur != time.Millisecond {
		t.Errorf("flowsSince %+v", got)
	}
}

// A new link is not judged by its predecessor's probes, and the fault
// records when its trouble began.
func TestInvestigateOnlyCurrentLink(t *testing.T) {
	d, _ := chainDaemon(t, map[string][]string{"p": {"a", "b"}}, "p")
	ctx := context.Background()
	events := recordedEvents(t, d, "trigger", "onset")
	d.start(ctx)
	cr := d.main()
	cr.probes.add(diag.ProbeResult{At: time.Now(), Stage: diag.StageTLS, Outcome: diag.Timeout})
	time.Sleep(time.Millisecond)
	d.failHop(ctx, cr, 0, failWhy{})
	onset := time.Now().Add(-5 * time.Second)
	l := d.investigate(ctx, cr, failReq{chain: "main", upTo: -1, trigger: "stall", onset: onset}, 1)
	if len(l.ev.Exit) != 0 {
		t.Errorf("the previous link's probes are evidence: %+v", l.ev.Exit)
	}
	d.noteFault(cr, *l.diag, l.ev)
	want := "fault:trigger=stall,onset=" + onset.UTC().Format(time.RFC3339Nano)
	if got := events(); len(got) == 0 || got[len(got)-1] != want {
		t.Errorf("events %v, want last %s", got, want)
	}
}

// A probe that read past the cut-off budget since says the path is not
// capped: frozen flows alone no longer confirm a stall.
func TestConfirmStallDeepProbeVetoes(t *testing.T) {
	d, _ := chainDaemon(t, map[string][]string{"p": {"a", "b"}}, "p")
	ctx := context.Background()
	d.start(ctx)
	cr := d.main()
	now := time.Now()
	var cutoff []router.Flow
	for i := 0; i < 3; i++ {
		cutoff = append(cutoff, router.Flow{End: now, Open: true, Up: 700, Down: 15<<10 + int64(i*600), Idle: 5 * time.Second, Dur: 7 * time.Second})
	}
	cr.probes.add(diag.ProbeResult{At: now, OK: true, Stage: diag.StageDone, Body: 128 << 10})
	probed := 0
	d.stallProbe = func(context.Context, string) diag.ProbeResult {
		probed++
		return diag.ProbeResult{OK: true}
	}
	d.confirmStall(ctx, cr, failReq{chain: "main", upTo: -1, trigger: "stall"}, cutoff)
	if _, ok := failoverReq(d); ok || probed != 1 {
		t.Fatalf("deep probe did not veto the flows (probed %d)", probed)
	}
}

// Links of a pool that share a name are told apart.
func TestPlaceLinksDedupsNames(t *testing.T) {
	d, _ := chainDaemon(t, map[string][]string{"p": {"a"}}, "p")
	var links []string
	for _, h := range []string{"h1", "h2", "h3"} {
		links = append(links, strings.Replace(vless(h), "#"+h, "#NL", 1))
	}
	links = append(links, strings.Replace(vless("h4"), "#h4", "#NL%20%232", 1))
	parsed := d.cores.ParseLinks(links)
	var names []string
	for _, c := range d.placeLinks("p", parsed) {
		names = append(names, c.link.Name)
	}
	if got := strings.Join(names, ","); got != "NL,NL #2,NL #3,NL #2 #2" {
		t.Errorf("names %s", got)
	}
	if parsed[1].Name != "NL" {
		t.Error("placeLinks renamed the pool's own link")
	}
}

// A run of dead flows remembers when it began, and starts over after an
// answer.
func TestDeadSince(t *testing.T) {
	var st routeState
	st.step(0, 0, 0, 1, 50)
	first := st.deadSince
	time.Sleep(time.Millisecond)
	st.step(0, 0, 0, 1, 50)
	if first.IsZero() || !st.deadSince.Equal(first) {
		t.Fatalf("deadSince %v, first %v", st.deadSince, first)
	}
	st.step(0, 100, 1, 1, 50)
	if !st.deadSince.After(first) {
		t.Error("an answered flow did not start a new run")
	}
}
