package daemon

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kudzu/internal/config"
	"kudzu/internal/cores"
	"kudzu/internal/diag"
	"kudzu/internal/router"
)

// fakeUnit is a hop's unit that never runs anything.
type fakeUnit struct {
	server string // host:port the unit dials
	done   chan struct{}
	port   uint16
}

func (u *fakeUnit) Target() *router.Target {
	return &router.Target{Addr: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), u.port), User: "u", Password: "p"}
}
func (u *fakeUnit) Core() string          { return "xray" }
func (u *fakeUnit) Done() <-chan struct{} { return u.done }
func (u *fakeUnit) Stop()                 {}

func vless(host string) string {
	return fmt.Sprintf("vless://11111111-2222-3333-4444-555555555555@%s:443#%s", host, host)
}

// chainDaemon runs a daemon's chain logic over pools of plain links, with
// fake units: a link whose host starts with "dead" fails to start.
func chainDaemon(t *testing.T, pools map[string][]string, chain ...string) (*Daemon, *[]*fakeUnit) {
	t.Helper()
	return chainsDaemon(t, pools, map[string][]string{"main": chain})
}

// chainsDaemon is chainDaemon with several named chains.
func chainsDaemon(t *testing.T, pools map[string][]string, chains map[string][]string) (*Daemon, *[]*fakeUnit) {
	t.Helper()
	cfg := &config.Config{
		CacheFile: filepath.Join(t.TempDir(), "cache.json"), Chains: chains, Pools: map[string]config.PoolConfig{},
		Listeners: []config.ListenerConfig{{Name: "socks", Type: config.ListenerSOCKS, Listen: "127.0.0.1:0", Route: "main"}},
	}
	for name, hosts := range pools {
		var links []string
		for _, h := range hosts {
			links = append(links, vless(h))
		}
		cfg.Pools[name] = config.PoolConfig{Links: links}
	}
	cfg.Defaults()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	cat, err := cores.Load(config.CoresConfig{})
	if err != nil {
		t.Fatal(err)
	}
	d := New(cfg, "", "", cat)
	t.Cleanup(d.rt.Close)
	var started []*fakeUnit
	port := uint16(40000)
	d.startUnit = func(_ context.Context, _ string, p *cores.Placed) (hopUnit, error) {
		host, pt := p.Server()
		if strings.HasPrefix(host, "dead") {
			return nil, errors.New("core exited before serving")
		}
		port++
		u := &fakeUnit{server: fmt.Sprintf("%s:%d", host, pt), done: make(chan struct{}), port: port}
		started = append(started, u)
		return u, nil
	}
	// The host's network is unknown (nothing read, nothing sent).
	d.localCheck = func(context.Context, string, bool) diag.LocalEvidence { return diag.LocalEvidence{Quality: -1} }
	d.buildPools(cfg)
	return d, &started
}

// start runs the configured chains.
func (d *Daemon) start(ctx context.Context) {
	_, chains := d.config().ResolvedChains()
	d.applyChains(ctx, chains, nil, true)
}

func (d *Daemon) main() *chainRun { return d.chains["main"] }

func (d *Daemon) running() []string { return d.runningIn("main") }

func (d *Daemon) runningIn(chain string) []string {
	var out []string
	for _, h := range d.chains[chain].hops {
		if h.cand == nil {
			out = append(out, "-")
			continue
		}
		out = append(out, h.cand.link.Host)
	}
	return out
}

func TestChainStartsEntryDirectAndLaterHopsViaRelay(t *testing.T) {
	d, started := chainDaemon(t, map[string][]string{"entry": {"e1", "e2"}, "exit": {"x1", "x2"}}, "entry", "exit")
	d.start(context.Background())
	if got := strings.Join(d.running(), ","); got != "e1,x1" {
		t.Fatalf("running %s", got)
	}
	us := *started
	if us[0].server != "e1:443" {
		t.Fatalf("entry dials %s, want its server", us[0].server)
	}
	if !strings.HasPrefix(us[1].server, "127.0.0.1:") {
		t.Fatalf("exit dials %s, want its relay", us[1].server)
	}
	if !d.main().routeUp(-1) {
		t.Fatal("chain not up")
	}
	// The exit target is the last hop's.
	if tg := d.rt.Counters().Targets; len(tg) == 0 {
		t.Fatal("no targets")
	}
}

// Failing the entry over replaces only the entry: the exit's unit stays, and
// its relay reaches the new entry through the hop-0 target.
func TestFailHopReplacesOnlyThatHop(t *testing.T) {
	d, _ := chainDaemon(t, map[string][]string{"entry": {"e1", "e2"}, "exit": {"x1", "x2"}}, "entry", "exit")
	d.start(context.Background())
	exit := d.main().hops[1].unit
	d.failHop(context.Background(), d.main(), 0, failWhy{})
	if got := strings.Join(d.running(), ","); got != "e2,x1" {
		t.Fatalf("running %s", got)
	}
	if d.main().hops[1].unit != exit {
		t.Fatal("exit unit was restarted")
	}
}

func TestStartFailureTriesNextLink(t *testing.T) {
	d, _ := chainDaemon(t, map[string][]string{"p": {"dead1", "ok1"}}, "p")
	d.start(context.Background())
	if got := strings.Join(d.running(), ","); got != "ok1" {
		t.Fatalf("running %s", got)
	}
}

// A pool with no link that starts leaves its hop down (fail closed) and asks
// for a refresh of that pool.
func TestPoolExhaustedFailsClosedAndRefreshes(t *testing.T) {
	d, _ := chainDaemon(t, map[string][]string{"p": {"dead1", "dead2"}}, "p")
	d.start(context.Background())
	if got := strings.Join(d.running(), ","); got != "-" {
		t.Fatalf("running %s", got)
	}
	if d.main().routeUp(-1) || d.main().routeUp(0) {
		t.Fatal("chain reported up")
	}
	select {
	case name := <-d.refreshCh:
		if name != "p" {
			t.Fatalf("refresh %q", name)
		}
	default:
		t.Fatal("no refresh requested")
	}
}

// Failing over past the last link wraps and refreshes the pool.
func TestFailHopWrapsAndRefreshes(t *testing.T) {
	d, _ := chainDaemon(t, map[string][]string{"p": {"a", "b"}}, "p")
	d.start(context.Background())
	d.failHop(context.Background(), d.main(), 0, failWhy{})
	d.failHop(context.Background(), d.main(), 0, failWhy{})
	if got := strings.Join(d.running(), ","); got != "a" {
		t.Fatalf("running %s", got)
	}
	if name := <-d.refreshCh; name != "p" {
		t.Fatalf("refresh %q", name)
	}
}

// Wrapping again soon after does not refetch the pool again.
func TestFailHopWrapRefreshRateLimited(t *testing.T) {
	d, _ := chainDaemon(t, map[string][]string{"p": {"a", "b"}}, "p")
	ctx := context.Background()
	d.start(ctx)
	for i := 0; i < 4; i++ {
		d.failHop(ctx, d.main(), 0, failWhy{})
	}
	if n := len(d.refreshCh); n != 1 {
		t.Fatalf("%d refreshes queued after two wraps, want 1", n)
	}
	<-d.refreshCh
	d.pools["p"].exhaustRefresh = time.Now().Add(-exhaustRefreshEvery - time.Minute)
	d.failHop(ctx, d.main(), 0, failWhy{})
	d.failHop(ctx, d.main(), 0, failWhy{})
	if n := len(d.refreshCh); n != 1 {
		t.Fatalf("%d refreshes queued after the limit passed, want 1", n)
	}
}

// The same pool on adjacent hops never chains a link to itself.
func TestAdjacentHopsAvoidSameLink(t *testing.T) {
	d, _ := chainDaemon(t, map[string][]string{"p": {"a", "b"}}, "p", "p")
	d.start(context.Background())
	if got := strings.Join(d.running(), ","); got != "a,b" {
		t.Fatalf("running %s", got)
	}
}

func TestLocalizeBlamesFirstFailingPrefix(t *testing.T) {
	d, _ := chainDaemon(t, map[string][]string{"a": {"a1"}, "b": {"b1"}, "c": {"c1"}}, "a", "b", "c")
	for _, tc := range []struct {
		failing map[int]bool
		want    int
	}{
		{map[int]bool{}, 2},                 // every prefix works: the exit
		{map[int]bool{0: true, 1: true}, 0}, // the entry breaks everything after it
		{map[int]bool{1: true}, 1},
	} {
		d.probeHop = func(_ context.Context, _ string, k int) diag.ProbeResult {
			return diag.ProbeResult{OK: !tc.failing[k]}
		}
		if got, _ := d.localize(context.Background(), "main", 3); got != tc.want {
			t.Errorf("failing %v: blamed hop %d, want %d", tc.failing, got, tc.want)
		}
	}
}

// A unit that keeps exiting is restarted on its link, then failed over.
func TestRepeatedDeathsFailOver(t *testing.T) {
	d, _ := chainDaemon(t, map[string][]string{"p": {"a", "b"}}, "p")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	events := recordedEvents(t, d, "exits", "backoff", "cause", "trigger", "to")
	d.start(ctx)
	for i := 0; i < deathLimit-1; i++ {
		d.onDeath(ctx, hopDeath{hopRef: hopRef{"main", 0}, unit: d.main().hops[0].unit})
		if got := strings.Join(d.running(), ","); got != "a" {
			t.Fatalf("death %d: running %s", i+1, got)
		}
	}
	d.onDeath(ctx, hopDeath{hopRef: hopRef{"main", 0}, unit: d.main().hops[0].unit})
	if got := strings.Join(d.running(), ","); got != "b" {
		t.Fatalf("after %d deaths running %s", deathLimit, got)
	}
	// Each exit is recorded, then the diagnosis and the failover it caused.
	want := "unit-exit:exits=1,backoff=1s unit-exit:exits=2,backoff=2s unit-exit:exits=3 fault:trigger=unit-exits failover:cause=core-crash,trigger=unit-exits,to=b"
	if got := strings.Join(events(), " "); got != want {
		t.Errorf("events %s\nwant   %s", got, want)
	}
	// A retired unit's exit is not a death.
	old := d.main().hops[0].unit
	d.failHop(ctx, d.main(), 0, failWhy{})
	d.onDeath(ctx, hopDeath{hopRef: hopRef{"main", 0}, unit: old})
	if len(d.main().hops[0].deaths) != 0 {
		t.Fatal("retired unit counted as a death")
	}
}

// Reloading with a longer chain keeps the hops that did not change.
func TestReloadExtendsChainFromFirstChange(t *testing.T) {
	d, _ := chainDaemon(t, map[string][]string{"entry": {"e1"}}, "entry")
	ctx := context.Background()
	d.start(ctx)
	entry := d.main().hops[0].unit

	c := *d.config()
	c.Pools = map[string]config.PoolConfig{"entry": c.Pools["entry"], "exit": {Links: []string{vless("x1")}}}
	c.Chains = map[string][]string{"main": {"entry", "exit"}}
	d.applyReload(ctx, &c)
	if got := strings.Join(d.running(), ","); got != "e1,x1" {
		t.Fatalf("running %s", got)
	}
	if d.main().hops[0].unit != entry {
		t.Fatal("unchanged entry was restarted")
	}

	c2 := c
	c2.Chains = map[string][]string{"main": {"exit"}}
	d.applyReload(ctx, &c2)
	if got := strings.Join(d.running(), ","); got != "x1" {
		t.Fatalf("running %s", got)
	}
}

// Chains run apart: failing one over leaves the other alone, each has its
// own targets, and a chain dropped on reload stops with its targets unset.
func TestChainsRunApart(t *testing.T) {
	d, _ := chainsDaemon(t, map[string][]string{"entry": {"e1", "e2"}, "exit": {"x1", "x2"}},
		map[string][]string{"main": {"entry", "exit"}, "short": {"exit"}})
	ctx := context.Background()
	d.start(ctx)
	if got := strings.Join(d.running(), ",") + "|" + strings.Join(d.runningIn("short"), ","); got != "e1,x1|x1" {
		t.Fatalf("running %s", got)
	}
	short := d.chains["short"].hops[0].unit
	d.failHop(ctx, d.main(), 1, failWhy{})
	if d.chains["short"].hops[0].unit != short {
		t.Fatal("failing main over touched short")
	}
	if got := strings.Join(d.running(), ","); got != "e1,x2" {
		t.Fatalf("main running %s", got)
	}
	for _, target := range []string{"main/hop-0", "main/hop-1", "main/exit", "short/hop-0", "short/exit"} {
		if !d.rt.Active(target) {
			t.Errorf("target %s unset", target)
		}
	}

	c := *d.config()
	c.Chains = map[string][]string{"main": {"entry", "exit"}}
	d.applyReload(ctx, &c)
	if d.chains["short"] != nil {
		t.Fatal("dropped chain still runs")
	}
	if d.rt.Active("short/exit") || d.rt.Active("short/hop-0") {
		t.Fatal("dropped chain's targets still set")
	}
}

// A route leaving after hop k is up once hops 0..k run, whatever the rest.
func TestRouteUpCountsLeadingHops(t *testing.T) {
	d, _ := chainDaemon(t, map[string][]string{"entry": {"e1"}, "exit": {"x1"}}, "entry", "exit")
	d.start(context.Background())
	cr := d.main()
	if !cr.routeUp(0) || !cr.routeUp(1) || !cr.routeUp(-1) {
		t.Fatalf("upHops %d", cr.upHops.Load())
	}
	cr.hops[1].unit = nil
	d.publishStatus()
	if !cr.routeUp(0) || cr.routeUp(1) || cr.routeUp(-1) {
		t.Fatalf("exit down: upHops %d", cr.upHops.Load())
	}
	cr.hops[0].unit = nil
	cr.hops[1].unit = &fakeUnit{done: make(chan struct{})}
	d.publishStatus()
	if cr.routeUp(0) || cr.routeUp(-1) {
		t.Fatalf("entry down: upHops %d", cr.upHops.Load())
	}
}

// A route leaving after hop k blames only hops 0..k: the hops past it carry
// none of its traffic.
func TestRouteFailoverLocalizesWithinItsPrefix(t *testing.T) {
	d, _ := chainDaemon(t, map[string][]string{"a": {"a1", "a2"}, "b": {"b1"}, "c": {"c1"}}, "a", "b", "c")
	ctx := context.Background()
	d.start(ctx)
	var probed []int
	d.probeHop = func(_ context.Context, _ string, k int) diag.ProbeResult {
		probed = append(probed, k)
		return diag.ProbeResult{OK: true}
	}
	out := make(chan localized, 1)
	d.failover(ctx, failReq{chain: "main", upTo: 1}, out)
	if l := <-out; l.hop != 1 || fmt.Sprint(probed) != "[0]" {
		t.Fatalf("blamed hop %d after probing %v", l.hop, probed)
	}
	d.main().localizing = false
	d.failover(ctx, failReq{chain: "main", upTo: 0}, out)
	d.verdict(ctx, <-out)
	if got := strings.Join(d.running(), ","); got != "a2,b1,c1" || fmt.Sprint(probed) != "[0]" {
		t.Fatalf("a hop-0 route fails hop 0 over without probing; running %s after probing %v", got, probed)
	}
}
