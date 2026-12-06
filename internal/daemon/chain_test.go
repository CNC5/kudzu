package daemon

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"kudzu/internal/config"
	"kudzu/internal/cores"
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
	cfg := &config.Config{CacheFile: filepath.Join(t.TempDir(), "cache.json"), Chain: chain, Pools: map[string]config.PoolConfig{}}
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
	d.buildPools(cfg)
	return d, &started
}

func (d *Daemon) running() []string {
	var out []string
	for _, h := range d.hops {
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
	d.applyChain(context.Background(), 0)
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
	if !d.chainUp.Load() {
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
	d.applyChain(context.Background(), 0)
	exit := d.hops[1].unit
	d.failHop(context.Background(), 0)
	if got := strings.Join(d.running(), ","); got != "e2,x1" {
		t.Fatalf("running %s", got)
	}
	if d.hops[1].unit != exit {
		t.Fatal("exit unit was restarted")
	}
}

func TestStartFailureTriesNextLink(t *testing.T) {
	d, _ := chainDaemon(t, map[string][]string{"p": {"dead1", "ok1"}}, "p")
	d.applyChain(context.Background(), 0)
	if got := strings.Join(d.running(), ","); got != "ok1" {
		t.Fatalf("running %s", got)
	}
}

// A pool with no link that starts leaves its hop down (fail closed) and asks
// for a refresh of that pool.
func TestPoolExhaustedFailsClosedAndRefreshes(t *testing.T) {
	d, _ := chainDaemon(t, map[string][]string{"p": {"dead1", "dead2"}}, "p")
	d.applyChain(context.Background(), 0)
	if got := strings.Join(d.running(), ","); got != "-" {
		t.Fatalf("running %s", got)
	}
	if d.chainUp.Load() {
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
	d.applyChain(context.Background(), 0)
	d.failHop(context.Background(), 0)
	d.failHop(context.Background(), 0)
	if got := strings.Join(d.running(), ","); got != "a" {
		t.Fatalf("running %s", got)
	}
	if name := <-d.refreshCh; name != "p" {
		t.Fatalf("refresh %q", name)
	}
}

// The same pool on adjacent hops never chains a link to itself.
func TestAdjacentHopsAvoidSameLink(t *testing.T) {
	d, _ := chainDaemon(t, map[string][]string{"p": {"a", "b"}}, "p", "p")
	d.applyChain(context.Background(), 0)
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
		d.probeHop = func(_ context.Context, k int) error {
			if tc.failing[k] {
				return errors.New("no response")
			}
			return nil
		}
		if got := d.localize(context.Background(), 3); got != tc.want {
			t.Errorf("failing %v: blamed hop %d, want %d", tc.failing, got, tc.want)
		}
	}
}

// A unit that keeps exiting is restarted on its link, then failed over.
func TestRepeatedDeathsFailOver(t *testing.T) {
	d, _ := chainDaemon(t, map[string][]string{"p": {"a", "b"}}, "p")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d.applyChain(ctx, 0)
	for i := 0; i < deathLimit-1; i++ {
		d.onDeath(ctx, hopDeath{i: 0, unit: d.hops[0].unit})
		if got := strings.Join(d.running(), ","); got != "a" {
			t.Fatalf("death %d: running %s", i+1, got)
		}
	}
	d.onDeath(ctx, hopDeath{i: 0, unit: d.hops[0].unit})
	if got := strings.Join(d.running(), ","); got != "b" {
		t.Fatalf("after %d deaths running %s", deathLimit, got)
	}
	// A retired unit's exit is not a death.
	old := d.hops[0].unit
	d.failHop(ctx, 0)
	d.onDeath(ctx, hopDeath{i: 0, unit: old})
	if len(d.hops[0].deaths) != 0 {
		t.Fatal("retired unit counted as a death")
	}
}

// Reloading with a longer chain keeps the hops that did not change.
func TestReloadExtendsChainFromFirstChange(t *testing.T) {
	d, _ := chainDaemon(t, map[string][]string{"entry": {"e1"}, "exit": {"x1"}}, "entry")
	ctx := context.Background()
	d.applyChain(ctx, 0)
	entry := d.hops[0].unit

	c := *d.config()
	c.Pools = map[string]config.PoolConfig{"entry": c.Pools["entry"], "exit": c.Pools["exit"]}
	c.Chain = []string{"entry", "exit"}
	d.applyReload(ctx, &c)
	if got := strings.Join(d.running(), ","); got != "e1,x1" {
		t.Fatalf("running %s", got)
	}
	if d.hops[0].unit != entry {
		t.Fatal("unchanged entry was restarted")
	}

	c2 := c
	c2.Chain = []string{"exit"}
	d.applyReload(ctx, &c2)
	if got := strings.Join(d.running(), ","); got != "x1" {
		t.Fatalf("running %s", got)
	}
}
