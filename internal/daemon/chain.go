package daemon

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"time"

	"kudzu/internal/config"
	"kudzu/internal/cores"
	"kudzu/internal/coreunit"
	"kudzu/internal/link"
	"kudzu/internal/router"
	"kudzu/internal/subscription"
)

const (
	// drain is how long a replaced hop's unit (and relay) keeps carrying the
	// flows opened through it.
	drain = 5 * time.Second
	// deathLimit unit exits within deathWindow fail the hop over; fewer
	// restart it on the same link with backoff.
	deathLimit  = 3
	deathWindow = time.Minute
)

// hopUnit is a running core unit as the chain uses it (coreunit.Unit; a fake
// in tests).
type hopUnit interface {
	Target() *router.Target
	Core() string
	Done() <-chan struct{}
	Stop()
}

// candidate is one pool link placed on its core.
type candidate struct {
	link   *link.ProxyLink
	placed *cores.Placed
}

// pool is one failover group: its subscriptions and the links that placed.
type pool struct {
	name  string
	cfg   config.PoolConfig
	sub   *subscription.Manager
	cands []candidate
}

// hop is one position in the chain. hop 0 dials its server directly; hop i>0
// dials relay "relay-<i>", which reaches its server through target "hop-<i-1>".
type hop struct {
	i     int
	pool  string
	idx   int
	cand  *candidate
	unit  hopUnit
	relay string
	// relayGen numbers this hop's relays, so a replacement's relay never
	// shares a name with the one still draining.
	relayGen int
	deaths   []time.Time
}

func hopTarget(i int) string { return "hop-" + strconv.Itoa(i) }

// hopDeath reports that a hop's unit exited on its own.
type hopDeath struct {
	i    int
	unit hopUnit
}

// placeLinks places every link on its core, skipping (with a log line) those
// no core takes, so pool indices stay dense.
func (d *Daemon) placeLinks(name string, links []*link.ProxyLink) []candidate {
	var out []candidate
	for _, l := range links {
		ob, err := l.Outbound()
		if err == nil {
			var p *cores.Placed
			if p, err = d.cores.Place(ob); err == nil {
				out = append(out, candidate{link: l, placed: p})
				continue
			}
		}
		slog.Debug("skipping link", "pool", name, "link", l.Name, "err", err)
	}
	return out
}

// buildPools (re)creates the pool managers from the current config, keeping
// a pool's manager when its definition did not change.
func (d *Daemon) buildPools(c *config.Config) (changed map[string]bool) {
	defs, chain := c.ResolvedPools()
	changed = map[string]bool{}
	next := map[string]*pool{}
	keep := map[string]bool{}
	for name, def := range defs {
		keep[name] = true
		subs := c.PoolSubscriptions(def)
		if old := d.pools[name]; old != nil && samePool(old, def, subs, d.poolSubs[name]) {
			next[name] = old
			continue
		}
		next[name] = &pool{name: name, cfg: def, sub: subscription.New(name, subs, def.Links, def.Filter, d.store)}
		changed[name] = true
	}
	d.store.Retain(keep)
	d.pools = next
	d.poolSubs = map[string][]config.SubscriptionConfig{}
	for name, def := range defs {
		d.poolSubs[name] = c.PoolSubscriptions(def)
	}
	d.chain = chain
	for name := range changed {
		d.repool(name)
	}
	return changed
}

func samePool(old *pool, def config.PoolConfig, subs, oldSubs []config.SubscriptionConfig) bool {
	return fmt.Sprint(old.cfg) == fmt.Sprint(def) && fmt.Sprintf("%+v", subs) == fmt.Sprintf("%+v", oldSubs)
}

// repool re-places a pool's current links.
func (d *Daemon) repool(name string) {
	p := d.pools[name]
	if p == nil {
		return
	}
	p.cands = d.placeLinks(name, p.sub.Current())
	slog.Debug("pool placed", "pool", name, "links", len(p.cands))
}

// pick returns hop h's candidate at its index, stepping past a link the hop
// before it already uses (a link chained to itself goes nowhere new).
func (d *Daemon) pick(h *hop) *candidate {
	cands := d.pools[h.pool].cands
	if len(cands) == 0 {
		return nil
	}
	h.idx %= len(cands)
	c := &cands[h.idx]
	if h.i > 0 && len(cands) > 1 {
		if prev := d.hops[h.i-1].cand; prev != nil && prev.link.Key() == c.link.Key() {
			h.idx = (h.idx + 1) % len(cands)
			c = &cands[h.idx]
		}
	}
	return c
}

// applyChain makes the running chain match d.chain from hop `from` on:
// extra hops stop, missing ones are created, and every hop from `from`
// starts on its pool's current pick.
func (d *Daemon) applyChain(ctx context.Context, from int) {
	for len(d.hops) > len(d.chain) {
		h := d.hops[len(d.hops)-1]
		d.retire(h.unit, h.relay, h.i)
		d.rt.Flip(hopTarget(h.i), nil)
		d.hops = d.hops[:len(d.hops)-1]
	}
	for i, name := range d.chain {
		if i >= len(d.hops) {
			d.hops = append(d.hops, &hop{i: i, pool: name})
			if from > i {
				from = i
			}
		}
		if d.hops[i].pool != name {
			d.hops[i] = &hop{i: i, pool: name, unit: d.hops[i].unit, relay: d.hops[i].relay, relayGen: d.hops[i].relayGen}
			if from > i {
				from = i
			}
		}
	}
	for i := from; i < len(d.hops); i++ {
		d.replaceHop(ctx, i, true)
	}
	// A shortened chain has a new exit.
	if n := len(d.hops); n > 0 && d.hops[n-1].unit != nil {
		d.rt.Flip(router.Exit, d.hops[n-1].unit.Target())
	}
	d.publishStatus()
}

// replaceHop (re)starts hop i on its pool's pick, trying further links on
// failure. Without force, a hop already running its pick is left alone. When
// no link of the pool starts, the hop's target is unset (flows fail closed)
// and the pool is refreshed.
func (d *Daemon) replaceHop(ctx context.Context, i int, force bool) {
	h := d.hops[i]
	p := d.pools[h.pool]
	if p == nil {
		return
	}
	for tries := 0; tries < len(p.cands); tries++ {
		c := d.pick(h)
		if c == nil {
			break
		}
		if !force && h.unit != nil && h.cand != nil && h.cand.link.Key() == c.link.Key() {
			return
		}
		u, relay, err := d.startHop(ctx, h, c)
		if err != nil {
			slog.Warn("hop failed to start, trying the next link", "hop", i, "pool", h.pool, "link", c.link.Name, "err", err)
			h.idx++
			continue
		}
		oldUnit, oldRelay := h.unit, h.relay
		h.cand, h.unit, h.relay = c, u, relay
		d.rt.Flip(hopTarget(i), u.Target())
		if i == len(d.hops)-1 {
			d.rt.Flip(router.Exit, u.Target())
		}
		d.exitGen.Add(1)
		d.retire(oldUnit, oldRelay, i)
		go d.watchUnit(ctx, i, u)
		slog.Info("hop active", "hop", i, "pool", h.pool, "idx", h.idx, "of", len(p.cands), "link", c.link.Name, "core", u.Core())
		return
	}
	slog.Error("no link of the pool could start; the hop is down until a refresh", "hop", i, "pool", h.pool)
	d.retire(h.unit, h.relay, i)
	h.cand, h.unit, h.relay = nil, nil, ""
	d.rt.Flip(hopTarget(i), nil)
	if i == len(d.hops)-1 {
		d.rt.Flip(router.Exit, nil)
	}
	d.exitGen.Add(1)
	d.requestRefresh(h.pool)
}

// startHop starts c as hop h: through a fresh relay for a chained hop.
func (d *Daemon) startHop(ctx context.Context, h *hop, c *candidate) (hopUnit, string, error) {
	placed := c.placed
	relay := ""
	if h.i > 0 {
		host, port := c.placed.Server()
		h.relayGen++
		relay = fmt.Sprintf("relay-%d-%d", h.i, h.relayGen)
		rp, err := d.rt.Relay(relay, hopTarget(h.i-1), router.Addr{Host: host, Port: port})
		if err != nil {
			return nil, "", err
		}
		placed = placed.Relayed(rp)
	}
	u, err := d.startUnit(ctx, hopTarget(h.i), placed)
	if err != nil {
		if relay != "" {
			d.rt.CloseRelay(relay)
		}
		return nil, "", err
	}
	return u, relay, nil
}

// startCoreUnit is startUnit's default: a coreunit for placed.
func (d *Daemon) startCoreUnit(ctx context.Context, name string, placed *cores.Placed) (hopUnit, error) {
	c := d.config()
	core := placed.Entry.Name
	bin, err := d.cores.Binary(c.DataDir, core)
	if err != nil {
		return nil, err
	}
	dataDir, _ := filepath.Abs(c.DataDir)
	return coreunit.Start(ctx, coreunit.Spec{
		Name: name, Placed: placed, Binary: bin, Key: d.unitKey,
		RuntimeDir: d.runtimeDir, AssetDir: filepath.Join(dataDir, "cores", core, "assets"),
	})
}

// retire stops a replaced unit and its relay once their flows have drained.
func (d *Daemon) retire(u hopUnit, relay string, i int) {
	if u == nil && relay == "" {
		return
	}
	if u != nil {
		d.retired[u] = true
	}
	go func() {
		time.Sleep(drain)
		if u != nil {
			u.Stop()
		}
		if relay != "" {
			d.rt.CloseRelay(relay)
		}
	}()
}

// watchUnit reports a unit's own exit to the main loop.
func (d *Daemon) watchUnit(ctx context.Context, i int, u hopUnit) {
	select {
	case <-ctx.Done():
	case <-u.Done():
		select {
		case d.deathCh <- hopDeath{i: i, unit: u}:
		case <-ctx.Done():
		}
	}
}

// onDeath restarts a hop whose unit exited, on the same link with backoff,
// until it has died deathLimit times within deathWindow; then the hop fails
// over.
func (d *Daemon) onDeath(ctx context.Context, ev hopDeath) {
	if ev.i >= len(d.hops) || d.hops[ev.i].unit != ev.unit || d.retired[ev.unit] {
		delete(d.retired, ev.unit)
		return
	}
	h := d.hops[ev.i]
	now := time.Now()
	recent := h.deaths[:0]
	for _, t := range h.deaths {
		if now.Sub(t) < deathWindow {
			recent = append(recent, t)
		}
	}
	h.deaths = append(recent, now)
	if len(h.deaths) >= deathLimit {
		slog.Warn("hop core keeps exiting, failing over", "hop", ev.i, "core", ev.unit.Core(), "exits", len(h.deaths))
		h.deaths = nil
		d.failHop(ctx, ev.i)
		return
	}
	backoff := time.Second << (len(h.deaths) - 1)
	slog.Warn("hop core exited, restarting", "hop", ev.i, "core", ev.unit.Core(), "in", backoff)
	time.AfterFunc(backoff, func() {
		select {
		case d.restartCh <- ev.i:
		case <-ctx.Done():
		}
	})
}

// failHop moves hop i to the next link of its pool; past the last one it
// wraps and refreshes the pool.
func (d *Daemon) failHop(ctx context.Context, i int) {
	if i >= len(d.hops) {
		return
	}
	h := d.hops[i]
	h.idx++
	if n := len(d.pools[h.pool].cands); n == 0 || h.idx >= n {
		slog.Warn("pool exhausted, refreshing its subscriptions", "hop", i, "pool", h.pool)
		h.idx = 0
		d.requestRefresh(h.pool)
	}
	d.replaceHop(ctx, i, true)
	d.publishStatus()
}

// refreshPool refetches a pool and moves every hop on it to the new links,
// keeping a hop on its current link when that link is still listed.
func (d *Daemon) refreshPool(ctx context.Context, name string) {
	p := d.pools[name]
	if p == nil {
		return
	}
	rctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	links, err := p.sub.Refresh(rctx)
	cancel()
	if err != nil {
		slog.Warn("subscription refresh failed, keeping current links", "pool", name, "err", err)
	}
	if len(links) == 0 && err != nil {
		return
	}
	d.lastRefresh = time.Now()
	d.repool(name)
	slog.Info("pool refreshed", "pool", name, "links", len(p.cands))
	for _, h := range d.hops {
		if h.pool != name {
			continue
		}
		h.idx = 0
		if h.cand != nil {
			for j, c := range p.cands {
				if c.link.Key() == h.cand.link.Key() {
					h.idx = j
				}
			}
		}
		d.replaceHop(ctx, h.i, h.unit == nil)
	}
	d.publishStatus()
}

// localize finds the failing hop of a chain whose end-to-end traffic failed:
// it probes each prefix (hop 0 alone, hops 0-1, ...) and returns the first
// hop whose prefix fails. If every proper prefix works, the exit hop is the
// one to blame.
func (d *Daemon) localize(ctx context.Context, n int) int {
	for k := 0; k < n-1; k++ {
		if err := d.probeHop(ctx, k); err != nil {
			slog.Info("chain prefix probe failed", "hop", k, "err", err)
			return k
		}
	}
	return n - 1
}

// probeHopHTTP sends one probe request through hop k's own target: through
// hops 0..k and out of hop k.
func (d *Daemon) probeHopHTTP(ctx context.Context, k int) error {
	pc := d.config().Probe
	client := &http.Client{
		Timeout: pc.Timeout,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				host, port, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				p, _ := strconv.Atoi(port)
				return d.rt.DialVia(ctx, hopTarget(k), router.Addr{Host: host, Port: uint16(p)})
			},
			DisableKeepAlives: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	if !d.doProbe(ctx, client, pickDestination(pc.Destinations)) {
		return fmt.Errorf("no response through hop %d", k)
	}
	return nil
}

// requestRefresh asks the main loop to refresh a pool (coalesced per pool).
func (d *Daemon) requestRefresh(name string) {
	select {
	case d.refreshCh <- name:
	default:
		// Full: a refresh is already queued; the pool is picked up by the
		// next periodic or exhaustion refresh.
	}
}
