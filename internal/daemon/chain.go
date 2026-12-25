package daemon

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"sort"
	"strconv"
	"sync/atomic"
	"time"

	"kudzu/internal/config"
	"kudzu/internal/cores"
	"kudzu/internal/coreunit"
	"kudzu/internal/diag"
	"kudzu/internal/history"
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
	// exhaustRefreshEvery is how often wrapping past a pool's last link
	// refetches it: a small pool failing over back and forth would
	// otherwise refetch its subscription on every other failover.
	exhaustRefreshEvery = 10 * time.Minute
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
	// exhaustRefresh is when a failover past the last link last asked for
	// a refresh (main loop).
	exhaustRefresh time.Time
}

// chainRun is one named chain: the pool of each hop, the hops running it,
// and what the monitor and probe read about it from other goroutines.
type chainRun struct {
	name  string
	pools []string
	hops  []*hop

	// gen changes whenever the path out (any hop) changes, so the monitor
	// and probe restart their counts. Written by the main loop.
	gen atomic.Int64
	// upHops is how many leading hops have a running unit: the chain is up
	// when it is len(hops), and a route leaving after hop k when it is > k.
	upHops atomic.Int32
	// lastActivity holds the unix-nanos of the most recent real user traffic
	// through the chain, written by connectionMonitor and read by the probe
	// so it stays silent (gap-filling only) while genuine browsing is
	// underway.
	lastActivity atomic.Int64
	probe        atomic.Pointer[probeState]
	stopProbe    context.CancelFunc
	// probes are the latest probe results; nudge cuts the probe's wait
	// short (the local network came back).
	probes probeRing
	nudge  chan struct{}
	// fault is the latest diagnosis, until traffic or the probe works
	// again; view the hops as diagnosis reads them (publishViews).
	fault atomic.Pointer[diag.Diagnosis]
	view  atomic.Pointer[[]hopView]
	// localizing is whether a localize of this chain is running (main loop).
	localizing bool
}

// routeUp reports whether every hop up to hop (the chain's exit when < 0)
// has a running unit.
func (cr *chainRun) routeUp(hop int) bool {
	n := int(cr.upHops.Load())
	if hop < 0 {
		return n > 0 && n == len(cr.pools)
	}
	return n > hop
}

// hop is one position in a chain. hop 0 dials its server directly; hop i>0
// dials relay "relay-<chain>-<i>-<gen>", which reaches its server through
// target "<chain>/hop-<i-1>".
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
	// since is when the hop's current unit went live: flows and probes
	// before it were another link's.
	since time.Time
}

// hopTarget is the router target of a chain's hop i; exitTarget that of its
// last hop, where flows routed to the whole chain go.
func hopTarget(chain string, i int) string { return chain + "/hop-" + strconv.Itoa(i) }
func exitTarget(chain string) string       { return chain + "/exit" }

// routeTarget is the router target of a listener route.
func routeTarget(r config.Route) string {
	if r.Hop < 0 {
		return exitTarget(r.Chain)
	}
	return hopTarget(r.Chain, r.Hop)
}

// hopRef names one hop of one chain.
type hopRef struct {
	chain string
	i     int
}

// hopDeath reports that a hop's unit exited on its own.
type hopDeath struct {
	hopRef
	unit hopUnit
}

// failReq asks the main loop to fail a chain over after end-to-end traffic
// through hops 0..upTo failed (upTo < 0: the whole chain); trigger is what
// noticed (stall, rst, dead-flows, probe).
type failReq struct {
	chain   string
	upTo    int
	trigger string
	// onset is when what the trigger noticed began (zero: unknown).
	onset time.Time
}

// target is the router target whose traffic failed.
func (f failReq) target() string {
	if f.upTo < 0 {
		return exitTarget(f.chain)
	}
	return hopTarget(f.chain, f.upTo)
}

// placeLinks places every link on its core, skipping (with a log line) those
// no core takes, so pool indices stay dense. A name the pool already has
// gets " #2", " #3", ... (on a copy), so status and history tell the links
// apart.
func (d *Daemon) placeLinks(name string, links []*link.ProxyLink) []candidate {
	var out []candidate
	seen := map[string]int{}
	for _, l := range links {
		p, err := d.cores.Place(l.Outbound)
		if err == nil {
			if seen[l.Name]++; seen[l.Name] > 1 {
				c := *l
				c.Name = fmt.Sprintf("%s #%d", l.Name, seen[l.Name])
				for seen[c.Name] > 0 {
					seen[l.Name]++
					c.Name = fmt.Sprintf("%s #%d", l.Name, seen[l.Name])
				}
				seen[c.Name]++
				l = &c
			}
			out = append(out, candidate{link: l, placed: p})
			continue
		}
		slog.Debug("skipping link", "pool", name, "link", l.Name, "err", err)
	}
	return out
}

// buildPools (re)creates the pool managers from the current config, keeping
// a pool's manager when its definition did not change, and returns the chain
// definitions to run.
func (d *Daemon) buildPools(c *config.Config) (chains map[string][]string, changed map[string]bool) {
	defs, chains := c.ResolvedChains()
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
		next[name] = &pool{name: name, cfg: def, sub: subscription.New(name, subs, def.Links, def.Filter, d.store, d.cores)}
		changed[name] = true
	}
	d.store.Retain(keep)
	d.pools = next
	d.poolSubs = map[string][]config.SubscriptionConfig{}
	for name, def := range defs {
		d.poolSubs[name] = c.PoolSubscriptions(def)
	}
	for name := range changed {
		d.repool(name)
	}
	return chains, changed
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

// chainNames returns the running chains' names, sorted (main loop).
func (d *Daemon) chainNames() []string {
	names := make([]string, 0, len(d.chains))
	for n := range d.chains {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// publishChains hands the monitor the current chain set.
func (d *Daemon) publishChains() {
	m := make(map[string]*chainRun, len(d.chains))
	for n, cr := range d.chains {
		m[n] = cr
	}
	d.chainsSnap.Store(&m)
}

// applyChains makes the running chains match defs: removed chains stop,
// added ones start, and a changed one re-applies from its first hop whose pool
// changed (or from hop 0 for every chain with all).
func (d *Daemon) applyChains(ctx context.Context, defs map[string][]string, changed map[string]bool, all bool) {
	for name, cr := range d.chains {
		if _, ok := defs[name]; ok {
			continue
		}
		slog.Info("chain removed", "chain", name)
		cr.pools = nil
		d.applyChain(ctx, cr, 0)
		if cr.stopProbe != nil {
			cr.stopProbe()
		}
		d.rt.Flip(exitTarget(name), nil)
		delete(d.chains, name)
	}
	names := make([]string, 0, len(defs))
	for n := range defs {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		pools := defs[name]
		cr := d.chains[name]
		if cr == nil {
			cr = &chainRun{name: name, nudge: make(chan struct{}, 1)}
			d.chains[name] = cr
			d.startProbe(ctx, cr)
		}
		old := cr.pools
		cr.pools = append([]string(nil), pools...)
		from := len(pools)
		for i := range pools {
			if all || i >= len(old) || old[i] != pools[i] || changed[pools[i]] {
				from = i
				break
			}
		}
		if from < len(pools) || len(old) != len(pools) || len(cr.hops) != len(pools) {
			d.applyChain(ctx, cr, from)
		}
	}
	d.publishChains()
	d.publishStatus()
}

// pick returns hop h's candidate at its index, stepping past a link the hop
// before it already uses (a link chained to itself goes nowhere new).
func (d *Daemon) pick(cr *chainRun, h *hop) *candidate {
	cands := d.pools[h.pool].cands
	if len(cands) == 0 {
		return nil
	}
	h.idx %= len(cands)
	c := &cands[h.idx]
	if h.i > 0 && len(cands) > 1 {
		if prev := cr.hops[h.i-1].cand; prev != nil && prev.link.Key() == c.link.Key() {
			h.idx = (h.idx + 1) % len(cands)
			c = &cands[h.idx]
		}
	}
	return c
}

// applyChain makes a chain's running hops match its pools from hop `from`
// on: extra hops stop, missing ones are created, and every hop from `from`
// starts on its pool's current pick.
func (d *Daemon) applyChain(ctx context.Context, cr *chainRun, from int) {
	for len(cr.hops) > len(cr.pools) {
		h := cr.hops[len(cr.hops)-1]
		d.retire(h.unit, h.relay)
		d.rt.Flip(hopTarget(cr.name, h.i), nil)
		cr.hops = cr.hops[:len(cr.hops)-1]
		cr.gen.Add(1)
	}
	for i, name := range cr.pools {
		if i >= len(cr.hops) {
			cr.hops = append(cr.hops, &hop{i: i, pool: name})
			if from > i {
				from = i
			}
		}
		if cr.hops[i].pool != name {
			cr.hops[i] = &hop{i: i, pool: name, unit: cr.hops[i].unit, relay: cr.hops[i].relay, relayGen: cr.hops[i].relayGen}
			if from > i {
				from = i
			}
		}
	}
	for i := from; i < len(cr.hops); i++ {
		d.replaceHop(ctx, cr, i, true)
	}
	// A shortened chain has a new exit.
	if n := len(cr.hops); n > 0 && cr.hops[n-1].unit != nil {
		d.rt.Flip(exitTarget(cr.name), cr.hops[n-1].unit.Target())
	}
	d.publishStatus()
}

// replaceHop (re)starts hop i on its pool's pick, trying further links on
// failure. Without force, a hop already running its pick is left alone. When
// no link of the pool starts, the hop's target is unset (flows fail closed)
// and the pool is refreshed.
func (d *Daemon) replaceHop(ctx context.Context, cr *chainRun, i int, force bool) {
	h := cr.hops[i]
	p := d.pools[h.pool]
	if p == nil {
		return
	}
	last := i == len(cr.hops)-1
	for tries := 0; tries < len(p.cands); tries++ {
		c := d.pick(cr, h)
		if c == nil {
			break
		}
		if !force && h.unit != nil && h.cand != nil && h.cand.link.Key() == c.link.Key() {
			return
		}
		u, relay, err := d.startHop(ctx, cr, h, c)
		if err != nil {
			slog.Warn("hop failed to start, trying the next link", "chain", cr.name, "hop", i, "pool", h.pool, "link", c.link.Name, "err", err)
			h.idx++
			continue
		}
		oldUnit, oldRelay := h.unit, h.relay
		h.cand, h.unit, h.relay, h.since = c, u, relay, time.Now()
		d.rt.Flip(hopTarget(cr.name, i), u.Target())
		if last {
			d.rt.Flip(exitTarget(cr.name), u.Target())
		}
		cr.gen.Add(1)
		d.retire(oldUnit, oldRelay)
		go d.watchUnit(ctx, hopRef{cr.name, i}, u)
		slog.Info("hop active", "chain", cr.name, "hop", i, "pool", h.pool, "idx", h.idx, "of", len(p.cands), "link", c.link.Name, "core", u.Core())
		return
	}
	slog.Error("no link of the pool could start; the hop is down until a refresh", "chain", cr.name, "hop", i, "pool", h.pool)
	d.retire(h.unit, h.relay)
	h.cand, h.unit, h.relay, h.since = nil, nil, "", time.Now()
	d.rt.Flip(hopTarget(cr.name, i), nil)
	if last {
		d.rt.Flip(exitTarget(cr.name), nil)
	}
	cr.gen.Add(1)
	d.requestRefresh(h.pool)
}

// startHop starts c as hop h: through a fresh relay for a chained hop.
func (d *Daemon) startHop(ctx context.Context, cr *chainRun, h *hop, c *candidate) (hopUnit, string, error) {
	placed := c.placed
	relay := ""
	if h.i > 0 {
		host, port := c.placed.Server()
		h.relayGen++
		relay = fmt.Sprintf("relay-%s-%d-%d", cr.name, h.i, h.relayGen)
		rp, err := d.rt.Relay(relay, hopTarget(cr.name, h.i-1), router.Addr{Host: host, Port: port})
		if err != nil {
			return nil, "", err
		}
		placed = placed.Relayed(rp)
	}
	u, err := d.startUnit(ctx, cr.name+"-hop-"+strconv.Itoa(h.i), placed)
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
func (d *Daemon) retire(u hopUnit, relay string) {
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
func (d *Daemon) watchUnit(ctx context.Context, ref hopRef, u hopUnit) {
	select {
	case <-ctx.Done():
	case <-u.Done():
		select {
		case d.deathCh <- hopDeath{hopRef: ref, unit: u}:
		case <-ctx.Done():
		}
	}
}

// hopOf returns the hop ref names, or nil.
func (d *Daemon) hopOf(ref hopRef) (*chainRun, *hop) {
	cr := d.chains[ref.chain]
	if cr == nil || ref.i < 0 || ref.i >= len(cr.hops) {
		return nil, nil
	}
	return cr, cr.hops[ref.i]
}

// onDeath restarts a hop whose unit exited, on the same link with backoff,
// until it has died deathLimit times within deathWindow; then the hop fails
// over.
func (d *Daemon) onDeath(ctx context.Context, ev hopDeath) {
	cr, h := d.hopOf(ev.hopRef)
	if h == nil || h.unit != ev.unit || d.retired[ev.unit] {
		delete(d.retired, ev.unit)
		return
	}
	now := time.Now()
	recent := h.deaths[:0]
	for _, t := range h.deaths {
		if now.Sub(t) < deathWindow {
			recent = append(recent, t)
		}
	}
	h.deaths = append(recent, now)
	exit := map[string]string{"core": ev.unit.Core(), "exits": strconv.Itoa(len(h.deaths))}
	if e, ok := ev.unit.(unitErr); ok && e.Err() != nil {
		exit["err"] = e.Err().Error()
	}
	if len(h.deaths) >= deathLimit && d.held.Load() == nil {
		slog.Warn("hop core keeps exiting, failing over", "chain", cr.name, "hop", ev.i, "core", ev.unit.Core(), "exits", len(h.deaths))
		d.record(eventWith("unit-exit", d.seriesOf(cr, ev.i), exit))
		d.diagnoseDeaths(cr, ev.i, ev.unit, len(h.deaths))
		h.deaths = nil
		d.failHop(ctx, cr, ev.i, failWhy{cause: "core-crash", trigger: "unit-exits"})
		return
	}
	// While held for a local fault, a core that cannot reach its server
	// keeps its link: it restarts with the longest backoff.
	h.deaths = h.deaths[max(0, len(h.deaths)-(deathLimit-1)):]
	backoff := time.Second << (len(h.deaths) - 1)
	exit["backoff"] = backoff.String()
	d.record(eventWith("unit-exit", d.seriesOf(cr, ev.i), exit))
	slog.Warn("hop core exited, restarting", "chain", cr.name, "hop", ev.i, "core", ev.unit.Core(), "in", backoff)
	time.AfterFunc(backoff, func() {
		select {
		case d.restartCh <- ev.hopRef:
		case <-ctx.Done():
		}
	})
}

// failWhy is why a hop fails over, as its history event records it: the
// diagnosed cause and what noticed (stall, rst, dead-flows, probe,
// unit-exits, manual).
type failWhy struct {
	cause, trigger string
}

// failHop moves hop i to the next link of its pool; past the last one it
// wraps and refreshes the pool (at most every exhaustRefreshEvery).
func (d *Daemon) failHop(ctx context.Context, cr *chainRun, i int, why failWhy) {
	if i >= len(cr.hops) {
		return
	}
	h := cr.hops[i]
	sw := d.beginSwitch(cr, i)
	h.idx++
	exhausted := false
	if p := d.pools[h.pool]; len(p.cands) == 0 || h.idx >= len(p.cands) {
		h.idx = 0
		exhausted = true
		if time.Since(p.exhaustRefresh) >= exhaustRefreshEvery {
			slog.Warn("pool exhausted, refreshing its subscriptions", "chain", cr.name, "hop", i, "pool", h.pool)
			p.exhaustRefresh = time.Now()
			d.requestRefresh(h.pool)
		} else {
			slog.Debug("pool exhausted, refreshed recently; wrapping", "chain", cr.name, "hop", i, "pool", h.pool)
		}
	}
	d.replaceHop(ctx, cr, i, true)
	attrs := map[string]string{}
	if why.cause != "" {
		attrs["cause"] = why.cause
	}
	if why.trigger != "" {
		attrs["trigger"] = why.trigger
	}
	if exhausted {
		attrs["exhausted"] = "true"
	}
	sw.end(d, "failover", attrs)
	d.publishStatus()
}

// linkSwitch is a hop's link before a failover, select or restart, for the
// event recorded once the hop runs its new one.
type linkSwitch struct {
	cr      *chainRun
	i       int
	series  history.Series
	from    string
	fromIdx int
}

func (d *Daemon) beginSwitch(cr *chainRun, i int) linkSwitch {
	h := cr.hops[i]
	sw := linkSwitch{cr: cr, i: i, series: d.seriesOf(cr, i), fromIdx: -1}
	if h.cand != nil && h.unit != nil {
		sw.from, sw.fromIdx = h.cand.link.Name, h.idx
	}
	return sw
}

// end records what as an event of the hop's old series, naming the link it
// left and the one it runs now ("" and index -1: none).
func (sw linkSwitch) end(d *Daemon, what string, attrs map[string]string) {
	h := sw.cr.hops[sw.i]
	to, toIdx := "", -1
	if h.cand != nil && h.unit != nil {
		to, toIdx = h.cand.link.Name, h.idx
	}
	attrs["pool"] = h.pool
	attrs["from"], attrs["fromIndex"] = sw.from, strconv.Itoa(sw.fromIdx)
	attrs["to"], attrs["toIndex"] = to, strconv.Itoa(toIdx)
	d.record(eventWith(what, sw.series, attrs))
}

// refreshPool refetches a pool and moves every hop on it, in every chain, to
// the new links, keeping a hop on its current link when that link is still
// listed.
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
	refresh := map[string]string{"links": strconv.Itoa(len(p.cands))}
	if err != nil {
		refresh["err"] = err.Error()
	}
	d.record(eventWith("refresh", history.Series{Hop: -1, Pool: name}, refresh))
	for _, cn := range d.chainNames() {
		cr := d.chains[cn]
		for _, h := range cr.hops {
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
			d.replaceHop(ctx, cr, h.i, h.unit == nil)
		}
	}
	d.publishStatus()
}

// localize finds the failing hop of a chain whose traffic through hops 0..n-1
// failed: it probes each prefix (hop 0 alone, hops 0-1, ...) and returns the
// first hop whose prefix fails, with the prefix results. If every proper
// prefix works, hop n-1 is the one to blame.
func (d *Daemon) localize(ctx context.Context, chain string, n int) (int, []diag.ProbeResult) {
	var res []diag.ProbeResult
	for k := 0; k < n-1; k++ {
		r := d.probeHop(ctx, chain, k)
		res = append(res, r)
		if !r.OK {
			slog.Info("chain prefix probe failed", "chain", chain, "hop", k, "stage", r.Stage, "outcome", r.Outcome)
			return k, res
		}
	}
	return n - 1, res
}

// probeHopHTTP sends one probe request through a chain's hop k's own target:
// through hops 0..k and out of hop k.
func (d *Daemon) probeHopHTTP(ctx context.Context, chain string, k int) diag.ProbeResult {
	return d.probeTargetHTTP(ctx, hopTarget(chain, k), probeReadBound())
}

// probeTargetHTTP sends one probe request through the named router target,
// reading up to bound of the body.
func (d *Daemon) probeTargetHTTP(ctx context.Context, target string, bound int64) diag.ProbeResult {
	pc := d.config().Probe
	client := probeClient(pc.Timeout, func(ctx context.Context, dst router.Addr) (net.Conn, error) {
		return d.rt.DialVia(ctx, router.Probe, target, dst)
	})
	client.Transport.(*http.Transport).DisableKeepAlives = true
	return d.doProbe(ctx, client, pickDestination(pc.Destinations), bound)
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
