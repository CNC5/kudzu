package daemon

import (
	"context"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/url"
	"path/filepath"
	"sort"
	"strconv"
	"time"

	"kudzu/internal/config"
	"kudzu/internal/control"
	"kudzu/internal/diag"
	"kudzu/internal/history"
	"kudzu/internal/router"
)

const (
	// evidenceWindow is how far back core log signals and probe results
	// count as evidence.
	evidenceWindow = 5 * time.Minute
	// activeEvery is about how often a held daemon checks the local network
	// actively (when the profile allows).
	activeEvery = 5 * time.Second
	// historyFlush is how often buffered history is written out, and
	// historyPrune how often old segments are removed.
	historyFlush = time.Minute
	historyPrune = time.Hour
)

// localPoll is how often a held daemon re-reads the local network (a
// variable for tests).
var localPoll = 2 * time.Second

// hopView is what diagnosis and the sampler need of one hop, published by
// the main loop (publishStatus) for other goroutines.
type hopView struct {
	pool, link string
	host       string
	port       uint16
	sni        string
	udp        bool
	unit       hopUnit
	since      time.Time
}

// unitSignals is a unit that reports its core's log signals
// (coreunit.Unit).
type unitSignals interface {
	Signals(since time.Time) map[string]int
}

// unitErr is a unit that reports why its core exited.
type unitErr interface{ Err() error }

// holdState is a failover hold for a local fault.
type holdState struct {
	since time.Time
	diag  diag.Diagnosis
}

// localState is the latest read of the local network.
type localState struct {
	at time.Time
	ev diag.LocalEvidence
}

// views returns the chain's hops as last published.
func (cr *chainRun) views() []hopView {
	if p := cr.view.Load(); p != nil {
		return *p
	}
	return nil
}

// pathSince is when the path out through hops 0..k (k < 0: the whole
// chain) last changed: a hop before the route's exit changing changes it.
func (cr *chainRun) pathSince(k int) time.Time {
	vs := cr.views()
	if k < 0 || k >= len(vs) {
		k = len(vs) - 1
	}
	var t time.Time
	for _, v := range vs[:k+1] {
		if v.since.After(t) {
			t = v.since
		}
	}
	return t
}

// flowsSince keeps the flows that opened at or after t: the earlier ones
// went out another way.
func flowsSince(fl []router.Flow, t time.Time) []router.Flow {
	out := fl[:0:0]
	for _, f := range fl {
		if !f.End.Add(-f.Dur).Before(t) {
			out = append(out, f)
		}
	}
	return out
}

// publishViews snapshots every chain's hops for diagnosis (main loop).
func (d *Daemon) publishViews() {
	for _, cr := range d.chains {
		vs := make([]hopView, len(cr.hops))
		for i, h := range cr.hops {
			v := hopView{pool: h.pool, unit: h.unit, since: h.since}
			if h.cand != nil {
				v.link = h.cand.link.Name
				if p := h.cand.placed; p != nil {
					v.host, v.port = p.Server()
					v.sni, v.udp = p.Handshake()
				}
			}
			vs[i] = v
		}
		cr.view.Store(&vs)
	}
}

// entryHost is the first chain's hop 0 server, which the route towards the
// internet is looked up for.
func (d *Daemon) entryHost() string {
	p := d.chainsSnap.Load()
	if p == nil {
		return ""
	}
	names := make([]string, 0, len(*p))
	for n := range *p {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if vs := (*p)[n].views(); len(vs) > 0 && vs[0].host != "" {
			return vs[0].host
		}
	}
	return ""
}

// checkLocal reads the local network (actively when active) and keeps the
// result for status and the sampler.
func (d *Daemon) checkLocal(ctx context.Context, server string, active bool) diag.LocalEvidence {
	ev := d.localCheck(ctx, server, active)
	if prev := d.local.Load(); prev != nil && !active && ev.GatewayRTT == 0 && time.Since(prev.at) < activeEvery*3 {
		// A passive read keeps the last measured gateway RTT for a while.
		ev.GatewayRTT = prev.ev.GatewayRTT
	}
	d.local.Store(&localState{at: time.Now(), ev: ev})
	return ev
}

// benignSNI is the unrelated name a server is compared with.
func (d *Daemon) benignSNI() string {
	c := d.config()
	if c.Diagnostics.BenignSNI != "" {
		return c.Diagnostics.BenignSNI
	}
	if u, err := url.Parse(pickDestination(c.Probe.Destinations)); err == nil {
		return u.Hostname()
	}
	return ""
}

// directDial dials outside the tunnel.
var directDial diag.DialFunc = (&net.Dialer{}).DialContext

// serverCheck is how hop k's server may be checked under vis: hop 0
// directly (when direct checks are allowed), a later hop through the hop
// before it (when in-tunnel ones are). fault adds the unrelated-SNI
// handshake, which a heartbeat never sends.
func (d *Daemon) serverCheck(chain string, k int, v hopView, vis config.Visibility, fault bool) (diag.ServerCheck, bool) {
	if v.host == "" {
		return diag.ServerCheck{}, false
	}
	sc := diag.ServerCheck{Addr: net.JoinHostPort(v.host, strconv.Itoa(int(v.port))), Via: -1, UDP: v.udp, SNI: v.sni}
	if fault {
		sc.Benign = d.benignSNI()
	}
	if k == 0 {
		if fault && !vis.DirectOnFault() || !fault && !vis.DirectHeartbeat() {
			return sc, false
		}
		sc.Dial = directDial
		return sc, true
	}
	if !vis.InTunnel() {
		return sc, false
	}
	sc.Via = k - 1
	sc.Dial = func(ctx context.Context, _, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		p, _ := strconv.Atoi(port)
		return d.rt.DialVia(ctx, router.Probe, hopTarget(chain, k-1), router.Addr{Host: host, Port: uint16(p)})
	}
	return sc, true
}

// investigate works out which of a chain's hops 0..n-1 failed and why. It
// reads the local network first: a local fault is a hold, not a failover.
// Runs off the main loop.
func (d *Daemon) investigate(ctx context.Context, cr *chainRun, f failReq, n int) localized {
	dc := d.config().Diagnostics
	vis := dc.Visibility
	views := cr.views()
	ev := diag.Evidence{Hop: n - 1, Hops: len(views), Trigger: f.trigger, Onset: f.onset}
	entry := ""
	if len(views) > 0 {
		entry = views[0].host
	}
	local := d.checkLocal(ctx, entry, vis.DirectOnFault())
	ev.Local = &local
	if vis.DirectOnFault() {
		ctl := diag.Control(ctx, directDial, dc.ControlHosts, d.benignSNI())
		ev.Control = &ctl
	}
	if dg := diag.Analyze(ev); d.holdsFor(dg) {
		return localized{chain: cr.name, hop: -1, diag: &dg, ev: &ev, hold: true}
	}

	// Prefix probes belong to failover; an on-demand diagnosis sends them
	// only when the profile allows checks of its own.
	k := n - 1
	if n > 1 && vis.Probes() && (f.trigger != "manual" || vis.InTunnel()) {
		k, ev.Prefix = d.localize(ctx, cr.name, n)
	}
	ev.Hop = k
	// Only what went out the current path counts: the rings outlive a
	// failover, and the link before it is not on trial.
	path := cr.pathSince(k)
	since := time.Now().Add(-evidenceWindow)
	if path.After(since) {
		since = path
	}
	if k < len(views) {
		v := views[k]
		if sc, ok := d.serverCheck(cr.name, k, v, vis, true); ok {
			s := diag.CheckServer(ctx, sc)
			ev.Server = &s
		}
		if su, ok := v.unit.(unitSignals); ok {
			ev.Signals = su.Signals(since)
		}
	}
	if k == len(views)-1 {
		ev.Exit = cr.probes.since(since)
	}
	// The flows a freeze holds are mostly still open when this runs.
	ev.Flows = flowsSince(append(d.rt.RecentFlows(f.target()), d.rt.ActiveFlows(f.target())...), path)
	dg := diag.Analyze(ev)
	return localized{chain: cr.name, hop: k, diag: &dg, ev: &ev, hold: d.holdsFor(dg)}
}

// holdsFor reports whether dg holds failover: a local fault, firmly
// diagnosed, with holding on.
func (d *Daemon) holdsFor(dg diag.Diagnosis) bool {
	return d.config().Diagnostics.Hold() && dg.Cause.Local() && dg.Confidence != diag.Low
}

// verdict acts on an investigation (main loop): it records the diagnosis,
// then holds or fails the blamed hop over.
func (d *Daemon) verdict(ctx context.Context, l localized) {
	cr := d.chains[l.chain]
	if cr == nil {
		return
	}
	cr.localizing = false
	if l.diag != nil {
		d.noteFault(cr, *l.diag, l.ev)
	}
	if l.hold {
		d.startHold(ctx, *l.diag, l.ev)
		return
	}
	if l.gen != cr.gen.Load() || l.hop < 0 || l.hop >= len(cr.hops) {
		// The chain changed while probing; the verdict is stale.
		return
	}
	if d.held.Load() != nil {
		return
	}
	why := failWhy{}
	if l.diag != nil {
		why.cause = l.diag.Cause.String()
	}
	if l.ev != nil {
		why.trigger = l.ev.Trigger
	}
	slog.Warn("failing over hop", "chain", cr.name, "hop", l.hop, "pool", cr.hops[l.hop].pool, "cause", why.cause)
	d.failHop(ctx, cr, l.hop, why)
}

// noteFault records a diagnosis as the chain's fault, in the log and in
// the history with the evidence it rests on (ev, when known). Safe off the
// main loop.
func (d *Daemon) noteFault(cr *chainRun, dg diag.Diagnosis, ev *diag.Evidence) {
	cr.fault.Store(&dg)
	slog.Warn("diagnosis", "chain", cr.name, "hop", dg.Hop, "cause", dg.Cause.String(), "confidence", dg.Confidence,
		"summary", dg.Cause.Summary(), "evidence", dg.Evidence)
	d.record(eventRecord("fault", d.seriesOf(cr, dg.Hop), &dg, ev))
}

// clearFault drops a chain's fault once its traffic or probe works again.
func (d *Daemon) clearFault(cr *chainRun, why string) {
	old := cr.fault.Swap(nil)
	if old == nil {
		return
	}
	slog.Info("fault cleared", "chain", cr.name, "cause", old.Cause.String(), "by", why)
	r := eventRecord("clear", d.seriesOf(cr, old.Hop), nil, nil)
	r.Cause, r.Detail = old.Cause.String(), []string{why}
	d.record(r)
}

// startHold holds failover for a local fault until the local network is
// back (main loop).
func (d *Daemon) startHold(ctx context.Context, dg diag.Diagnosis, ev *diag.Evidence) {
	if d.held.Load() != nil {
		return
	}
	d.held.Store(&holdState{since: time.Now(), diag: dg})
	slog.Warn("local network fault, holding failover", "cause", dg.Cause.String(), "summary", dg.Cause.Summary())
	d.record(eventRecord("hold", history.HostSeries, &dg, ev))
	hctx, cancel := context.WithCancel(ctx)
	d.stopHold = cancel
	go d.watchLocal(hctx, d.entryHost())
	d.publishStatus()
}

// endHold lifts a hold and nudges every chain's probe to check at once
// (main loop).
func (d *Daemon) endHold(why string) {
	h := d.held.Swap(nil)
	if h == nil {
		return
	}
	if d.stopHold != nil {
		d.stopHold()
		d.stopHold = nil
	}
	slog.Info("local network back, failover resumes", "held", time.Since(h.since).Round(time.Second), "by", why)
	r := eventRecord("recover", history.HostSeries, nil, nil)
	r.Cause, r.Detail = h.diag.Cause.String(), []string{why}
	d.record(r)
	if d.config().Diagnostics.Visibility.Probes() {
		for _, cr := range d.chains {
			select {
			case cr.nudge <- struct{}{}:
			default:
			}
		}
	}
	d.publishStatus()
}

// watchLocal re-reads the local network while failover is held and tells
// the main loop once it no longer shows a local fault. With direct checks
// allowed, only an active read (which saw the fault) can clear it.
func (d *Daemon) watchLocal(ctx context.Context, server string) {
	var lastActive time.Time
	t := time.NewTicker(localPoll)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		dc := d.config().Diagnostics
		vis := dc.Visibility
		active := vis.DirectOnFault() && time.Since(lastActive) > activeEvery+time.Duration(rand.Int64N(int64(2*time.Second)))
		if vis.DirectOnFault() && !active {
			continue
		}
		ev := diag.Evidence{}
		local := d.checkLocal(ctx, server, active)
		ev.Local = &local
		if active {
			lastActive = time.Now()
			ctl := diag.Control(ctx, directDial, dc.ControlHosts, d.benignSNI())
			ev.Control = &ctl
		}
		if dg := diag.Analyze(ev); dg.Cause.Local() && dg.Confidence != diag.Low {
			continue
		}
		select {
		case d.recoverCh <- struct{}{}:
		case <-ctx.Done():
		}
		return
	}
}

// quietTransfer reports whether a flow that carried data is still open and
// went quiet about when the route did: the transfer stopped rather than
// finished and closed.
func quietTransfer(flows []router.Flow, silence time.Duration) bool {
	const slack = 2 * time.Second
	for _, f := range flows {
		if f.Open && f.Down > 0 && f.Idle >= silence-slack && f.Idle <= silence+slack {
			return true
		}
	}
	return false
}

// confirmStall checks a stall before failing over, since an idle keep-alive
// or a streamed answer that pauses looks the same. When probes may run, a
// deep probe through the route decides: idle keep-alives of similar sizes and
// a waiting stream match the cut-off pattern too. Without probes, flows that
// froze like a volume cut-off confirm it, which cannot tell a pause from a
// cut-off. Runs off the main loop.
func (d *Daemon) confirmStall(ctx context.Context, cr *chainRun, f failReq, flows []router.Flow) {
	cutoff := diag.VolumeCutoff(flows, cr.probes.since(cr.pathSince(f.upTo)))
	c := d.config()
	if !c.Probe.IsEnabled() || !c.Diagnostics.Visibility.Probes() {
		if !cutoff {
			slog.Debug("stall not confirmed: flows look ordinary and probes are off", "chain", f.chain, "route", f.target())
			return
		}
		slog.Warn("stall confirmed by the flows' cut-off pattern, triggering failover", "chain", f.chain, "route", f.target())
		d.triggerFailover(f)
		return
	}
	r := d.stallProbe(ctx, f.target())
	cr.probes.add(r)
	if r.OK {
		slog.Debug("stall not confirmed: the route answers a probe", "chain", f.chain, "route", f.target(), "cutoffPattern", cutoff)
		return
	}
	slog.Warn("stall confirmed by a probe, triggering failover", "chain", f.chain, "route", f.target(),
		"stage", r.Stage, "outcome", r.Outcome, "body", r.Body, "cutoffPattern", cutoff)
	d.triggerFailover(f)
}

// diagnoseDeaths records why a hop's core keeps exiting (main loop).
func (d *Daemon) diagnoseDeaths(cr *chainRun, i int, u hopUnit, exits int) {
	ev := diag.Evidence{Hop: i, Hops: len(cr.hops), Trigger: "unit-exits", UnitExits: exits}
	if e, ok := u.(unitErr); ok && e.Err() != nil {
		ev.UnitErr = e.Err().Error()
	}
	if su, ok := u.(unitSignals); ok {
		ev.Signals = su.Signals(time.Now().Add(-evidenceWindow))
	}
	d.noteFault(cr, diag.Analyze(ev), &ev)
}

// heartbeat checks every chain on a jittered schedule while the profile
// asks for it: each later hop's server through the hop before it and, with
// direct heartbeats, the local network, the control hosts and hop 0's
// server. A finding is recorded as a fault (failover stays with the
// triggers).
func (d *Daemon) heartbeat(ctx context.Context) {
	for {
		dc := d.config().Diagnostics
		wait := 30 * time.Second
		if dc.Visibility.InTunnel() {
			wait = logNormalThink(dc.HeartbeatMedian, dc.HeartbeatMax)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		dc = d.config().Diagnostics
		vis := dc.Visibility
		if !vis.InTunnel() || d.held.Load() != nil {
			continue
		}
		p := d.chainsSnap.Load()
		if p == nil {
			continue
		}
		var base diag.Evidence
		if vis.DirectHeartbeat() {
			local := d.checkLocal(ctx, d.entryHost(), true)
			ctl := diag.Control(ctx, directDial, dc.ControlHosts, d.benignSNI())
			base.Local, base.Control = &local, &ctl
			d.record(hostSample(local))
			if dg := diag.Analyze(base); d.holdsFor(dg) {
				// The triggers will notice soon enough; record what the
				// heartbeat saw.
				base.Trigger = "heartbeat"
				d.record(eventRecord("heartbeat", history.HostSeries, &dg, &base))
				continue
			}
		}
		for _, cr := range *p {
			if !cr.routeUp(-1) {
				continue
			}
			views := cr.views()
			for k, v := range views {
				sc, ok := d.serverCheck(cr.name, k, v, vis, false)
				if !ok {
					continue
				}
				s := diag.CheckServer(ctx, sc)
				ev := base
				ev.Hop, ev.Hops, ev.Trigger, ev.Server = k, len(views), "heartbeat", &s
				if dg := diag.Analyze(ev); dg.Cause != diag.Unknown {
					d.noteFault(cr, dg, &ev)
				}
			}
		}
	}
}

// openHistory opens (or, after a change, reopens) the history the config
// names, or closes it when history is off.
func (d *Daemon) openHistory(c *config.Config) {
	h := c.Diagnostics.History
	dir := filepath.Join(c.DataDir, "history")
	old := d.hist.Load()
	if old != nil && h.IsEnabled() && old.Dir() == dir {
		old.SetOptions(historyOptions(h))
		return
	}
	if old != nil {
		old.Close()
		d.hist.Store(nil)
	}
	if !h.IsEnabled() {
		return
	}
	s, err := history.Open(dir, historyOptions(h))
	if err != nil {
		slog.Warn("history unavailable", "dir", dir, "err", err)
		return
	}
	d.hist.Store(s)
}

func historyOptions(h config.HistoryConfig) history.Options {
	return history.Options{Retention: h.Retention, MaxBytes: int64(h.MaxSizeMB) << 20}
}

// record appends r to the history, when there is one.
func (d *Daemon) record(r history.Record) {
	if h := d.hist.Load(); h != nil {
		if err := h.Append(r); err != nil {
			slog.Debug("history write failed", "err", err)
		}
	}
}

// seriesOf is the history series of a chain's hop i (-1: the host).
func (d *Daemon) seriesOf(cr *chainRun, i int) history.Series {
	vs := cr.views()
	if i < 0 || i >= len(vs) {
		return history.HostSeries
	}
	return history.Series{Chain: cr.name, Hop: i, Pool: vs[i].pool, Link: vs[i].link}
}

// eventRecord is a history event; a diagnosis's carries its trigger, the
// chain's length and (but for a heartbeat's, which come often) the
// structured evidence.
func eventRecord(what string, s history.Series, dg *diag.Diagnosis, ev *diag.Evidence) history.Record {
	r := history.Record{Time: time.Now(), Kind: history.Event, Series: s, What: what}
	if dg != nil {
		r.Cause, r.Confidence, r.Detail, r.Addr = dg.Cause.String(), string(dg.Confidence), dg.Evidence, dg.Addr
	}
	if ev != nil {
		r.Attrs = map[string]string{"hops": strconv.Itoa(ev.Hops)}
		if ev.Trigger != "" {
			r.Attrs["trigger"] = ev.Trigger
		}
		if !ev.Onset.IsZero() {
			r.Attrs["onset"] = ev.Onset.UTC().Format(time.RFC3339Nano)
		}
		if what != "heartbeat" {
			r.Attrs["evidence"] = diag.SnapshotOf(*ev).JSON()
		}
	}
	return r
}

// eventWith is an event with attrs.
func eventWith(what string, s history.Series, attrs map[string]string) history.Record {
	r := eventRecord(what, s, nil, nil)
	r.Attrs = attrs
	return r
}

func hostSample(l diag.LocalEvidence) history.Record {
	return history.Record{Time: time.Now(), Kind: history.Sample, Series: history.HostSeries,
		Stats: history.Stats{GatewayRTT: l.GatewayRTT, Quality: l.Quality}}
}

// sampleLoop records each hop's traffic, flows and probe results, and the
// host's network, every history.sampleInterval.
func (d *Daemon) sampleLoop(ctx context.Context) {
	prev := d.rt.Counters()
	last, lastFlush, lastPrune := time.Now(), time.Now(), time.Time{}
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(d.config().Diagnostics.History.SampleInterval):
		}
		now := time.Now()
		cur := d.rt.Counters()
		local := d.checkLocal(ctx, d.entryHost(), false)
		h := d.hist.Load()
		if h == nil {
			prev, last = cur, now
			continue
		}
		if p := d.chainsSnap.Load(); p != nil {
			for _, cr := range *p {
				d.sampleChain(cr, cur, prev, last, now)
			}
		}
		if local.Checked {
			d.record(hostSample(local))
		}
		prev, last = cur, now
		if now.Sub(lastFlush) >= historyFlush {
			lastFlush = now
			if err := h.Flush(); err != nil {
				slog.Warn("history flush failed", "err", err)
			}
		}
		if now.Sub(lastPrune) >= historyPrune {
			lastPrune = now
			h.Prune(now)
		}
	}
}

// sampleChain records one sample per hop of cr over (last, now].
func (d *Daemon) sampleChain(cr *chainRun, cur, prev router.Counters, last, now time.Time) {
	views := cr.views()
	probes := cr.probes.since(last)
	for i, v := range views {
		var st history.Stats
		targets := []string{hopTarget(cr.name, i)}
		if i == len(views)-1 {
			targets = append(targets, exitTarget(cr.name))
		}
		for _, t := range targets {
			c, p := cur.Targets[t], prev.Targets[t]
			st.Up += c.Up - p.Up
			st.Down += c.Down - p.Down
			st.OK += c.OK - p.OK
			st.Dead += c.Dead - p.Dead
		}
		st.Quality = -1
		if i == len(views)-1 {
			var conn, tls, ttfb []time.Duration
			for _, r := range probes {
				if r.OK {
					st.ProbeOK++
					conn, tls, ttfb = append(conn, r.Connect), append(tls, r.TLS), append(ttfb, r.TTFB)
				} else {
					st.ProbeFail++
				}
			}
			st.Connect, st.TLS, st.TTFB = median(conn), median(tls), median(ttfb)
		}
		d.record(history.Record{Time: now, Kind: history.Sample,
			Series: history.Series{Chain: cr.name, Hop: i, Pool: v.pool, Link: v.link}, Stats: st})
	}
}

func median(ds []time.Duration) time.Duration {
	if len(ds) == 0 {
		return 0
	}
	sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
	return ds[len(ds)/2]
}

// faultStatus is dg on the wire; the server address only for the owner.
func faultStatus(dg *diag.Diagnosis, owner bool) *control.Fault {
	if dg == nil {
		return nil
	}
	f := &control.Fault{Time: dg.At, Cause: dg.Cause.String(), Layer: string(dg.Layer()), Hop: dg.Hop,
		Confidence: string(dg.Confidence), Summary: dg.Cause.Summary(), Evidence: dg.Evidence}
	if owner {
		f.Server = dg.Addr
	}
	return f
}

// localStatus is the local network and the hold, on the wire.
func (d *Daemon) localStatus(owner bool) *control.LocalHealth {
	ls := d.local.Load()
	h := d.held.Load()
	if ls == nil && h == nil {
		return nil
	}
	out := &control.LocalHealth{Quality: -1}
	if ls != nil {
		l := ls.ev
		out.Time, out.Checked, out.NoRoute, out.Iface, out.Oper = ls.at, l.Checked, l.NoRoute, l.Iface, l.Oper
		out.Wireless, out.Quality, out.Gateway, out.Neigh, out.GatewayRTT = l.Wireless, l.Quality, l.Gateway, l.Neigh, l.GatewayRTT
	}
	if h != nil {
		out.Held, out.Hold = true, faultStatus(&h.diag, owner)
		out.Hold.Time = h.since
	}
	return out
}
