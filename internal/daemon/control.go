package daemon

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"time"

	"kudzu/internal/buildinfo"
	"kudzu/internal/control"
)

// Status, HopStatus and DHCPLease are the control socket's wire types.
type (
	Status       = control.Status
	HopStatus    = control.HopStatus
	DHCPLease    = control.DHCPLease
	BridgeStatus = control.BridgeStatus
)

// publishStatus snapshots the current daemon state into d.status. Must be called
// from the main loop goroutine (the sole writer of proxyCount/lastRefresh/etc.).
func (d *Daemon) publishStatus() {
	c := d.config()
	s := &Status{
		Name:          c.Name,
		Version:       buildinfo.Version(),
		Subscriptions: len(c.Subscriptions),
		Links:         len(c.Links),
		StartTime:     d.startTime,
		LastRefresh:   d.lastRefresh,
		ProbeEnabled:  c.Probe.IsEnabled() && c.Diagnostics.Visibility.Probes(),
		Visibility:    string(c.Diagnostics.Visibility),
	}
	for _, name := range d.chainNames() {
		cr := d.chains[name]
		cs := control.ChainStatus{Name: name, Hops: make([]HopStatus, len(cr.hops))}
		lead, leading := 0, true
		for i, h := range cr.hops {
			hs := HopStatus{Pool: h.pool, Index: h.idx}
			if p := d.pools[h.pool]; p != nil {
				hs.Size = len(p.cands)
			}
			if h.cand != nil {
				hs.Link = h.cand.link.Name
			}
			if h.unit != nil {
				hs.Core, hs.Up = h.unit.Core(), true
				if leading {
					lead++
				}
			} else {
				leading = false
			}
			cs.Hops[i] = hs
		}
		cr.upHops.Store(int32(lead))
		cs.Up = len(cr.hops) > 0 && lead == len(cr.hops) && len(cr.hops) == len(cr.pools)
		s.Chains = append(s.Chains, cs)
	}
	for _, l := range c.EnabledListeners() {
		ls := control.ListenerStatus{Name: l.Name, Type: l.Type, Addr: l.Addr(), Route: l.Route}
		if rl := d.lns[l.Name]; rl != nil && reflect.DeepEqual(rl.cfg, l) || d.bridgeRunning(l) {
			ls.Running = true
		}
		s.Listeners = append(s.Listeners, ls)
	}
	d.publishViews()
	d.status.Store(s)
	d.publishPools()
}

// publishPools snapshots every pool's placed links for /pools. Main loop
// only, like publishStatus.
func (d *Daemon) publishPools() {
	names := make([]string, 0, len(d.pools))
	for name := range d.pools {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]control.PoolStatus, 0, len(names))
	for _, name := range names {
		p := d.pools[name]
		ps := control.PoolStatus{Name: name, Subscriptions: p.cfg.Subscriptions, Links: make([]control.LinkInfo, len(p.cands))}
		for i, c := range p.cands {
			li := control.LinkInfo{Index: i}
			if c.link != nil {
				li.Name, li.Server = c.link.Name, net.JoinHostPort(c.link.Host, strconv.Itoa(c.link.Port))
			}
			if c.placed != nil {
				li.Type, li.Security = c.placed.Type, c.placed.Security
				if c.placed.Entry != nil {
					li.Core = c.placed.Entry.Name
				}
			}
			ps.Links[i] = li
		}
		out = append(out, ps)
	}
	d.poolsSnap.Store(&out)
}

// serveControl runs a small HTTP server over a Unix domain socket that reports
// daemon status. The socket is removed on startup (clearing a stale one from an
// unclean exit) and on shutdown.
func (d *Daemon) serveControl(ctx context.Context) {
	socketPath := d.controlSocket
	if socketPath == "" {
		return
	}

	if err := os.MkdirAll(filepath.Dir(socketPath), 0o755); err != nil {
		slog.Error("control socket dir", "path", socketPath, "err", err)
		return
	}
	_ = os.Remove(socketPath)

	l, err := net.Listen("unix", socketPath)
	if err != nil {
		slog.Error("control socket listen failed", "path", socketPath, "err", err)
		return
	}
	_ = os.Chmod(socketPath, 0o660)
	slog.Info("control socket listening", "path", socketPath)

	srv := &http.Server{Handler: d.controlMux(), ConnContext: withPeer}

	go func() {
		<-ctx.Done()
		srv.Close()
		os.Remove(socketPath)
	}()

	if err := srv.Serve(l); err != nil && err != http.ErrServerClosed {
		slog.Warn("control server stopped", "err", err)
	}
}

func (d *Daemon) handleStatus(w http.ResponseWriter, r *http.Request) {
	s := d.status.Load()
	if s == nil {
		http.Error(w, "status not available yet", http.StatusServiceUnavailable)
		return
	}
	// Copy so the live overlays don't mutate the shared snapshot.
	out := *s
	out.Chains = append([]control.ChainStatus(nil), s.Chains...)
	out.Listeners = append([]control.ListenerStatus(nil), s.Listeners...)
	// Byte counts move constantly; read them live.
	cn := d.rt.Counters()
	own := isOwner(r)
	chains := map[string]*chainRun{}
	if p := d.chainsSnap.Load(); p != nil {
		chains = *p
	}
	for ci := range out.Chains {
		cs := &out.Chains[ci]
		cs.Hops = append([]HopStatus(nil), cs.Hops...)
		for i := range cs.Hops {
			t := cn.Targets[hopTarget(cs.Name, i)]
			cs.Hops[i].Bytes = control.Bytes{Up: t.Up, Down: t.Down}
		}
		exit := cn.Targets[exitTarget(cs.Name)]
		cs.OK, cs.Dead = exit.OK, exit.Dead
		// The probe updates far more often than the main loop republishes
		// the snapshot.
		if cr := chains[cs.Name]; cr != nil {
			if p := cr.probe.Load(); p != nil {
				cs.Probe = control.ProbeStatus{Time: p.At, OK: p.OK, Dest: p.Dest, FailStreak: p.Streak}
				if !p.OK {
					cs.Probe.Stage, cs.Probe.Outcome = string(p.Stage), string(p.Outcome)
				}
			}
			cs.Fault = faultStatus(cr.fault.Load(), own)
		}
	}
	cfg := d.config()
	for i := range out.Listeners {
		l := &out.Listeners[i]
		if r, err := cfg.ParseRoute(l.Route); err == nil {
			t := cn.Targets[routeTarget(r)]
			l.Bytes = control.Bytes{Up: t.User.Up, Down: t.User.Down}
		}
	}
	out.Traffic = control.Traffic{UserUp: cn.UserUp, UserDown: cn.UserDown, ProbeUp: cn.ProbeUp, ProbeDown: cn.ProbeDown}
	out.Uptime = time.Since(s.StartTime).Round(time.Second).String()
	// Leases and seals change far more often than the snapshot is republished.
	out.Bridges = d.bridgeStatuses()
	out.Local = d.localStatus(own)
	writeJSON(w, &out)
}
