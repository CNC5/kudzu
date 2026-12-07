package daemon

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"time"

	"kudzu/internal/control"
)

// Status, HopStatus and DHCPLease are the control socket's wire types.
type (
	Status    = control.Status
	HopStatus = control.HopStatus
	DHCPLease = control.DHCPLease
)

// publishStatus snapshots the current daemon state into d.status. Must be called
// from the main loop goroutine (the sole writer of proxyCount/lastRefresh/etc.).
func (d *Daemon) publishStatus() {
	c := d.config()
	var tunName, bridgeName string
	if t := c.Listeners.TUN; t.IsEnabled() {
		tunName = t.Name
	}
	if b := c.Listeners.Bridge; b.IsEnabled() {
		bridgeName = b.Name
	}
	up := len(d.hops) > 0
	hops := make([]HopStatus, len(d.hops))
	for i, h := range d.hops {
		hs := HopStatus{Pool: h.pool, Index: h.idx}
		if p := d.pools[h.pool]; p != nil {
			hs.Size = len(p.cands)
		}
		if h.cand != nil {
			hs.Link = h.cand.link.Name
		}
		if h.unit != nil {
			hs.Core, hs.Up = h.unit.Core(), true
		} else {
			up = false
		}
		hops[i] = hs
	}
	d.chainUp.Store(up)
	s := &Status{
		Name:          c.Name,
		Hops:          hops,
		Subscriptions: len(c.Subscriptions),
		Links:         len(c.Links),
		ListenHTTP:    c.Listeners.HTTP.Addr(),
		ListenSOCKS5:  c.Listeners.SOCKS.Addr(),
		ListenTUN:     tunName,
		Bridge:        bridgeName,
		StartTime:     d.startTime,
		LastRefresh:   d.lastRefresh,
		ProbeEnabled:  c.Probe.IsEnabled(),
	}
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
	// Copy so the live Uptime computation doesn't mutate the shared snapshot.
	out := *s
	out.Hops = append([]HopStatus(nil), s.Hops...)
	// Byte counts move constantly; read them live.
	cn := d.rt.Counters()
	for i := range out.Hops {
		t := cn.Targets[hopTarget(i)]
		out.Hops[i].Bytes.Up, out.Hops[i].Bytes.Down = t.Up, t.Down
	}
	out.Traffic = control.Traffic{UserUp: cn.UserUp, UserDown: cn.UserDown, ProbeUp: cn.ProbeUp, ProbeDown: cn.ProbeDown, ExitOK: cn.ExitOK, ExitDead: cn.ExitDead}
	out.Uptime = time.Since(s.StartTime).Round(time.Second).String()
	// Leases change far more often than the snapshot is republished.
	out.DHCPLeases = d.dhcpLeases()
	if sl := d.bridgeSeal.Load(); sl != nil {
		out.BridgeAttached = sl.Attached()
	}
	// Overlay the freshest probe result; it updates far more often than the main
	// loop republishes the snapshot.
	if p := d.probe.Load(); p != nil {
		out.LastProbeTime = p.At
		out.LastProbeOK = p.OK
		out.LastProbeDest = p.Dest
		out.ProbeFailStreak = p.Streak
	}
	writeJSON(w, &out)
}
