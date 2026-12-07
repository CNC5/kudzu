package daemon

import (
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

// Status is a point-in-time snapshot of the daemon's state, served over the
// control socket to `kudzu status`. It is built on the main loop and published
// into an atomic pointer, so the control server never touches loop-owned state.
type Status struct {
	// Name is the NodeConfig's metadata.name.
	Name           string      `json:"name"`
	Hops           []HopStatus `json:"hops"`
	Subscriptions  int         `json:"subscriptions"`
	Links          int         `json:"links"`
	ListenHTTP     string      `json:"listen_http"`
	ListenSOCKS5   string      `json:"listen_socks5"`
	ListenTUN      string      `json:"listen_tun"`
	Bridge         string      `json:"bridge"`
	BridgeAttached bool        `json:"bridge_attached"`
	DHCPLeases     []DHCPLease `json:"dhcp_leases,omitempty"`
	StartTime      time.Time   `json:"start_time"`
	LastRefresh    time.Time   `json:"last_refresh"`
	Uptime         string      `json:"uptime"`

	ProbeEnabled    bool      `json:"probe_enabled"`
	LastProbeTime   time.Time `json:"last_probe_time"`
	LastProbeOK     bool      `json:"last_probe_ok"`
	LastProbeDest   string    `json:"last_probe_dest"`
	ProbeFailStreak int       `json:"probe_fail_streak"`
}

// HopStatus is one chain hop: its pool, the link it runs (Index of Size) and
// the bytes through its core's ingress (for the exit hop, all traffic out).
type HopStatus struct {
	Pool  string `json:"pool"`
	Index int    `json:"index"`
	Size  int    `json:"size"`
	Link  string `json:"link,omitempty"`
	Core  string `json:"core,omitempty"`
	Up    bool   `json:"up"`
	Bytes struct {
		Up   int64 `json:"up"`
		Down int64 `json:"down"`
	} `json:"bytes"`
}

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

	mux := http.NewServeMux()
	mux.HandleFunc("/status", d.handleStatus)
	srv := &http.Server{Handler: mux}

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
	if len(out.Hops) > 0 {
		cn := d.rt.Counters()
		for i := range out.Hops {
			t := cn.Targets[hopTarget(i)]
			out.Hops[i].Bytes.Up, out.Hops[i].Bytes.Down = t.Up, t.Down
		}
	}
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
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(&out)
}
