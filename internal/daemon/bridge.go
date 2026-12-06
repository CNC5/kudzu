package daemon

import (
	"context"
	"log/slog"
	"reflect"
	"sync"
	"time"

	"kudzu/internal/config"
	"kudzu/internal/dhcp"
	"kudzu/internal/seal"
)

// sealWatchInterval is how often the seal checks that the bridge's route into
// the tun device is still there.
const sealWatchInterval = 2 * time.Second

// bridgeKey is everything the bridge service is derived from; when it changes the
// service is restarted. The tun name and MTU are included because the seal routes
// into that device and dhcp advertises its MTU to guests.
type bridgeKey struct {
	Bridge  config.BridgeConfig
	TunName string
	TunMTU  int
	DataDir string
}

// bridgeService is the running seal watcher + DHCP server of the bridge. Owned by
// the main loop goroutine (only it starts and stops it). Stopping it never
// removes the seal itself: that outlives kudzu on purpose.
type bridgeService struct {
	key    bridgeKey
	seal   *seal.Seal
	cancel context.CancelFunc
	done   chan struct{}
}

func bridgeKeyFor(c *config.Config) (bridgeKey, bool) {
	b := c.Listeners.Bridge
	if !b.IsEnabled() {
		return bridgeKey{}, false
	}
	k := bridgeKey{Bridge: *b, DataDir: c.DataDir}
	if t := c.Listeners.TUN; t.IsEnabled() {
		k.TunName, k.TunMTU = t.Name, t.MTU
	}
	return k, true
}

// reconcileBridge makes the running bridge service match the current config:
// starting it, restarting it on change, or stopping it when the block is gone or
// disabled. A bridge only comes up sealed: the nft table and ip rules are
// installed first, and if that fails the bridge is not touched. The seal is never
// removed here; a bridge dropped from the config stays sealed until `kudzu unseal`.
// Failures are logged, not fatal: the proxy keeps working without the bridge.
func (d *Daemon) reconcileBridge(ctx context.Context) {
	key, want := bridgeKeyFor(d.config())
	if d.bridge != nil && want && reflect.DeepEqual(d.bridge.key, key) {
		return
	}
	old := d.bridge
	d.stopBridge()
	if !want {
		if old != nil {
			slog.Warn("bridge removed from config; it stays sealed with no connectivity (run `kudzu unseal` to remove it)",
				"bridge", old.key.Bridge.Name)
		}
		return
	}
	if old != nil && old.key.Bridge.Name != key.Bridge.Name {
		slog.Warn("bridge renamed in config; the old bridge stays sealed with no connectivity (run `kudzu unseal` to remove it)",
			"bridge", old.key.Bridge.Name, "new", key.Bridge.Name)
	}

	b := key.Bridge
	_, subnet, err := b.ParseAddress()
	if err != nil {
		slog.Error("invalid bridge config", "err", err)
		return
	}
	sl := d.newSeal(seal.Spec{Bridge: b.Name, Subnet: subnet, Tun: key.TunName, Table: b.RouteTable}, key.DataDir)
	// Seal before the bridge gets an address: guests must never see it unsealed.
	if err := sl.Install(ctx); err != nil {
		slog.Error("sealing the bridge failed; leaving it untouched", "bridge", b.Name, "err", err)
		return
	}
	created, err := d.ensureBridge(ctx, &b)
	if err != nil {
		slog.Error("bridge setup failed", "bridge", b.Name, "err", err)
		return
	}
	if created {
		if err := sl.RecordCreated(); err != nil {
			slog.Warn("could not record that kudzu created the bridge; `kudzu unseal` will not delete it", "bridge", b.Name, "err", err)
		}
	}
	if err := sl.EnableBridgeForwarding(); err != nil {
		slog.Error("enabling forwarding on the bridge failed", "bridge", b.Name, "err", err)
		return
	}
	slog.Info("bridge ready and sealed", "bridge", b.Name, "address", b.Address, "tun", key.TunName, "route_table", b.RouteTable)

	opts, err := dhcp.OptionsFromConfig(&b, key.TunMTU, key.DataDir)
	if err != nil {
		slog.Error("invalid dhcp config", "err", err)
		return
	}

	runCtx, cancel := context.WithCancel(ctx)
	svc := &bridgeService{key: key, seal: sl, cancel: cancel, done: make(chan struct{})}
	d.bridge = svc
	d.bridgeSeal.Store(sl)

	// The tun device may already exist (reload) or not yet (startup); either way
	// the watcher keeps trying, and reconcileListeners attaches after configuring it.
	if err := sl.AttachTunnel(ctx); err != nil {
		slog.Debug("tunnel not attached yet", "err", err)
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		sl.Watch(runCtx, sealWatchInterval)
	}()
	if opts != nil {
		srv := dhcp.New(*opts)
		d.dhcpSrv.Store(srv)
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := srv.Run(runCtx); err != nil {
				slog.Error("dhcp server stopped", "bridge", b.Name, "err", err)
			}
		}()
	}
	go func() {
		wg.Wait()
		close(svc.done)
	}()
}

// attachSeal points the bridge's routing table at the (re)created tun device.
func (d *Daemon) attachSeal(ctx context.Context) {
	sl := d.bridgeSeal.Load()
	if sl == nil {
		return
	}
	if err := sl.AttachTunnel(ctx); err != nil {
		slog.Warn("attaching the bridge to the tun device failed; guests stay sealed with no connectivity", "err", err)
	}
}

// stopBridge stops the seal watcher and the DHCP server and waits (bounded) for
// the latter to flush leases. The seal stays in force.
func (d *Daemon) stopBridge() {
	svc := d.bridge
	if svc == nil {
		return
	}
	d.bridge = nil
	d.dhcpSrv.Store(nil)
	d.bridgeSeal.Store(nil)
	svc.cancel()
	select {
	case <-svc.done:
	case <-time.After(5 * time.Second):
		slog.Warn("bridge service did not stop in time")
	}
}

// DHCPLease is a lease as reported over the control socket.
type DHCPLease struct {
	MAC      string    `json:"mac"`
	IP       string    `json:"ip"`
	Expires  time.Time `json:"expires"`
	Hostname string    `json:"hostname,omitempty"`
}

// dhcpLeases snapshots live leases from the running server, if any.
func (d *Daemon) dhcpLeases() []DHCPLease {
	srv := d.dhcpSrv.Load()
	if srv == nil {
		return nil
	}
	ls := srv.Leases()
	out := make([]DHCPLease, 0, len(ls))
	for _, l := range ls {
		out = append(out, DHCPLease{MAC: l.MAC, IP: l.IP.String(), Expires: l.Expires, Hostname: l.Hostname})
	}
	return out
}
