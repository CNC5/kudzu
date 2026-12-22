package daemon

import (
	"context"
	"io"
	"log/slog"
	"net"
	"reflect"
	"sort"
	"sync"
	"time"

	"kudzu/internal/config"
	"kudzu/internal/dhcp"
	"kudzu/internal/seal"
)

// sealWatchInterval is how often a seal checks that its bridge's route into
// the tun device is still there.
const sealWatchInterval = 2 * time.Second

// bridgeKey is everything a bridge listener's service is derived from; when it
// changes the service is restarted.
type bridgeKey struct {
	L       config.ListenerConfig
	Target  string
	DataDir string
}

// bridgeService is one running bridge listener: its tun device (served by the
// router like a tun listener's), the seal watcher and the DHCP server. Owned by
// the main loop goroutine (only it starts and stops it). Stopping it never
// removes the seal itself: that outlives kudzu on purpose.
type bridgeService struct {
	key    bridgeKey
	tun    string // the tun device it runs, key.L.Tun unless the host had that name
	tunC   io.Closer
	seal   *seal.Seal
	dhcp   *dhcp.Server
	cancel context.CancelFunc
	done   chan struct{}
}

// bridgeView is what the control server reads of a running bridge.
type bridgeView struct {
	name, device, tun string
	seal              *seal.Seal
	dhcp              *dhcp.Server
}

// reconcileBridges makes the running bridge services match the config's
// enabled bridge listeners: starting them, restarting them on change, or
// stopping them when they are gone or switched off. A bridge only comes up
// sealed: the nft table and ip rules are installed first, and if that fails
// the bridge is not touched. The seal is never removed here; a bridge dropped
// from the config stays sealed until `kudzu unseal`. Failures are logged, not
// fatal: the rest of kudzu keeps working without the bridge.
func (d *Daemon) reconcileBridges(ctx context.Context) {
	c := d.config()
	want := map[string]bridgeKey{}
	var names []string
	for _, l := range c.EnabledListeners() {
		if l.Type != config.ListenerBridge {
			continue
		}
		r, err := c.ParseRoute(l.Route)
		if err != nil {
			slog.Error("listener route", "listener", l.Name, "err", err)
			continue
		}
		want[l.Name] = bridgeKey{L: l, Target: routeTarget(r), DataDir: c.DataDir}
		names = append(names, l.Name)
	}
	changed := false
	for name, svc := range d.bridges {
		key, ok := want[name]
		if ok && reflect.DeepEqual(svc.key, key) {
			continue
		}
		d.stopBridge(name)
		changed = true
		switch old := svc.key.L.Device; {
		case !ok:
			slog.Warn("bridge listener removed or switched off; its bridge stays sealed with no connectivity (run `kudzu unseal` to remove it)",
				"listener", name, "bridge", old)
		case old != key.L.Device:
			slog.Warn("bridge listener moved to another bridge; the old one stays sealed with no connectivity (run `kudzu unseal` to remove it)",
				"listener", name, "bridge", old, "new", key.L.Device)
		}
	}
	for _, name := range names {
		if d.bridges[name] == nil {
			d.startBridge(ctx, want[name])
			changed = true
		}
	}
	if changed {
		d.publishBridges()
	}
}

// startBridge brings one bridge listener up: seal, bridge, its tun device,
// then DHCP. It records the service only once the bridge is sealed and up.
func (d *Daemon) startBridge(ctx context.Context, key bridgeKey) {
	l := key.L
	_, subnet, err := l.ParseAddress()
	if err != nil {
		slog.Error("invalid bridge config", "listener", l.Name, "err", err)
		return
	}
	tun := d.freeTun(l)
	if tun == "" {
		slog.Error("no free name for the bridge's tun device; set tun on the listener", "listener", l.Name, "bridge", l.Device)
		return
	}
	if tun != l.Tun {
		slog.Warn("the host already has an interface with the bridge's tun name; using another", "listener", l.Name, "taken", l.Tun, "tun", tun)
	}
	sl := d.newSeal(seal.Spec{Bridge: l.Device, Subnet: subnet, Tun: tun, Table: l.RouteTable}, key.DataDir)
	// Seal before the bridge gets an address: guests must never see it unsealed.
	if err := sl.Install(ctx); err != nil {
		slog.Error("sealing the bridge failed; leaving it untouched", "listener", l.Name, "bridge", l.Device, "err", err)
		return
	}
	created, err := d.ensureBridge(ctx, l)
	if err != nil {
		slog.Error("bridge setup failed", "listener", l.Name, "bridge", l.Device, "err", err)
		return
	}
	if created {
		if err := sl.RecordCreated(); err != nil {
			slog.Warn("could not record that kudzu created the bridge; `kudzu unseal` will not delete it", "bridge", l.Device, "err", err)
		}
	}
	if err := sl.EnableBridgeForwarding(); err != nil {
		slog.Error("enabling forwarding on the bridge failed", "bridge", l.Device, "err", err)
		return
	}
	opts, err := dhcp.OptionsFromConfig(l, key.DataDir)
	if err != nil {
		slog.Error("invalid dhcp config", "listener", l.Name, "err", err)
		return
	}
	tunC, err := d.serveTUN(tun, uint32(l.MTU), key.Target)
	if err != nil {
		slog.Error("bridge tun device failed; guests stay sealed with no connectivity", "listener", l.Name, "tun", tun, "err", err)
		return
	}
	// The tun needs no address: the seal routes the bridge into it by device.
	if err := d.tunUp(ctx, config.ListenerConfig{Device: tun, MTU: l.MTU}); err != nil {
		slog.Error("failed to bring the bridge's tun device up", "listener", l.Name, "tun", tun, "err", err)
	}
	slog.Info("bridge ready and sealed", "listener", l.Name, "bridge", l.Device, "address", l.Address, "tun", tun, "route_table", l.RouteTable, "route", l.Route)

	runCtx, cancel := context.WithCancel(ctx)
	svc := &bridgeService{key: key, tun: tun, tunC: tunC, seal: sl, cancel: cancel, done: make(chan struct{})}
	d.bridges[l.Name] = svc
	if err := sl.AttachTunnel(ctx); err != nil {
		slog.Warn("attaching the bridge to its tun device failed; the seal watcher keeps trying", "listener", l.Name, "err", err)
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		sl.Watch(runCtx, sealWatchInterval)
	}()
	if opts != nil {
		srv := dhcp.New(*opts)
		svc.dhcp = srv
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := srv.Run(runCtx); err != nil {
				slog.Error("dhcp server stopped", "bridge", l.Device, "err", err)
			}
		}()
	}
	go func() {
		wg.Wait()
		close(svc.done)
	}()
}

// freeTun picks the bridge's tun device name: the configured one unless an
// interface on the host has it already (kudzu's own tuns are gone once their
// listener stops, so that is someone else's), else the next candidate no
// listener of the config names. "" when every candidate is taken.
func (d *Daemon) freeTun(l config.ListenerConfig) string {
	taken := map[string]bool{}
	for _, o := range d.config().Listeners {
		if o.Name != l.Name {
			taken[o.Device], taken[o.Tun] = true, true
		}
	}
	taken[l.Device] = true
	for _, svc := range d.bridges {
		taken[svc.tun] = true
	}
	for _, name := range append([]string{l.Tun}, config.TunCandidates(l.Device)...) {
		if !taken[name] && !d.ifaceExists(name) {
			return name
		}
		taken[name] = true
	}
	return ""
}

// stopBridge stops one bridge listener's seal watcher, DHCP server and tun
// device, and waits (bounded) for the server to flush leases and the device to
// go. The seal stays in force.
func (d *Daemon) stopBridge(name string) {
	svc := d.bridges[name]
	if svc == nil {
		return
	}
	delete(d.bridges, name)
	svc.cancel()
	svc.tunC.Close()
	timeout := time.After(5 * time.Second)
	select {
	case <-svc.done:
	case <-timeout:
		slog.Warn("bridge service did not stop in time", "listener", name)
	}
	// A restart wants the same tun name back.
	for d.ifaceExists(svc.tun) {
		select {
		case <-timeout:
			return
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// stopBridges stops every bridge listener's service (shutdown); the seals stay.
func (d *Daemon) stopBridges() {
	for name := range d.bridges {
		d.stopBridge(name)
	}
	d.publishBridges()
}

// publishBridges mirrors the running bridges for the control server.
func (d *Daemon) publishBridges() {
	views := make([]bridgeView, 0, len(d.bridges))
	for name, svc := range d.bridges {
		views = append(views, bridgeView{name: name, device: svc.key.L.Device, tun: svc.tun, seal: svc.seal, dhcp: svc.dhcp})
	}
	sort.Slice(views, func(i, j int) bool { return views[i].name < views[j].name })
	d.bridgesView.Store(&views)
}

// bridgeStatuses snapshots the running bridges, with their live leases.
func (d *Daemon) bridgeStatuses() []BridgeStatus {
	p := d.bridgesView.Load()
	if p == nil {
		return nil
	}
	out := make([]BridgeStatus, 0, len(*p))
	for _, v := range *p {
		bs := BridgeStatus{Name: v.name, Device: v.device, Tun: v.tun, Attached: v.seal.Attached()}
		if v.dhcp != nil {
			for _, l := range v.dhcp.Leases() {
				bs.Leases = append(bs.Leases, DHCPLease{MAC: l.MAC, IP: l.IP.String(), Expires: l.Expires, Hostname: l.Hostname})
			}
		}
		out = append(out, bs)
	}
	return out
}

// bridgeRunning reports whether bridge listener l runs as configured.
func (d *Daemon) bridgeRunning(l config.ListenerConfig) bool {
	svc := d.bridges[l.Name]
	return svc != nil && reflect.DeepEqual(svc.key.L, l)
}

// ifaceExists reports whether the host has a network interface called name.
func ifaceExists(name string) bool {
	_, err := net.InterfaceByName(name)
	return err == nil
}
