package daemon

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"kudzu/internal/config"
	"kudzu/internal/control"
	"kudzu/internal/cores"
	"kudzu/internal/dhcp"
	"kudzu/internal/diag"
	"kudzu/internal/history"
	"kudzu/internal/logring"
	"kudzu/internal/netns"
	"kudzu/internal/netutil"
	"kudzu/internal/router"
	"kudzu/internal/seal"
	"kudzu/internal/subscription"
)

type Daemon struct {
	cfg           atomic.Pointer[config.Config] // swapped atomically on hot-reload
	configPath    string
	controlSocket string
	cores         *cores.Catalog

	// rt fronts the cores: listeners, relays and hop targets. It outlives
	// every failover.
	rt *router.Router
	// lns are the running user listeners by name.
	lns map[string]*runningListener

	// Main-loop state: the pools and the chains running them.
	store    *subscription.Store
	pools    map[string]*pool
	poolSubs map[string][]config.SubscriptionConfig
	chains   map[string]*chainRun
	retired  map[hopUnit]bool
	// chainsSnap mirrors chains for the monitor and the control server.
	chainsSnap atomic.Pointer[map[string]*chainRun]

	unitKey    []byte // per-boot secret the unit ingress credentials derive from
	runtimeDir string // units' private config dirs

	refreshCh  chan string // pool names to refresh
	deathCh    chan hopDeath
	restartCh  chan hopRef
	failoverCh chan failReq
	ctlCh      chan ctlReq // control socket actions

	reloadInterval chan time.Duration // signals refreshLoop to reset its ticker
	startTime      time.Time          // set once at Run; read by main loop
	lastRefresh    time.Time          // only accessed by main loop

	status    atomic.Pointer[Status]               // published by main loop, read by control server
	poolsSnap atomic.Pointer[[]control.PoolStatus] // likewise, for /pools
	// logs is the record buffer /logs serves and logLevel its (and stderr's)
	// level, set by SetLogs; nil without.
	logs     *logring.Ring
	logLevel *slog.LevelVar
	// configMu serialises config writes through the control socket.
	configMu sync.Mutex

	// held is a failover hold for a local fault (written by the main loop);
	// stopHold ends its watcher. local is the latest read of the local
	// network, hist the history (nil when off), recoverCh where the hold's
	// watcher reports the local network back.
	held      atomic.Pointer[holdState]
	stopHold  context.CancelFunc
	local     atomic.Pointer[localState]
	hist      atomic.Pointer[history.Store]
	recoverCh chan struct{}

	// bridges are the running bridge listeners by name (tun, seal watcher,
	// DHCP); only touched by the main loop. bridgesView mirrors them for the
	// control server.
	bridges     map[string]*bridgeService
	bridgesView atomic.Pointer[[]bridgeView]

	// Seams so tests can drive the daemon without root, `ip`, `nft` or cores.
	newSeal      func(seal.Spec, string) *seal.Seal
	ensureBridge func(context.Context, config.ListenerConfig) (bool, error)
	serveTUN     func(name string, mtu uint32, via string) (io.Closer, error)
	tunUp        func(context.Context, config.ListenerConfig) error
	ifaceExists  func(string) bool
	startUnit    func(context.Context, string, *cores.Placed) (hopUnit, error)
	probeHop     func(context.Context, string, int) diag.ProbeResult
	localCheck   func(ctx context.Context, server string, active bool) diag.LocalEvidence
}

// runningListener is one serving user listener: the config it was started
// from and the router target it sends to.
type runningListener struct {
	cfg    config.ListenerConfig
	target string
	c      io.Closer
}

func New(cfg *config.Config, configPath, controlSocket string, cat *cores.Catalog) *Daemon {
	d := &Daemon{
		configPath:     configPath,
		controlSocket:  controlSocket,
		cores:          cat,
		rt:             router.New(drain),
		store:          subscription.OpenStore(cfg.CacheFile),
		pools:          map[string]*pool{},
		chains:         map[string]*chainRun{},
		lns:            map[string]*runningListener{},
		bridges:        map[string]*bridgeService{},
		retired:        map[hopUnit]bool{},
		refreshCh:      make(chan string, config.MaxHops),
		deathCh:        make(chan hopDeath, config.MaxHops),
		restartCh:      make(chan hopRef, config.MaxHops),
		failoverCh:     make(chan failReq, 4*config.MaxHops),
		ctlCh:          make(chan ctlReq),
		reloadInterval: make(chan time.Duration, 1),
		recoverCh:      make(chan struct{}, 1),
		newSeal:        seal.New,
		ensureBridge:   dhcp.EnsureBridge,
		ifaceExists:    ifaceExists,
	}
	d.serveTUN = d.rt.ServeTUN
	d.tunUp = d.configureTUN
	d.startUnit = d.startCoreUnit
	d.probeHop = d.probeHopHTTP
	d.localCheck = func(ctx context.Context, server string, active bool) diag.LocalEvidence {
		return diag.Local(ctx, diag.Host{}, server, active)
	}
	d.unitKey = make([]byte, 32)
	rand.Read(d.unitKey)
	d.runtimeDir = unitRuntimeDir(controlSocket)
	d.cfg.Store(cfg)
	return d
}

// SetLogs hands the daemon the log buffer /logs serves and the level var the
// logger was built with, which a reload then sets instead of replacing the
// logger.
func (d *Daemon) SetLogs(ring *logring.Ring, level *slog.LevelVar) {
	d.logs, d.logLevel = ring, level
}

// unitRuntimeDir puts unit config dirs beside the control socket (a 0755
// runtime dir; each unit's own dir is 0700), or in the temp dir without one.
func unitRuntimeDir(controlSocket string) string {
	if controlSocket != "" {
		return filepath.Join(filepath.Dir(controlSocket), "units")
	}
	return filepath.Join(os.TempDir(), "kudzu-"+strconv.Itoa(os.Getuid()), "units")
}

// config returns the currently active configuration. Safe to call from any
// goroutine; the pointer is swapped atomically on hot-reload.
func (d *Daemon) config() *config.Config { return d.cfg.Load() }

func (d *Daemon) Run(ctx context.Context) error {
	slog.Info("starting kudzu")
	d.startTime = time.Now()
	slog.Info("cores", "catalog", d.cores.Describe())
	os.RemoveAll(d.runtimeDir) // units of an earlier, uncleanly stopped run
	defer os.RemoveAll(d.runtimeDir)
	// So are tunnel units' network namespaces.
	if gone := netns.Sweep(ctx); len(gone) > 0 {
		slog.Info("removed stale network namespaces", "netns", gone)
	}

	defs, _ := d.buildPools(d.config())
	// Initial fetch with a 30s timeout; pools keep their cached links if the
	// network is unavailable.
	fetchCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	for name, p := range d.pools {
		if _, err := p.sub.Refresh(fetchCtx); err != nil {
			slog.Warn("initial subscription fetch failed, using cache", "pool", name, "err", err)
		}
		d.repool(name)
		slog.Info("pool ready", "pool", name, "links", len(p.cands))
	}
	cancel()
	d.lastRefresh = time.Now()

	if err := d.reconcileListeners(ctx); err != nil {
		return err
	}
	d.reconcileBridges(ctx)
	d.applyChains(ctx, defs, nil, true)
	d.openHistory(d.config())
	defer func() {
		if h := d.hist.Load(); h != nil {
			h.Close()
		}
	}()
	if !d.config().Diagnostics.Visibility.Chosen() {
		slog.Warn("no network visibility profile chosen: diagnosis sends nothing of its own; choose one with `kudzu diag profile`",
			"profiles", config.Visibilities)
	}

	reloadCh := make(chan *config.Config, 1)
	localizeCh := make(chan localized, 1)

	go d.refreshLoop(ctx)
	go d.connectionMonitor(ctx)
	go d.watchConfig(ctx, reloadCh)
	go d.serveControl(ctx)
	go d.heartbeat(ctx)
	go d.sampleLoop(ctx)

	for {
		select {
		case <-ctx.Done():
			slog.Info("shutting down kudzu")
			d.stopBridges()
			d.rt.Close()
			for _, cr := range d.chains {
				for _, h := range cr.hops {
					if h.unit != nil {
						h.unit.Stop()
					}
				}
			}
			// Units replaced moments ago are still draining; their
			// stop is a goroutine that would not outlive this return.
			for u := range d.retired {
				u.Stop()
			}
			return nil

		case newCfg := <-reloadCh:
			d.applyReload(ctx, newCfg)

		case name := <-d.refreshCh:
			if name == "" {
				for n := range d.pools {
					d.refreshPool(ctx, n)
				}
				continue
			}
			slog.Info("subscription refresh triggered", "pool", name)
			d.refreshPool(ctx, name)

		case ev := <-d.deathCh:
			d.onDeath(ctx, ev)

		case req := <-d.ctlCh:
			req.reply <- d.control(ctx, req)

		case ref := <-d.restartCh:
			if cr, h := d.hopOf(ref); h != nil {
				d.replaceHop(ctx, cr, ref.i, true)
				d.publishStatus()
			}

		case f := <-d.failoverCh:
			d.failover(ctx, f, localizeCh)

		case l := <-localizeCh:
			d.verdict(ctx, l)

		case <-d.recoverCh:
			d.endHold("local network back")
		}
	}
}

// failover acts on a failed route: in the background it reads the local
// network (a local fault holds failover instead), localizes the failing hop
// among hops 0..upTo, diagnoses it, and delivers the verdict to out. While
// held it does nothing.
func (d *Daemon) failover(ctx context.Context, f failReq, out chan<- localized) {
	cr := d.chains[f.chain]
	if cr == nil || cr.localizing || len(cr.hops) == 0 {
		return
	}
	if d.held.Load() != nil {
		slog.Debug("failover held for a local network fault", "chain", f.chain, "trigger", f.trigger)
		return
	}
	n := len(cr.hops)
	if f.upTo >= 0 && f.upTo < n {
		n = f.upTo + 1
	}
	cr.localizing = true
	gen := cr.gen.Load()
	go func() {
		l := d.investigate(ctx, cr, f, n)
		l.gen = gen
		select {
		case out <- l:
		case <-ctx.Done():
		}
	}()
}

// triggerFailover asks the main loop to fail a chain over (dropped when
// requests are already piling up: one is enough).
func (d *Daemon) triggerFailover(f failReq) {
	select {
	case d.failoverCh <- f:
	default:
	}
}

// localized is an investigation's verdict for a chain as it was at gen: the
// hop to fail over (-1: none) and why, or a hold for a local fault.
type localized struct {
	chain string
	hop   int
	gen   int64
	diag  *diag.Diagnosis
	hold  bool
}

// reconcileListeners starts, restarts or stops the user listeners to match
// the config: a listener restarts when anything it was started from changes,
// its route's target included. Open flows are untouched: they belong to the
// router.
func (d *Daemon) reconcileListeners(ctx context.Context) error {
	c := d.config()
	first := len(d.lns) == 0
	want := map[string]bool{}
	for _, l := range c.EnabledListeners() {
		if l.Type == config.ListenerBridge {
			continue // reconcileBridges
		}
		want[l.Name] = true
		r, err := c.ParseRoute(l.Route)
		if err != nil {
			slog.Error("listener route", "listener", l.Name, "err", err)
			continue
		}
		target := routeTarget(r)
		if cur := d.lns[l.Name]; cur != nil {
			if reflect.DeepEqual(cur.cfg, l) && cur.target == target {
				continue
			}
			cur.c.Close()
			delete(d.lns, l.Name)
		}
		closer, err := d.serveListener(ctx, l, target)
		if err != nil {
			if first {
				return fmt.Errorf("%s listener %s: %w", l.Name, l.Addr(), err)
			}
			slog.Error("listener failed to start", "listener", l.Name, "addr", l.Addr(), "err", err)
			continue
		}
		d.lns[l.Name] = &runningListener{cfg: l, target: target, c: closer}
	}
	for name, cur := range d.lns {
		if !want[name] {
			cur.c.Close()
			delete(d.lns, name)
			slog.Info("listener stopped", "listener", name)
		}
	}
	return nil
}

// serveListener starts one listener sending its flows to target.
func (d *Daemon) serveListener(ctx context.Context, l config.ListenerConfig, target string) (io.Closer, error) {
	if l.Type == config.ListenerTUN {
		c, err := d.rt.ServeTUN(l.Device, uint32(l.MTU), target)
		if err != nil {
			return nil, err
		}
		if err := d.tunUp(ctx, l); err != nil {
			slog.Error("failed to configure tun interface", "listener", l.Name, "err", err)
		}
		slog.Info("listening", "listener", l.Name, "type", l.Type, "device", l.Device, "address", l.Address, "route", l.Route)
		return c, nil
	}
	ln, err := net.Listen("tcp", l.Listen)
	if err != nil {
		return nil, err
	}
	serve := d.rt.ServeSOCKS
	if l.Type == config.ListenerHTTP {
		serve = d.rt.ServeHTTP
	}
	if err := serve(ln, target); err != nil {
		return nil, err
	}
	slog.Info("listening", "listener", l.Name, "type", l.Type, "addr", ln.Addr().String(), "route", l.Route)
	return ln, nil
}

func (d *Daemon) refreshLoop(ctx context.Context) {
	ticker := time.NewTicker(d.config().RefreshInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case iv := <-d.reloadInterval:
			ticker.Reset(iv)
			slog.Info("refresh interval updated", "interval", iv)
		case <-ticker.C:
			slog.Info("periodic subscription refresh")
			// "" refreshes every pool.
			select {
			case d.refreshCh <- "":
			case <-ctx.Done():
				return
			}
		}
	}
}

// connectionMonitor watches the router's byte counters passively and triggers
// failover when a listener's route shows signs of a TCP block. Each route
// (a chain's exit, or a hop a listener leaves after) is watched apart:
//
//   - Stall: user traffic is active but the route's target carries zero bytes
//     in both directions for stallDetectionWindow consecutive polls (~100ms
//     each).
//
//   - RST/freeze: the target has uplink bytes going out but zero downlink (no
//     response) for rstThreshold consecutive polls. This distinguishes the
//     GFW RST/null-route pattern from a simple idle period.
//
//   - Dead flows: deadFlowLimit user connections in a row closed by the chain
//     without a byte back (how a core reports a server it cannot reach).
//
// Only user bytes count: probe flows and the next hop's relayed traffic
// through the same target are counted apart.
func (d *Daemon) connectionMonitor(ctx context.Context) {
	const (
		poll         = 100 * time.Millisecond
		inboundDecay = 10 // polls without inbound before treating link as idle
		rstThreshold = 30 // ~3s: uplink flowing but downlink dead → RST/block
		// deadFlowLimit consecutive user flows that the chain closed without
		// a byte back (and no flow that got one) mean the far end is gone.
		deadFlowLimit = 5
	)
	ticker := time.NewTicker(poll)
	defer ticker.Stop()

	// routeState is one watched route's counts.
	type routeState struct {
		gen             int64
		stallCount      int
		rstCount        int
		deadFlows       int64
		inboundIdlePoll int
	}
	var (
		prev   = d.rt.Counters()
		states = map[string]*routeState{}
	)

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		cur := d.rt.Counters()
		c := d.config()
		chains := map[string]*chainRun{}
		if p := d.chainsSnap.Load(); p != nil {
			chains = *p
		}
		watched := map[string]bool{}
		for _, l := range c.EnabledListeners() {
			r, err := c.ParseRoute(l.Route)
			if err != nil {
				continue
			}
			target := routeTarget(r)
			cr := chains[r.Chain]
			if cr == nil || watched[target] {
				continue
			}
			watched[target] = true
			st := states[target]
			if st == nil {
				st = &routeState{gen: cr.gen.Load()}
				states[target] = st
			}
			reset := func() { st.stallCount, st.rstCount = 0, 0 }
			now, was := cur.Targets[target], prev.Targets[target]
			userUp, userDown := now.User.Up-was.User.Up, now.User.Down-was.User.Down
			ok, dead := now.OK-was.OK, now.Dead-was.Dead

			if g := cr.gen.Load(); g != st.gen {
				st.gen = g
				reset()
				st.deadFlows = 0
			}
			if !cr.routeUp(r.Hop) {
				reset()
				st.deadFlows = 0
				continue
			}
			fail := func(why, trigger string, n any) {
				slog.Warn(why+", triggering failover", "chain", r.Chain, "route", l.Route, "count", n)
				reset()
				d.triggerFailover(failReq{chain: r.Chain, upTo: r.Hop, trigger: trigger})
			}

			if ok > 0 {
				st.deadFlows = 0
				d.clearFault(cr, "user traffic")
			}
			st.deadFlows += dead
			if st.deadFlows >= deadFlowLimit {
				fail("chain closes user connections without replying", "dead-flows", st.deadFlows)
				st.deadFlows = 0
				continue
			}

			if userUp+userDown > 0 {
				st.inboundIdlePoll = 0
				// Record real user activity so the chain's liveness probe
				// stays silent while genuine traffic is flowing.
				cr.lastActivity.Store(time.Now().UnixNano())
			} else {
				st.inboundIdlePoll++
			}
			if st.inboundIdlePoll >= inboundDecay {
				// No user traffic; clear counters so we don't false-trip on resumption.
				reset()
				continue
			}

			// Classify the route's behaviour this poll.
			switch {
			case userDown > 0:
				reset()
			case userUp > 0:
				st.rstCount++
				st.stallCount = 0
			default:
				st.stallCount++
				st.rstCount = 0
			}

			if st.stallCount >= c.StallDetectionWindow {
				fail("stall detected on the chain", "stall", st.stallCount)
			} else if st.rstCount >= rstThreshold {
				fail("RST/block detected on the chain", "rst", st.rstCount)
			}
		}
		for t := range states {
			if !watched[t] {
				delete(states, t)
			}
		}
		prev = cur
	}
}

// watchConfig polls the config file for content changes and, when a changed
// file loads and validates cleanly, delivers the new config to reloadCh. Invalid
// or unreadable revisions are logged and ignored (the running config is kept);
// because we advance the tracked hash regardless, a later fix re-triggers a
// reload without spamming warnings for an unchanged bad file.
func (d *Daemon) watchConfig(ctx context.Context, reloadCh chan<- *config.Config) {
	if d.configPath == "" {
		return
	}
	lastHash, _ := hashFile(d.configPath)

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			h, err := hashFile(d.configPath)
			if err != nil {
				// File may be mid-rename by an editor; retry next tick.
				continue
			}
			if h == lastHash {
				continue
			}
			lastHash = h

			newCfg, err := config.Load(d.configPath)
			if err != nil {
				slog.Warn("config changed but failed to load; keeping current config", "path", d.configPath, "err", err)
				continue
			}
			if err := newCfg.Validate(); err != nil {
				slog.Warn("config changed but is invalid; keeping current config", "path", d.configPath, "err", err)
				continue
			}
			select {
			case reloadCh <- newCfg:
			case <-ctx.Done():
				return
			}
		}
	}
}

// applyReload swaps in a freshly loaded config and applies what changed:
// log level, refresh interval, listeners, the bridge, the core catalog, and
// the pools and chains (each from its first hop that differs). Runs on the main
// loop goroutine.
func (d *Daemon) applyReload(ctx context.Context, newCfg *config.Config) {
	old := d.config()
	if !reflect.DeepEqual(old.Cores, newCfg.Cores) {
		cat, err := cores.Load(newCfg.Cores)
		if err != nil {
			slog.Error("reloaded cores are invalid; keeping the current config", "err", err)
			return
		}
		d.cores = cat
		slog.Info("cores reloaded", "catalog", cat.Describe())
	}
	d.cfg.Store(newCfg)
	slog.Info("configuration reloaded", "path", d.configPath)

	if newCfg.LogLevel != old.LogLevel && d.logLevel != nil {
		d.logLevel.Set(config.ParseLevel(newCfg.LogLevel))
	} else if newCfg.LogLevel != old.LogLevel {
		slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: config.ParseLevel(newCfg.LogLevel)})))
	}
	if newCfg.RefreshInterval != old.RefreshInterval {
		select {
		case d.reloadInterval <- newCfg.RefreshInterval:
		default:
		}
	}
	if newCfg.CacheFile != old.CacheFile {
		d.store = subscription.OpenStore(newCfg.CacheFile)
		d.pools = map[string]*pool{}
	}
	d.openHistory(newCfg)
	if !newCfg.Diagnostics.Hold() {
		d.endHold("holdOnLocalFault switched off")
	}

	if err := d.reconcileListeners(ctx); err != nil {
		slog.Error("listeners", "err", err)
	}
	d.reconcileBridges(ctx)

	coresChanged := !reflect.DeepEqual(old.Cores, newCfg.Cores)
	if coresChanged {
		// The catalog parses the links: every pool re-parses (its cache and
		// standalone links now, its subscriptions on the refresh below) and
		// re-places on the new one.
		d.pools = map[string]*pool{}
	}
	defs, changed := d.buildPools(newCfg)
	d.applyChains(ctx, defs, changed, coresChanged)
	for name := range changed {
		d.requestRefresh(name)
	}
	d.publishStatus()
}

// hashFile returns a content hash of the file at path.
func hashFile(path string) ([32]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(data), nil
}

// configureTUN assigns the address (if any: a bridge's tun has none) and
// brings the device up. Each step retries briefly until the device appears.
// All steps are idempotent. (A TUN device is L3 and cannot be a bridge port;
// guests on a bridge reach its tun by routing, see bridge.)
func (d *Daemon) configureTUN(ctx context.Context, t config.ListenerConfig) error {
	var steps [][]string
	if t.Address != "" {
		steps = append(steps, []string{"addr", "replace", t.Address, "dev", t.Device})
	}
	steps = append(steps, []string{"link", "set", t.Device, "mtu", strconv.Itoa(t.MTU), "up"})
	for _, args := range steps {
		var err error
		for i := 0; i < 25; i++ {
			if err = netutil.IP(ctx, args...); err == nil {
				break
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(200 * time.Millisecond):
			}
		}
		if err != nil {
			return err
		}
	}
	return nil
}
