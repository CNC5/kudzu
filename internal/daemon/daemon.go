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
	"kudzu/internal/logring"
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
	// lns are the running user listeners and the config they came from.
	lns listenerSet

	// Main-loop state: the pools, the chain of pool names and the hops
	// running it.
	store    *subscription.Store
	pools    map[string]*pool
	poolSubs map[string][]config.SubscriptionConfig
	chain    []string
	hops     []*hop
	retired  map[hopUnit]bool

	unitKey    []byte // per-boot secret the unit ingress credentials derive from
	runtimeDir string // units' private config dirs

	refreshCh chan string // pool names to refresh
	deathCh   chan hopDeath
	restartCh chan int
	ctlCh     chan ctlReq // control socket actions

	// exitGen changes whenever the path out (any hop) changes, so the
	// monitor and probe restart their counts. Written by the main loop.
	exitGen atomic.Int64
	// chainUp is whether every hop has a running unit.
	chainUp atomic.Bool

	reloadInterval chan time.Duration // signals refreshLoop to reset its ticker
	startTime      time.Time          // set once at Run; read by main loop
	lastRefresh    time.Time          // only accessed by main loop

	// lastInboundActivity holds the unix-nanos of the most recent real user
	// traffic, written by connectionMonitor and read by the probe so it can stay
	// silent (gap-filling only) while genuine browsing is underway.
	lastInboundActivity atomic.Int64

	status    atomic.Pointer[Status]               // published by main loop, read by control server
	poolsSnap atomic.Pointer[[]control.PoolStatus] // likewise, for /pools
	// logs is the record buffer /logs serves and logLevel its (and stderr's)
	// level, set by SetLogs; nil without.
	logs     *logring.Ring
	logLevel *slog.LevelVar
	// configMu serialises config writes through the control socket.
	configMu sync.Mutex
	probe    atomic.Pointer[probeState] // published by the probe goroutine, read by control server

	bridge     *bridgeService              // seal watcher + DHCP; only touched by the main loop
	dhcpSrv    atomic.Pointer[dhcp.Server] // mirror of bridge's server for the control server
	bridgeSeal atomic.Pointer[seal.Seal]   // mirror of bridge's seal for status

	// Seams so tests can drive the daemon without root, `ip`, `nft` or cores.
	newSeal      func(seal.Spec, string) *seal.Seal
	ensureBridge func(context.Context, *config.BridgeConfig) (bool, error)
	startUnit    func(context.Context, string, *cores.Placed) (hopUnit, error)
	probeHop     func(context.Context, int) error
}

// listenerSet is the running user listeners.
type listenerSet struct {
	cfg              config.ListenersConfig
	http, socks, tun io.Closer
}

func New(cfg *config.Config, configPath, controlSocket string, cat *cores.Catalog) *Daemon {
	d := &Daemon{
		configPath:     configPath,
		controlSocket:  controlSocket,
		cores:          cat,
		rt:             router.New(drain),
		store:          subscription.OpenStore(cfg.CacheFile),
		pools:          map[string]*pool{},
		retired:        map[hopUnit]bool{},
		refreshCh:      make(chan string, config.MaxHops),
		deathCh:        make(chan hopDeath, config.MaxHops),
		restartCh:      make(chan int, config.MaxHops),
		ctlCh:          make(chan ctlReq),
		reloadInterval: make(chan time.Duration, 1),
		newSeal:        seal.New,
		ensureBridge:   dhcp.EnsureBridge,
	}
	d.startUnit = d.startCoreUnit
	d.probeHop = d.probeHopHTTP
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

	d.buildPools(d.config())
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
	d.reconcileBridge(ctx)
	d.applyChain(ctx, 0)

	failoverCh := make(chan struct{}, 1)
	reloadCh := make(chan *config.Config, 1)
	localizeCh := make(chan localized, 1)
	triggerFailover := func() {
		select {
		case failoverCh <- struct{}{}:
		default:
		}
	}
	localizing := false

	go d.refreshLoop(ctx)
	go d.connectionMonitor(ctx, triggerFailover)
	go d.livenessProbe(ctx, triggerFailover)
	go d.watchConfig(ctx, reloadCh)
	go d.serveControl(ctx)

	for {
		select {
		case <-ctx.Done():
			slog.Info("shutting down kudzu")
			d.stopBridge()
			d.rt.Close()
			for _, h := range d.hops {
				if h.unit != nil {
					h.unit.Stop()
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

		case i := <-d.restartCh:
			if i < len(d.hops) {
				d.replaceHop(ctx, i, true)
				d.publishStatus()
			}

		case <-failoverCh:
			if localizing || len(d.hops) == 0 {
				continue
			}
			n, gen := len(d.hops), d.exitGen.Load()
			if n == 1 {
				d.failHop(ctx, 0)
				continue
			}
			localizing = true
			go func() {
				k := d.localize(ctx, n)
				select {
				case localizeCh <- localized{hop: k, gen: gen}:
				case <-ctx.Done():
				}
			}()

		case l := <-localizeCh:
			localizing = false
			if l.gen != d.exitGen.Load() {
				// The chain changed while probing; the verdict is stale.
				continue
			}
			slog.Warn("failing over hop", "hop", l.hop, "pool", d.hops[l.hop].pool)
			d.failHop(ctx, l.hop)
		}
	}
}

// localized is a localize verdict for the chain as it was at gen.
type localized struct {
	hop int
	gen int64
}

// reconcileListeners starts, restarts or stops the user listeners to match
// the config. Open flows are untouched: they belong to the router.
func (d *Daemon) reconcileListeners(ctx context.Context) error {
	want := d.config().Listeners
	cur := &d.lns
	first := cur.http == nil && cur.socks == nil && cur.tun == nil

	for _, l := range []struct {
		name     string
		old, now *config.ListenerConfig
		slot     *io.Closer
		serve    func(net.Listener) error
	}{
		{"http", cur.cfg.HTTP, want.HTTP, &cur.http, d.rt.ServeHTTP},
		{"socks", cur.cfg.SOCKS, want.SOCKS, &cur.socks, d.rt.ServeSOCKS},
	} {
		if !first && l.old.Addr() == l.now.Addr() {
			continue
		}
		if *l.slot != nil {
			(*l.slot).Close()
			*l.slot = nil
		}
		addr := l.now.Addr()
		if addr == "" {
			continue
		}
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			if first {
				return fmt.Errorf("%s listener %s: %w", l.name, addr, err)
			}
			slog.Error("listener failed to start", "listener", l.name, "addr", addr, "err", err)
			continue
		}
		if err := l.serve(ln); err != nil {
			return err
		}
		*l.slot = ln
		slog.Info("listening", "listener", l.name, "addr", ln.Addr().String())
	}

	if first || !reflect.DeepEqual(tunKey(cur.cfg.TUN), tunKey(want.TUN)) {
		if cur.tun != nil {
			cur.tun.Close()
			cur.tun = nil
		}
		if t := want.TUN; t.IsEnabled() {
			c, err := d.rt.ServeTUN(t.Name, uint32(t.MTU))
			if err != nil {
				if first {
					return fmt.Errorf("tun listener %s: %w", t.Name, err)
				}
				slog.Error("tun listener failed to start", "name", t.Name, "err", err)
			} else {
				cur.tun = c
				if err := d.configureTUN(ctx, *t); err != nil {
					slog.Error("failed to configure tun interface", "err", err)
				}
				// The device was just created, taking any bridge route with it.
				d.attachSeal(ctx)
				slog.Info("listening", "listener", "tun", "name", t.Name, "address", t.Address)
			}
		}
	}
	cur.cfg = want
	return nil
}

func tunKey(t *config.TUNConfig) *config.TUNConfig {
	if !t.IsEnabled() {
		return nil
	}
	return &config.TUNConfig{Name: t.Name, Address: t.Address, MTU: t.MTU}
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
// failover when the exit shows signs of a TCP block:
//
//   - Stall: user traffic is active but the exit carries zero bytes in both
//     directions for stallDetectionWindow consecutive polls (~100ms each).
//
//   - RST/freeze: the exit has uplink bytes going out but zero downlink (no
//     response) for rstThreshold consecutive polls. This distinguishes the
//     GFW RST/null-route pattern from a simple idle period.
//
//   - Dead flows: deadFlowLimit user connections in a row closed by the chain
//     without a byte back (how a core reports a server it cannot reach).
//
// Probe traffic is counted separately and never counts as user activity.
func (d *Daemon) connectionMonitor(ctx context.Context, triggerFailover func()) {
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

	var (
		prev            = d.rt.Counters()
		prevGen         = d.exitGen.Load()
		stallCount      int
		rstCount        int
		deadFlows       int64
		inboundIdlePoll int
	)
	reset := func() {
		stallCount = 0
		rstCount = 0
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		cur := d.rt.Counters()
		userBytes := (cur.UserUp - prev.UserUp) + (cur.UserDown - prev.UserDown)
		exitUp := cur.Targets[router.Exit].Up - prev.Targets[router.Exit].Up
		exitDown := cur.Targets[router.Exit].Down - prev.Targets[router.Exit].Down
		// The probe's own exit bytes are not the user's.
		probeBytes := (cur.ProbeUp - prev.ProbeUp) + (cur.ProbeDown - prev.ProbeDown)
		ok, dead := cur.ExitOK-prev.ExitOK, cur.ExitDead-prev.ExitDead
		prev = cur

		if g := d.exitGen.Load(); g != prevGen {
			prevGen = g
			reset()
			deadFlows = 0
		}
		if !d.chainUp.Load() {
			reset()
			deadFlows = 0
			continue
		}

		if ok > 0 {
			deadFlows = 0
		}
		deadFlows += dead
		if deadFlows >= deadFlowLimit {
			slog.Warn("chain closes user connections without replying, triggering failover", "flows", deadFlows)
			deadFlows = 0
			reset()
			triggerFailover()
			continue
		}

		if userBytes > 0 {
			inboundIdlePoll = 0
			// Record real user activity so the liveness probe stays silent
			// while genuine traffic is flowing.
			d.lastInboundActivity.Store(time.Now().UnixNano())
		} else {
			inboundIdlePoll++
		}
		if inboundIdlePoll >= inboundDecay {
			// No user traffic; clear counters so we don't false-trip on resumption.
			reset()
			continue
		}
		if probeBytes > 0 && userBytes == 0 {
			continue
		}

		// Classify the exit's behaviour this poll.
		if exitDown > 0 {
			reset()
		} else if exitUp > 0 {
			rstCount++
			stallCount = 0
		} else {
			stallCount++
			rstCount = 0
		}

		if stallCount >= d.config().StallDetectionWindow {
			slog.Warn("stall detected on the chain, triggering failover", "polls", stallCount)
			reset()
			triggerFailover()
		} else if rstCount >= rstThreshold {
			slog.Warn("RST/block detected on the chain, triggering failover", "polls", rstCount)
			reset()
			triggerFailover()
		}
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
// the pools and chain (from the first hop that differs). Runs on the main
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

	if err := d.reconcileListeners(ctx); err != nil {
		slog.Error("listeners", "err", err)
	}
	d.reconcileBridge(ctx)

	coresChanged := !reflect.DeepEqual(old.Cores, newCfg.Cores)
	oldChain := d.chain
	changed := d.buildPools(newCfg)
	if coresChanged {
		// Every link re-places on the new catalog.
		for name := range d.pools {
			d.repool(name)
		}
	}
	from := len(d.chain)
	for i := range d.chain {
		if coresChanged || i >= len(oldChain) || oldChain[i] != d.chain[i] || changed[d.chain[i]] {
			from = i
			break
		}
	}
	if from < len(d.chain) || len(oldChain) != len(d.chain) {
		d.applyChain(ctx, from)
	}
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

// configureTUN assigns the address and brings the device up. Each step
// retries briefly until the device appears. All steps are idempotent. (A TUN
// device is L3 and cannot be a bridge port; guests on a bridge reach it by
// routing, see listeners.bridge.)
func (d *Daemon) configureTUN(ctx context.Context, t config.TUNConfig) error {
	steps := [][]string{
		{"addr", "replace", t.Address, "dev", t.Name},
		{"link", "set", t.Name, "mtu", strconv.Itoa(t.MTU), "up"},
	}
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
