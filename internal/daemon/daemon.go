package daemon

import (
	"context"
	"crypto/sha256"
	"fmt"
	"kudzu/internal/config"
	"kudzu/internal/cores"
	"kudzu/internal/dhcp"
	"kudzu/internal/link"
	"kudzu/internal/netutil"
	"kudzu/internal/seal"
	"kudzu/internal/subscription"
	"kudzu/internal/trusttunnel"
	"kudzu/internal/xray"
	"log/slog"
	"os"
	"reflect"
	"slices"
	"strconv"
	"sync/atomic"
	"time"
)

type Daemon struct {
	cfg             atomic.Pointer[config.Config] // swapped atomically on hot-reload
	configPath      string
	controlSocket   string
	sub             *subscription.Manager
	cores           *cores.Catalog
	xraymgr         *xray.Manager
	tt              *trusttunnel.Manager // trusttunnel_client processes backing tt:// outbounds
	apiPort         int
	probePort       int                // loopback port the liveness probe dials
	activeProxyIdx  atomic.Int32       // read by connectionMonitor/probe goroutines, written by main loop
	proxyCount      atomic.Int32       // written by main loop, read by the probe goroutine
	reloadInterval  chan time.Duration // signals refreshLoop to reset its ticker
	triggerFailover func()             // set once in Run before the first applyProxies
	startTime       time.Time          // set once at Run; read by main loop
	lastRefresh     time.Time          // only accessed by main loop

	// lastInboundActivity holds the unix-nanos of the most recent real user
	// traffic, written by connectionMonitor and read by the probe so it can stay
	// silent (gap-filling only) while genuine browsing is underway.
	lastInboundActivity atomic.Int64

	status atomic.Pointer[Status]     // published by main loop, read by control server
	probe  atomic.Pointer[probeState] // published by the probe goroutine, read by control server

	bridge     *bridgeService              // seal watcher + DHCP; only touched by the main loop
	dhcpSrv    atomic.Pointer[dhcp.Server] // mirror of bridge's server for the control server
	bridgeSeal atomic.Pointer[seal.Seal]   // mirror of bridge's seal for status and applyProxies

	// Seams so tests can drive reconcileBridge without root, `ip` or `nft`.
	newSeal      func(seal.Spec, string) *seal.Seal
	ensureBridge func(context.Context, *config.BridgeConfig) (bool, error)
}

func New(cfg *config.Config, configPath, controlSocket string, cat *cores.Catalog) *Daemon {
	d := &Daemon{
		configPath:     configPath,
		controlSocket:  controlSocket,
		sub:            subscription.New(cfg.Subscriptions, cfg.CacheFile, cfg.Links),
		cores:          cat,
		xraymgr:        xray.NewManager(),
		reloadInterval: make(chan time.Duration, 1),
		newSeal:        seal.New,
		ensureBridge:   dhcp.EnsureBridge,
	}
	d.tt = trusttunnel.NewManager(func() (string, error) {
		return d.cores.Binary(d.config().DataDir, "trusttunnel")
	}, cfg.LogLevel)
	d.cfg.Store(cfg)
	return d
}

// config returns the currently active configuration. Safe to call from any
// goroutine; the pointer is swapped atomically on hot-reload.
func (d *Daemon) config() *config.Config { return d.cfg.Load() }

func (d *Daemon) Run(ctx context.Context) error {
	slog.Info("starting kudzu")
	d.startTime = time.Now()

	slog.Info("cores", "catalog", d.cores.Describe())
	xrayBin, err := d.cores.Binary(d.config().DataDir, "xray")
	if err != nil {
		return fmt.Errorf("xray binary: %w", err)
	}
	d.xraymgr.SetBinary(xrayBin)

	// Initial subscription fetch with 30s timeout; fall back to cache if network is unavailable
	fetchCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	links, err := d.sub.Refresh(fetchCtx)
	cancel()
	if err != nil {
		slog.Warn("initial subscription fetch failed, using cache", "err", err)
		links = d.sub.Current()
	}
	if len(links) == 0 {
		slog.Warn("no proxy links available at startup; waiting for subscription refresh")
	}

	port, err := netutil.FreePort()
	if err != nil {
		return fmt.Errorf("allocate api port: %w", err)
	}
	d.apiPort = port

	if d.config().Probe.IsEnabled() {
		probePort, err := netutil.FreePort()
		if err != nil {
			return fmt.Errorf("allocate probe port: %w", err)
		}
		d.probePort = probePort
	}

	refreshCh := make(chan struct{}, 1)
	failoverCh := make(chan struct{}, 1)
	reloadCh := make(chan *config.Config, 1)

	triggerRefresh := func() {
		select {
		case refreshCh <- struct{}{}:
		default:
		}
	}
	triggerFailover := func() {
		select {
		case failoverCh <- struct{}{}:
		default:
		}
	}
	d.triggerFailover = triggerFailover

	d.reconcileBridge(ctx)

	if err := d.applyProxies(ctx); err != nil {
		return fmt.Errorf("initial xray apply: %w", err)
	}
	_ = links // consumed via sub.Current() inside applyProxies

	go d.refreshLoop(ctx, triggerRefresh)
	go d.connectionMonitor(ctx, triggerFailover)
	go d.livenessProbe(ctx, triggerFailover)
	go d.watchConfig(ctx, reloadCh)
	go d.serveControl(ctx)

	for {
		select {
		case <-ctx.Done():
			slog.Info("shutting down kudzu")
			d.stopBridge()
			d.xraymgr.Stop()
			d.tt.Stop()
			return nil

		case newCfg := <-reloadCh:
			d.applyReload(ctx, newCfg, triggerRefresh)

		case <-refreshCh:
			slog.Info("subscription refresh triggered")
			refreshCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
			newLinks, err := d.sub.Refresh(refreshCtx)
			cancel()
			if err != nil {
				slog.Warn("subscription refresh failed, keeping current proxies", "err", err)
				newLinks = d.sub.Current()
			}
			if len(newLinks) == 0 {
				slog.Warn("no proxy links after refresh, keeping current config")
				continue
			}
			d.lastRefresh = time.Now()
			d.activeProxyIdx.Store(0)
			if err := d.applyProxies(ctx); err != nil {
				slog.Error("failed to apply refreshed proxy config", "err", err)
			}

		case <-failoverCh:
			next := int(d.activeProxyIdx.Load()) + 1
			if pc := int(d.proxyCount.Load()); pc == 0 || next >= pc {
				slog.Warn("all proxies exhausted, triggering subscription refresh")
				d.activeProxyIdx.Store(0)
				triggerRefresh()
			} else {
				slog.Warn("proxy failure detected, failing over", "proxy_idx", next)
				d.activeProxyIdx.Store(int32(next))
				if err := d.applyProxies(ctx); err != nil {
					slog.Error("failover apply failed", "err", err)
				}
			}
		}
	}
}

func (d *Daemon) applyProxies(ctx context.Context) error {
	links := d.sub.Current()
	idx := int(d.activeProxyIdx.Load())
	slog.Info("building xray config", "proxy_links", len(links), "active_idx", idx)

	c := d.config()
	cfg, valid, err := xray.Build(links, c.Listeners, d.apiPort, d.probePort, c.LogLevel, idx, d.tt.Port)
	if err != nil {
		return err
	}
	proxyCount := len(valid)
	d.proxyCount.Store(int32(proxyCount))
	// Clamp idx in case it went out of range (e.g. after subscription shrinks)
	if proxyCount > 0 && idx >= proxyCount {
		d.activeProxyIdx.Store(0)
	}

	// Bring up the trusttunnel client for the active link (if it is tt://) before
	// xray starts routing to it; any previous client outlives the xray drain.
	const drain = 5 * time.Second
	var active *link.ProxyLink
	if proxyCount > 0 {
		active = valid[idx%proxyCount]
	}
	if err := d.tt.Activate(ctx, active, drain); err != nil {
		slog.Error("trusttunnel client failed for active proxy, failing over", "err", err)
		if d.triggerFailover != nil {
			d.triggerFailover()
		}
	}

	err = d.xraymgr.Apply(cfg, d.apiPort, drain)
	if err != nil {
		return err
	}

	if c.Listeners.TUN.IsEnabled() {
		if err := d.configureTUN(ctx, *c.Listeners.TUN); err != nil {
			slog.Error("failed to configure tun interface", "err", err)
		}
		// The device was just recreated, taking the bridge's route with it.
		d.attachSeal(ctx)
	}

	d.publishStatus()
	return nil
}

func (d *Daemon) refreshLoop(ctx context.Context, triggerRefresh func()) {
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
			triggerRefresh()
		}
	}
}

// connectionMonitor watches xray's per-outbound traffic stats passively and triggers
// failover when the active proxy shows signs of a TCP block:
//
//   - Stall: inbound is active but the active proxy carries zero bytes in both
//     directions for stall_detection_window consecutive polls (~100ms each).
//
//   - RST/freeze: the active proxy has outbound uplink bytes going out but
//     zero downlink (no response) for rstThreshold consecutive polls. This
//     distinguishes the GFW RST/null-route pattern from a simple idle period.
func (d *Daemon) connectionMonitor(ctx context.Context, triggerFailover func()) {
	const (
		inboundDecay = 10 // polls without inbound before treating link as idle
		rstThreshold = 30 // ~3s: uplink flowing but downlink dead → RST/block
	)

	samples := d.xraymgr.StatsSamples()

	var (
		prevActiveTag   string
		stallCount      int
		rstCount        int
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
		case batch, ok := <-samples:
			if !ok {
				return
			}

			activeTag := fmt.Sprintf("proxy-%d", d.activeProxyIdx.Load())
			if activeTag != prevActiveTag {
				reset()
				prevActiveTag = activeTag
			}

			var inboundBytes, proxyUplink, proxyDownlink int64
			for _, entry := range batch {
				switch {
				case entry.Tag == "http-in" || entry.Tag == "socks-in" || entry.Tag == xray.TunInboundTag:
					inboundBytes += entry.DeltaBytes
				case entry.Tag == activeTag && entry.Direction == "outbound_uplink":
					proxyUplink += entry.DeltaBytes
				case entry.Tag == activeTag && entry.Direction == "outbound_downlink":
					proxyDownlink += entry.DeltaBytes
				}
			}

			if inboundBytes > 0 {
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

			// Classify the proxy's behaviour this poll.
			if proxyDownlink > 0 {
				// Response received: proxy is healthy.
				reset()
			} else if proxyUplink > 0 {
				// Sending to proxy but getting nothing back — RST/block candidate.
				rstCount++
				stallCount = 0
			} else {
				// Both directions silent while user is active — stall/freeze candidate.
				stallCount++
				rstCount = 0
			}

			stallThreshold := d.config().StallDetectionWindow
			if stallCount >= stallThreshold {
				slog.Warn("stall detected on active proxy, triggering failover",
					"tag", activeTag, "polls", stallCount)
				reset()
				triggerFailover()
			} else if rstCount >= rstThreshold {
				slog.Warn("RST/block detected on active proxy, triggering failover",
					"tag", activeTag, "polls", rstCount)
				reset()
				triggerFailover()
			}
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

// applyReload swaps in a freshly loaded config and applies the pieces that can
// change at runtime: log level, refresh interval, subscription set, and the
// xray outbound/listen configuration. Runs on the main loop goroutine.
func (d *Daemon) applyReload(ctx context.Context, newCfg *config.Config, triggerRefresh func()) {
	old := d.config()
	d.cfg.Store(newCfg)
	slog.Info("configuration reloaded", "path", d.configPath)

	if newCfg.LogLevel != old.LogLevel {
		slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: config.ParseLevel(newCfg.LogLevel)})))
	}

	if newCfg.RefreshInterval != old.RefreshInterval {
		select {
		case d.reloadInterval <- newCfg.RefreshInterval:
		default:
		}
	}

	// If the subscription set changed, rebuild the manager and refetch. Only the
	// main loop touches d.sub, so this reassignment is race-free.
	if !reflect.DeepEqual(old.Subscriptions, newCfg.Subscriptions) ||
		!slices.Equal(old.Links, newCfg.Links) ||
		old.CacheFile != newCfg.CacheFile {
		d.sub = subscription.New(newCfg.Subscriptions, newCfg.CacheFile, newCfg.Links)
		triggerRefresh()
	}

	d.reconcileBridge(ctx)

	// Rebuild the xray config so listen-address and log-level changes take effect
	// via a blue-green restart.
	if err := d.applyProxies(ctx); err != nil {
		slog.Error("failed to apply reloaded config", "err", err)
	}
}

// hashFile returns a content hash of the file at path.
func hashFile(path string) ([32]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(data), nil
}

// configureTUN assigns the address and brings the xray-created device up. xray
// only creates the device, so each step retries until it appears. All steps are
// idempotent. (A TUN device is L3 and cannot be a bridge port; guests on a bridge
// reach it by routing, see listeners.bridge.)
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
