package daemon

import (
	"context"
	"fmt"
	"kudzu/internal/config"
	"kudzu/internal/subscription"
	"kudzu/internal/xray"
	"log/slog"
	"net"
	"sync/atomic"
	"time"
)

type Daemon struct {
	cfg            *config.Config
	sub            *subscription.Manager
	xraymgr        *xray.Manager
	apiPort        int
	activeProxyIdx atomic.Int32 // read by connectionMonitor goroutine, written by main loop
	proxyCount     int          // only accessed by main loop
}

func New(cfg *config.Config) *Daemon {
	return &Daemon{
		cfg:     cfg,
		sub:     subscription.New(cfg.Subscriptions, cfg.CacheFile, cfg.Links),
		xraymgr: xray.NewManager(cfg.XrayBinary, cfg.XrayVersion),
	}
}

func (d *Daemon) Run(ctx context.Context) error {
	slog.Info("starting kudzu")

	if err := d.xraymgr.EnsureBinary(ctx); err != nil {
		return fmt.Errorf("ensure xray binary: %w", err)
	}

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

	port, err := allocPort()
	if err != nil {
		return fmt.Errorf("allocate api port: %w", err)
	}
	d.apiPort = port

	if err := d.applyProxies(ctx); err != nil {
		return fmt.Errorf("initial xray apply: %w", err)
	}
	_ = links // consumed via sub.Current() inside applyProxies

	refreshCh := make(chan struct{}, 1)
	failoverCh := make(chan struct{}, 1)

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

	go d.refreshLoop(ctx, triggerRefresh)
	go d.connectionMonitor(ctx, triggerFailover)

	for {
		select {
		case <-ctx.Done():
			slog.Info("shutting down kudzu")
			d.xraymgr.Stop()
			return nil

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
			d.activeProxyIdx.Store(0)
			if err := d.applyProxies(ctx); err != nil {
				slog.Error("failed to apply refreshed proxy config", "err", err)
			}

		case <-failoverCh:
			next := int(d.activeProxyIdx.Load()) + 1
			if d.proxyCount == 0 || next >= d.proxyCount {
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

	cfg, proxyCount, err := xray.Build(links, d.cfg.Listen.HTTP, d.cfg.Listen.SOCKS5, d.apiPort, d.cfg.LogLevel, idx)
	if err != nil {
		return err
	}
	d.proxyCount = proxyCount
	// Clamp idx in case it went out of range (e.g. after subscription shrinks)
	if proxyCount > 0 && idx >= proxyCount {
		d.activeProxyIdx.Store(0)
	}
	return d.xraymgr.Apply(cfg, d.apiPort, 5*time.Second)
}

func (d *Daemon) refreshLoop(ctx context.Context, triggerRefresh func()) {
	ticker := time.NewTicker(d.cfg.RefreshInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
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
				case entry.Tag == "http-in" || entry.Tag == "socks-in":
					inboundBytes += entry.DeltaBytes
				case entry.Tag == activeTag && entry.Direction == "outbound_uplink":
					proxyUplink += entry.DeltaBytes
				case entry.Tag == activeTag && entry.Direction == "outbound_downlink":
					proxyDownlink += entry.DeltaBytes
				}
			}

			if inboundBytes > 0 {
				inboundIdlePoll = 0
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

			stallThreshold := d.cfg.StallDetectionWindow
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

func allocPort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	return port, nil
}
