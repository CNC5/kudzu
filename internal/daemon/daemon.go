package daemon

import (
	"context"
	"fmt"
	"kudzu/internal/config"
	"kudzu/internal/subscription"
	"kudzu/internal/xray"
	"log/slog"
	"net"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

type Daemon struct {
	cfg     *config.Config
	sub     *subscription.Manager
	xraymgr *xray.Manager
	apiPort int
}

func New(cfg *config.Config) *Daemon {
	return &Daemon{
		cfg:     cfg,
		sub:     subscription.New(cfg.Subscriptions, cfg.CacheFile),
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
	_ = links // used via sub.Current() inside applyProxies

	refreshCh := make(chan struct{}, 1)
	triggerRefresh := func() {
		select {
		case refreshCh <- struct{}{}:
		default:
		}
	}

	go d.refreshLoop(ctx, triggerRefresh)
	go d.stallDetector(ctx, triggerRefresh)
	go d.observatoryPoller(ctx, triggerRefresh)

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
			if err := d.applyProxies(ctx); err != nil {
				slog.Error("failed to apply refreshed proxy config", "err", err)
			}
		}
	}
}

func (d *Daemon) applyProxies(ctx context.Context) error {
	links := d.sub.Current()
	slog.Info("building xray config", "proxy_count", len(links))

	cfg, err := xray.Build(links, d.cfg.Listen.HTTP, d.cfg.Listen.SOCKS5, d.apiPort, d.cfg.LogLevel)
	if err != nil {
		return err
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

func (d *Daemon) stallDetector(ctx context.Context, triggerRefresh func()) {
	samples := d.xraymgr.StatsSamples()

	type windowEntry struct {
		zeroCounts int
	}
	outboundWindow := make(map[string]*windowEntry)
	inboundActive := false
	pollsSinceInbound := 0
	const inboundDecayPolls = 10

	for {
		select {
		case <-ctx.Done():
			return
		case batch, ok := <-samples:
			if !ok {
				return
			}
			for _, entry := range batch {
				if (entry.Tag == "http-in" || entry.Tag == "socks-in") && entry.DeltaBytes > 0 {
					inboundActive = true
					pollsSinceInbound = 0
				}
				if strings.HasPrefix(entry.Tag, "proxy-") {
					we, exists := outboundWindow[entry.Tag]
					if !exists {
						we = &windowEntry{}
						outboundWindow[entry.Tag] = we
					}
					if entry.DeltaBytes > 0 {
						we.zeroCounts = 0
					} else {
						we.zeroCounts++
					}
				}
			}

			if inboundActive {
				pollsSinceInbound++
				if pollsSinceInbound > inboundDecayPolls {
					inboundActive = false
				}
			}

			if !inboundActive || len(outboundWindow) == 0 {
				continue
			}

			allStalled := true
			for _, we := range outboundWindow {
				if we.zeroCounts < d.cfg.StallDetectionWindow {
					allStalled = false
					break
				}
			}
			if allStalled {
				slog.Warn("stall detected: all proxy outbounds idle while inbound active, triggering refresh")
				for _, we := range outboundWindow {
					we.zeroCounts = 0
				}
				inboundActive = false
				triggerRefresh()
			}
		}
	}
}

func (d *Daemon) observatoryPoller(ctx context.Context, triggerRefresh func()) {
	// Wait briefly for xray to start up before polling
	select {
	case <-ctx.Done():
		return
	case <-time.After(5 * time.Second):
	}

	conn, err := grpc.NewClient(
		fmt.Sprintf("127.0.0.1:%d", d.apiPort),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		slog.Warn("observatory: failed to create gRPC conn", "err", err)
		return
	}
	defer conn.Close()

	ticker := time.NewTicker(d.cfg.ObservatoryCheckInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			statuses, err := xray.QueryObservatory(ctx, conn)
			if err != nil {
				slog.Debug("observatory query failed", "err", err)
				continue
			}
			proxyCount := 0
			aliveCount := 0
			for _, s := range statuses {
				if strings.HasPrefix(s.Tag, "proxy-") {
					proxyCount++
					if s.Alive {
						aliveCount++
					}
				}
			}
			slog.Debug("observatory status", "total", proxyCount, "alive", aliveCount)
			if proxyCount > 0 && aliveCount == 0 {
				slog.Warn("observatory: all proxies dead, triggering subscription refresh")
				triggerRefresh()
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
