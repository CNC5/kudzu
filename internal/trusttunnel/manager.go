package trusttunnel

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"time"

	"kudzu/internal/link"
	"kudzu/internal/netutil"
)

// Manager owns the trusttunnel_client processes backing tt:// outbounds. Every
// tt link gets a stable loopback SOCKS port (so xray configs can reference it),
// but since the daemon routes through a single active proxy, a client process
// only runs for the active tt link.
type Manager struct {
	binary   string
	version  string
	sha256   string // optional pin for the downloaded archive
	logLevel string
	portWait time.Duration // how long Activate waits for the client's SOCKS port

	ctx    context.Context // parent of every supervisor; cancelled by Stop
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu     sync.Mutex
	ports  map[string]int // link key → loopback SOCKS port
	active *instance
}

type instance struct {
	key    string
	cancel context.CancelFunc
	done   chan struct{}
}

// SetSHA256 pins the expected SHA-256 of the downloaded release archive.
func (m *Manager) SetSHA256(sum string) { m.sha256 = sum }

func NewManager(binary, version, logLevel string) *Manager {
	ctx, cancel := context.WithCancel(context.Background())
	return &Manager{
		binary:   binary,
		version:  version,
		logLevel: logLevel,
		portWait: 3 * time.Second,
		ctx:      ctx,
		cancel:   cancel,
		ports:    make(map[string]int),
	}
}

// Port returns the loopback SOCKS port reserved for a tt link, allocating one on
// first use. It reports false for non-tt links (and if no port can be had), so
// it can be passed straight to xray.Build as the local-endpoint resolver.
func (m *Manager) Port(l *link.ProxyLink) (int, bool) {
	if l == nil || l.Protocol != "tt" {
		return 0, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	key := l.Key()
	if p, ok := m.ports[key]; ok {
		return p, true
	}
	p, err := netutil.FreePort()
	if err != nil {
		slog.Warn("trusttunnel: allocate port failed", "err", err)
		return 0, false
	}
	m.ports[key] = p
	return p, true
}

// Activate makes l the link whose client runs. For a tt link it ensures the
// binary and starts (and then supervises) a client unless one already runs for
// it. The previously active client, if any, is stopped after drain so that
// connections still draining through the old xray aren't cut. Pass nil (or a
// non-tt link) when the active proxy needs no client.
func (m *Manager) Activate(ctx context.Context, l *link.ProxyLink, drain time.Duration) error {
	var next *instance
	if l != nil && l.Protocol == "tt" {
		m.mu.Lock()
		if m.active != nil && m.active.key == l.Key() {
			m.mu.Unlock()
			return nil
		}
		m.mu.Unlock()

		port, ok := m.Port(l)
		if !ok {
			return fmt.Errorf("no loopback port for tt link")
		}
		if err := EnsureBinary(ctx, m.binary, m.version, m.sha256); err != nil {
			return err
		}
		addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
		cfg, err := RenderConfig(l, addr, m.logLevel)
		if err != nil {
			return err
		}
		p, err := Start(m.binary, cfg, nil)
		if err != nil {
			return err
		}
		// The client binds its SOCKS port right away; wait for that so xray
		// doesn't race it. The tunnel itself may take longer to come up.
		_ = netutil.WaitPort(port, m.portWait)
		slog.Info("trusttunnel client started", "server", net.JoinHostPort(l.Host, strconv.Itoa(l.Port)), "socks", addr)

		sctx, cancel := context.WithCancel(m.ctx)
		next = &instance{key: l.Key(), cancel: cancel, done: make(chan struct{})}
		m.wg.Add(1)
		go m.supervise(sctx, next, p, cfg)
	}

	m.mu.Lock()
	old := m.active
	m.active = next
	m.mu.Unlock()

	if old != nil {
		m.wg.Add(1)
		go func() {
			defer m.wg.Done()
			select {
			case <-time.After(drain):
			case <-m.ctx.Done():
			}
			old.cancel()
			<-old.done
		}()
	}
	return nil
}

// supervise keeps a client running until ctx is cancelled, restarting it with
// capped exponential backoff whenever it exits on its own (trusttunnel_client
// exits 0 even on fatal disconnects, so any unrequested exit counts).
func (m *Manager) supervise(ctx context.Context, inst *instance, p *Process, cfg []byte) {
	defer m.wg.Done()
	defer close(inst.done)
	backoff := time.Second
	for {
		started := time.Now()
		select {
		case <-ctx.Done():
			p.Stop()
			return
		case <-p.Done():
		}
		slog.Warn("trusttunnel client exited, restarting", "err", p.ExitErr(), "tail", p.Tail(), "backoff", backoff)
		if time.Since(started) > time.Minute {
			backoff = time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, 30*time.Second)

		np, err := Start(m.binary, cfg, nil)
		if err != nil {
			slog.Error("trusttunnel client restart failed", "err", err)
			// Treat as an immediate exit so the loop backs off and retries.
			np = &Process{done: make(chan struct{})}
			close(np.done)
		}
		p = np
	}
}

// Stop terminates all clients and waits for them to exit.
func (m *Manager) Stop() {
	m.cancel()
	m.wg.Wait()
	m.mu.Lock()
	m.active = nil
	m.mu.Unlock()
}
