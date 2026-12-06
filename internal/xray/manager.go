package xray

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"time"
)

type Manager struct {
	binaryPath    string
	active        *process
	draining      *process
	statsCh       chan []TagTraffic
	collector     *StatsCollector
	collectCancel context.CancelFunc
}

type process struct {
	configPath string
	cmd        *exec.Cmd
	done       chan struct{} // closed when the process has exited
}

func NewManager() *Manager {
	return &Manager{statsCh: make(chan []TagTraffic, 200)}
}

// SetBinary sets the xray executable Apply runs (resolved by the core catalog).
func (m *Manager) SetBinary(path string) { m.binaryPath = path }

func (m *Manager) StatsSamples() <-chan []TagTraffic {
	return m.statsCh
}

// Running reports whether an xray instance is currently active. Only touched by
// the daemon's main loop, matching the rest of the Manager's single-writer use.
func (m *Manager) Running() bool {
	return m.active != nil
}

// Apply writes the config to a temp file, starts a new xray process, and begins
// blue-green draining of the old one. apiPort is the port for the stats API inbound.
func (m *Manager) Apply(cfg *ClientConfig, apiPort int, drainTimeout time.Duration) error {
	// A tun device name can only be held by one process, so blue-green overlap
	// is impossible: stop the old instance and wait for it to release the device.
	if hasTun(cfg) {
		for _, p := range []*process{m.draining, m.active} {
			stopProcess(p)
			if p != nil {
				select {
				case <-p.done:
				case <-time.After(5 * time.Second):
				}
			}
		}
		m.draining, m.active = nil, nil
		drainTimeout = 0
	}

	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal xray config: %w", err)
	}
	// CreateTemp gives a random name and mode 0600: the config holds proxy credentials.
	cf, err := os.CreateTemp("", "kudzu-xray-*.json")
	if err != nil {
		return fmt.Errorf("write xray config: %w", err)
	}
	configPath := cf.Name()
	_, err = cf.Write(data)
	if cerr := cf.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(configPath)
		return fmt.Errorf("write xray config: %w", err)
	}

	cmd := exec.Command(m.binaryPath, "run", "-c", configPath)
	cmd.SysProcAttr = sysProcAttr()

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return err
	}

	if err := cmd.Start(); err != nil {
		os.Remove(configPath)
		return fmt.Errorf("start xray: %w", err)
	}

	go forwardLogs(stdout, "stdout")
	go forwardLogs(stderr, "stderr")
	inst := &process{configPath: configPath, cmd: cmd, done: make(chan struct{})}
	go func() {
		if err := cmd.Wait(); err != nil {
			slog.Warn("xray process exited", "err", err)
		}
		os.Remove(configPath)
		close(inst.done)
	}()

	// Blue-green: drain old instance
	if m.active != nil {
		if m.draining != nil {
			stopProcess(m.draining)
		}
		m.draining = m.active
		go func(old *process, timeout time.Duration) {
			if timeout > 0 {
				time.Sleep(timeout)
			}
			stopProcess(old)
			slog.Info("drained xray instance stopped")
		}(m.draining, drainTimeout)
	}
	m.active = inst

	// Replace stats collector for new xray instance
	if m.collectCancel != nil {
		m.collectCancel()
	}
	if apiPort != 0 {
		m.collector = newStatsCollector(
			fmt.Sprintf("127.0.0.1:%d", apiPort),
			100*time.Millisecond,
			m.statsCh,
		)
		var collectCtx context.Context
		collectCtx, m.collectCancel = context.WithCancel(context.Background())
		go m.collector.Start(collectCtx)
	}

	slog.Info("xray instance started", "apiPort", apiPort)
	return nil
}

func hasTun(cfg *ClientConfig) bool {
	for _, in := range cfg.Inbounds {
		if in.Protocol == "tun" {
			return true
		}
	}
	return false
}

func (m *Manager) Stop() {
	if m.collectCancel != nil {
		m.collectCancel()
		m.collectCancel = nil
		m.collector = nil
	}
	if m.draining != nil {
		stopProcess(m.draining)
		m.draining = nil
	}
	if m.active != nil {
		stopProcess(m.active)
		m.active = nil
	}
}

func stopProcess(p *process) {
	if p == nil || p.cmd == nil || p.cmd.Process == nil {
		return
	}
	_ = p.cmd.Process.Signal(sigterm())
}

func forwardLogs(r io.Reader, stream string) {
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		slog.Debug("xray", "stream", stream, "line", scanner.Text())
	}
}
