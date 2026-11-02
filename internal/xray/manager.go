package xray

import (
	"archive/zip"
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"time"
)

type Manager struct {
	binaryPath    string
	version       string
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

func NewManager(binaryPath, version string) *Manager {
	return &Manager{
		binaryPath: binaryPath,
		version:    version,
		statsCh:    make(chan []TagTraffic, 200),
	}
}

func (m *Manager) StatsSamples() <-chan []TagTraffic {
	return m.statsCh
}

// Running reports whether an xray instance is currently active. Only touched by
// the daemon's main loop, matching the rest of the Manager's single-writer use.
func (m *Manager) Running() bool {
	return m.active != nil
}

// EnsureBinary downloads the xray binary if it doesn't already exist at binaryPath.
func (m *Manager) EnsureBinary(ctx context.Context) error {
	if _, err := os.Stat(m.binaryPath); err == nil {
		slog.Info("xray binary found", "path", m.binaryPath)
		return nil
	}

	if m.version == "" {
		return fmt.Errorf("xray binary not found at %q and xray_version not set in config", m.binaryPath)
	}

	url := fmt.Sprintf("https://github.com/XTLS/Xray-core/releases/download/%s/Xray-linux-64.zip", m.version)
	slog.Info("downloading xray binary", "url", url)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("download xray: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download xray: HTTP %d", resp.StatusCode)
	}

	zipPath := m.binaryPath + ".zip"
	f, err := os.Create(zipPath)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, resp.Body); err != nil {
		f.Close()
		return err
	}
	f.Close()
	defer os.Remove(zipPath)

	if err := extractXrayFromZip(zipPath, m.binaryPath); err != nil {
		return fmt.Errorf("extract xray: %w", err)
	}

	if err := os.Chmod(m.binaryPath, 0o755); err != nil {
		return err
	}
	slog.Info("xray binary ready", "path", m.binaryPath)
	return nil
}

func extractXrayFromZip(zipPath, destPath string) error {
	r, err := zip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer r.Close()

	for _, f := range r.File {
		if f.Name != "xray" {
			continue
		}
		src, err := f.Open()
		if err != nil {
			return err
		}
		dst, err := os.Create(destPath)
		if err != nil {
			src.Close()
			return err
		}
		_, err = io.Copy(dst, src)
		src.Close()
		dst.Close()
		return err
	}
	return fmt.Errorf("xray binary not found in zip")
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

	configPath := fmt.Sprintf("/tmp/kudzu-xray-%d.json", time.Now().UnixNano())
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal xray config: %w", err)
	}
	if err := os.WriteFile(configPath, data, 0o644); err != nil {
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
