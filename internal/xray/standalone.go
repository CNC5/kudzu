package xray

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"time"
)

// Standalone is a one-off xray process outside the Manager's blue-green
// lifecycle and stats collection, used by `kudzu test`.
type Standalone struct {
	cmd        *exec.Cmd
	configPath string
	done       chan struct{}
}

// StartStandalone writes cfg to a unique temp file and runs xray with it. Output
// goes to logw (io.Discard when nil).
func StartStandalone(binary string, cfg *ClientConfig, logw io.Writer) (*Standalone, error) {
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal xray config: %w", err)
	}
	f, err := os.CreateTemp("", "kudzu-test-xray-*.json")
	if err != nil {
		return nil, err
	}
	configPath := f.Name()
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(configPath)
		return nil, fmt.Errorf("write xray config: %w", err)
	}

	if logw == nil {
		logw = io.Discard
	}
	cmd := exec.Command(binary, "run", "-c", configPath)
	cmd.SysProcAttr = sysProcAttr()
	cmd.Stdout = logw
	cmd.Stderr = logw
	if err := cmd.Start(); err != nil {
		os.Remove(configPath)
		return nil, fmt.Errorf("start xray: %w", err)
	}
	s := &Standalone{cmd: cmd, configPath: configPath, done: make(chan struct{})}
	go func() {
		cmd.Wait()
		os.Remove(configPath)
		close(s.done)
	}()
	return s, nil
}

// Done is closed when the process exits.
func (s *Standalone) Done() <-chan struct{} { return s.done }

// Stop sends SIGTERM, escalating to SIGKILL after 2s, and waits for exit.
func (s *Standalone) Stop() {
	select {
	case <-s.done:
		return
	default:
	}
	_ = s.cmd.Process.Signal(sigterm())
	select {
	case <-s.done:
	case <-time.After(2 * time.Second):
		_ = s.cmd.Process.Kill()
		<-s.done
	}
}
