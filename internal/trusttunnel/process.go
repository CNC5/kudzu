package trusttunnel

import (
	"bufio"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// connectedMarker is logged by trusttunnel_client once the tunnel session is up.
// The SOCKS port is bound immediately at startup, so a listening port alone
// doesn't mean the tunnel works.
const connectedMarker = "Successfully connected to endpoint"

const tailLines = 20

// Process is a running trusttunnel_client instance.
type Process struct {
	cmd        *exec.Cmd
	configPath string
	ready      chan struct{}
	readyOnce  sync.Once
	done       chan struct{}
	exitErr    error

	mu     sync.Mutex
	tail   []string
	errors []string // ERROR-level lines; the shutdown chatter after one buries it in tail
}

// Start writes cfg to a private temp file and launches the client. Output lines
// go to logw when non-nil, otherwise to slog at debug level.
func Start(binary string, cfg []byte, logw io.Writer) (*Process, error) {
	// CreateTemp uses mode 0600: the config contains the endpoint password.
	f, err := os.CreateTemp("", "kudzu-tt-*.toml")
	if err != nil {
		return nil, err
	}
	configPath := f.Name()
	if _, err := f.Write(cfg); err != nil {
		f.Close()
		os.Remove(configPath)
		return nil, err
	}
	if err := f.Close(); err != nil {
		os.Remove(configPath)
		return nil, err
	}

	cmd := exec.Command(binary, "-c", configPath)
	cmd.SysProcAttr = sysProcAttr()
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		os.Remove(configPath)
		return nil, err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		os.Remove(configPath)
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		os.Remove(configPath)
		return nil, fmt.Errorf("start trusttunnel_client: %w", err)
	}

	p := &Process{
		cmd:        cmd,
		configPath: configPath,
		ready:      make(chan struct{}),
		done:       make(chan struct{}),
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); p.scan(stdout, "stdout", logw) }()
	go func() { defer wg.Done(); p.scan(stderr, "stderr", logw) }()
	go func() {
		wg.Wait() // drain pipes before Wait closes them
		p.exitErr = cmd.Wait()
		os.Remove(configPath)
		close(p.done)
	}()
	return p, nil
}

func (p *Process) scan(r io.Reader, stream string, logw io.Writer) {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := sc.Text()
		if strings.Contains(line, connectedMarker) {
			p.readyOnce.Do(func() { close(p.ready) })
		}
		p.mu.Lock()
		p.tail = appendBounded(p.tail, line)
		if strings.Contains(line, " ERROR ") {
			p.errors = appendBounded(p.errors, line)
		}
		p.mu.Unlock()
		if logw != nil {
			fmt.Fprintln(logw, line)
		} else {
			slog.Debug("trusttunnel", "stream", stream, "line", line)
		}
	}
}

// Ready is closed once the client reports a connected tunnel session.
func (p *Process) Ready() <-chan struct{} { return p.ready }

// Done is closed when the process exits.
func (p *Process) Done() <-chan struct{} { return p.done }

// ExitErr is the process's exit error; valid only after Done is closed.
func (p *Process) ExitErr() error { return p.exitErr }

func appendBounded(lines []string, line string) []string {
	lines = append(lines, line)
	if len(lines) > tailLines {
		lines = lines[len(lines)-tailLines:]
	}
	return lines
}

// Tail returns output lines for error reporting: the client's ERROR lines if it
// logged any, otherwise its last few lines.
func (p *Process) Tail() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.errors) > 0 {
		return append([]string(nil), p.errors...)
	}
	return append([]string(nil), p.tail...)
}

// Stop sends SIGTERM, escalating to SIGKILL after 3s, and waits for exit.
func (p *Process) Stop() {
	select {
	case <-p.done:
		return
	default:
	}
	_ = p.cmd.Process.Signal(sigterm())
	select {
	case <-p.done:
	case <-time.After(3 * time.Second):
		_ = p.cmd.Process.Kill()
		<-p.done
	}
}
