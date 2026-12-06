// Package coreunit runs one hop of a chain: a core process hosting the hop's
// single outbound behind a SOCKS5 ingress on loopback. The unit's whole config
// is rendered from the core's CoreConfig; kudzu adds only the ingress (with an
// HMAC-derived credential), one catch-all route and a loopback port.
//
// A Unit is one process lifetime. Restarting it, replacing it blue-green and
// counting its deaths are the daemon's.
package coreunit

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"kudzu/internal/cores"
	"kudzu/internal/netutil"
	"kudzu/internal/router"
)

const (
	readyTimeout = 15 * time.Second
	stopTimeout  = 10 * time.Second
	// user is the ingress's one identity.
	user = "kudzu"
	// ingressTag names the ingress inside the core.
	ingressTag = "kudzu-in"
	// outboundTag names the hop's outbound inside the core.
	outboundTag = "proxy"
)

// Spec is one unit to start.
type Spec struct {
	// Name identifies the hop in logs and the runtime dir ("hop-0").
	Name   string
	Placed *cores.Placed
	// Binary is the core's executable.
	Binary string
	// RuntimeDir holds the unit's private config dir (removed on Stop).
	RuntimeDir string
	// AssetDir is the core's asset dir that survives units.
	AssetDir string
	// Key is the per-boot secret the ingress credential derives from.
	Key []byte
}

// Unit is a running core process.
type Unit struct {
	spec   Spec
	target router.Target
	dir    string
	cmd    *exec.Cmd
	done   chan struct{}
	err    error
	once   sync.Once
}

// Start renders s, starts its core and waits until its ingress accepts
// connections.
func Start(ctx context.Context, s Spec) (*Unit, error) {
	e := s.Placed.Entry
	port, err := netutil.FreePort()
	if err != nil {
		return nil, err
	}
	gen := make([]byte, 8)
	rand.Read(gen)
	password := credential(s.Key, s.Name+"/"+hex.EncodeToString(gen))
	u := &cores.Unit{
		Address:  "127.0.0.1",
		Outbound: s.Placed.View(outboundTag),
		Ingress:  cores.IngressView{Tag: ingressTag, Port: port, User: user, Password: password},
		Route:    cores.RouteView{InboundTags: []string{ingressTag}, OutboundTag: outboundTag},
	}

	if err := os.MkdirAll(s.RuntimeDir, 0o700); err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp(s.RuntimeDir, s.Name+"-"+e.Name+"-")
	if err != nil {
		return nil, err
	}
	if s.AssetDir != "" {
		if err := os.MkdirAll(s.AssetDir, 0o700); err != nil {
			os.RemoveAll(dir)
			return nil, err
		}
	}
	unit := &Unit{spec: s, dir: dir, done: make(chan struct{})}
	if err := unit.start(ctx, u, port); err != nil {
		os.RemoveAll(dir)
		return nil, err
	}
	addr := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port))
	unit.target = router.Target{Addr: addr, User: user, Password: password}
	return unit, nil
}

// credential derives a unit's ingress password from the per-boot key, so no
// two units (nor two boots) share one.
func credential(key []byte, id string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(id))
	return hex.EncodeToString(m.Sum(nil)[:16])
}

func (un *Unit) start(ctx context.Context, u *cores.Unit, port int) error {
	e := un.spec.Placed.Entry
	u.Paths = cores.Paths{ConfigPath: filepath.Join(un.dir, e.Spec.Boot.Config.File), ConfigDir: un.dir, AssetDir: un.spec.AssetDir}
	r, err := e.Render(u)
	if err != nil {
		return fmt.Errorf("render %s: %w", e.Name, err)
	}
	log := slog.With("hop", un.spec.Name, "core", e.Name)
	if err := os.WriteFile(u.Paths.ConfigPath, r.Document, 0o600); err != nil {
		return err
	}

	cmd := exec.Command(un.spec.Binary, r.Args...)
	cmd.Dir = un.dir
	cmd.Env = append([]string{"PATH=/usr/local/bin:/usr/bin:/bin"}, r.Env...)
	// Its own process group, so a terminal's ^C reaches kudzu (which stops
	// it in order) and not the core directly.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	stdout, _ := cmd.StdoutPipe()
	stderr, _ := cmd.StderrPipe()
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start %s: %w", e.Name, err)
	}
	un.cmd = cmd
	var wg sync.WaitGroup
	wg.Add(2)
	go logLines(&wg, log, stdout)
	go logLines(&wg, log, stderr)
	go func() {
		wg.Wait()
		un.err = cmd.Wait()
		close(un.done)
	}()
	log.Debug("core started", "pid", cmd.Process.Pid, "ingress", port)

	if err := un.ready(ctx, port); err != nil {
		un.Stop()
		return err
	}
	return nil
}

// ready waits until the ingress accepts TCP, failing early if the process
// exits first.
func (un *Unit) ready(ctx context.Context, port int) error {
	ctx, cancel := context.WithTimeout(ctx, readyTimeout)
	defer cancel()
	addr := net.JoinHostPort("127.0.0.1", fmt.Sprint(port))
	for {
		c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			c.Close()
			return nil
		}
		select {
		case <-un.done:
			status := "exit status 0"
			if un.err != nil {
				status = un.err.Error()
			}
			return fmt.Errorf("%s exited before serving (%s)", un.spec.Placed.Entry.Name, status)
		case <-ctx.Done():
			return fmt.Errorf("%s not serving on %s: %w", un.spec.Placed.Entry.Name, addr, ctx.Err())
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func logLines(wg *sync.WaitGroup, log *slog.Logger, r io.Reader) {
	defer wg.Done()
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		log.Info(sc.Text())
	}
}

// Target is the unit's ingress, for router.Flip.
func (un *Unit) Target() *router.Target {
	t := un.target
	return &t
}

// Core is the name of the unit's core.
func (un *Unit) Core() string { return un.spec.Placed.Entry.Name }

// PID is the core process's pid.
func (un *Unit) PID() int { return un.cmd.Process.Pid }

// Done is closed when the process exits.
func (un *Unit) Done() <-chan struct{} { return un.done }

// Err is the process's exit error, once Done is closed.
func (un *Unit) Err() error { return un.err }

// Stop stops the process (boot.stop.signal, then SIGKILL after
// boot.stop.timeout) and removes its config dir.
func (un *Unit) Stop() {
	un.once.Do(func() {
		defer os.RemoveAll(un.dir)
		if un.cmd == nil {
			return
		}
		e := un.spec.Placed.Entry
		stop := e.Spec.Boot.Stop
		sig := e.StopSignal()
		timeout := stopTimeout
		if d, err := time.ParseDuration(stop.Timeout); err == nil && d > 0 {
			timeout = d
		}
		select {
		case <-un.done:
			return
		default:
		}
		un.cmd.Process.Signal(sig)
		select {
		case <-un.done:
		case <-time.After(timeout):
			un.cmd.Process.Kill()
			<-un.done
		}
	})
}
