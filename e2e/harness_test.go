//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"kudzu/internal/control"
	"kudzu/internal/netutil"
)

// dest is what every request asks for. A domain is never private to kudzu's
// router, so it always goes through the chain, and only a server's freedom
// redirect makes it reachable: a response proves the path, and nothing can
// leak direct.
const (
	destHost = "e2e.invalid"
	dest     = "http://" + destHost + "/"
	bigPath  = "/big"
	bigSize  = 256 << 10
)

// server is a local xray vless server whose every connection lands on its own
// origin, which answers "server=<name>" (and bigPath with bigSize bytes).
type server struct {
	name   string
	port   int
	link   string
	logDir string
	cmd    *exec.Cmd
	exited chan struct{}
}

func startServer(t *testing.T, name string) *server {
	t.Helper()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == bigPath {
			w.Write(bytes.Repeat([]byte("x"), bigSize))
			return
		}
		fmt.Fprintf(w, "server=%s", name)
	}))
	t.Cleanup(origin.Close)

	s := &server{name: name, port: freePort(t), logDir: t.TempDir()}
	id := uuid()
	cfg := map[string]any{
		"log": map[string]any{"loglevel": "warning", "access": s.accessLogPath()},
		"inbounds": []any{map[string]any{
			"listen": "127.0.0.1", "port": s.port, "protocol": "vless",
			"settings":       map[string]any{"clients": []any{map[string]any{"id": id}}, "decryption": "none"},
			"streamSettings": map[string]any{"network": "tcp", "security": "none"},
		}},
		// dest lands on the origin; anything else (a later hop's server, when
		// this one is an entry) is dialled as asked. freedom blackholes private
		// targets unless allowed.
		"outbounds": []any{
			map[string]any{"tag": "direct", "protocol": "freedom", "settings": map[string]any{
				"finalRules": []any{map[string]any{"action": "allow", "ip": []any{"127.0.0.0/8"}}},
			}},
			map[string]any{"tag": "origin", "protocol": "freedom", "settings": map[string]any{
				"redirect":   origin.Listener.Addr().String(),
				"finalRules": []any{map[string]any{"action": "allow", "ip": []any{"127.0.0.0/8"}}},
			}},
		},
		"routing": map[string]any{"rules": []any{
			map[string]any{"domain": []any{"full:" + destHost}, "outboundTag": "origin"},
		}},
	}
	path := filepath.Join(s.logDir, "server.json")
	writeJSON(t, path, cfg)

	s.cmd = exec.Command(xrayBin, "run", "-c", path)
	s.cmd.Stdout, s.cmd.Stderr = &testLog{t: t, prefix: "xray " + name}, &testLog{t: t, prefix: "xray " + name}
	if err := s.cmd.Start(); err != nil {
		t.Fatalf("start xray %s: %v", name, err)
	}
	s.exited = make(chan struct{})
	go func() { s.cmd.Wait(); close(s.exited) }()
	t.Cleanup(s.Stop)
	if err := netutil.WaitPort(s.port, 10*time.Second); err != nil {
		t.Fatalf("xray %s: %v", name, err)
	}
	s.link = fmt.Sprintf("vless://%s@127.0.0.1:%d?security=none&type=tcp#%s", id, s.port, name)
	return s
}

func (s *server) accessLogPath() string { return filepath.Join(s.logDir, "access.log") }

// AccessLog is what the server has logged as accepted so far.
func (s *server) AccessLog() string {
	b, _ := os.ReadFile(s.accessLogPath())
	return string(b)
}

// Addr is the server's address as a client dials it.
func (s *server) Addr() string { return net.JoinHostPort("127.0.0.1", strconv.Itoa(s.port)) }

// Stop kills the server; later dials to it are refused.
func (s *server) Stop() {
	if s.cmd.Process != nil {
		s.cmd.Process.Kill()
		<-s.exited
	}
}

// deadLink is a vless link to a port nothing listens on.
func deadLink(t *testing.T) string {
	return fmt.Sprintf("vless://%s@127.0.0.1:%d?security=none&type=tcp#dead", uuid(), freePort(t))
}

// subscription serves base64 of its links, which a test may change.
type subscription struct {
	mu    sync.Mutex
	links []string
	srv   *httptest.Server
}

func serveSubscription(t *testing.T, links ...string) *subscription {
	s := &subscription{links: links}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		io.WriteString(w, base64.StdEncoding.EncodeToString([]byte(strings.Join(s.links, "\n"))))
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *subscription) URL() string { return s.srv.URL }

// daemon is a running `kudzu run`.
type daemon struct {
	t      *testing.T
	dir    string
	config string
	socket string
	spec   map[string]any
	cmd    *exec.Cmd
	exited chan struct{}
	// listeners maps a listener name to its proxy URL.
	listeners map[string]string
}

// listener is a loopback http or socks listener for newDaemon.
type listener struct {
	name, typ, route string
}

// newDaemon writes a NodeConfig from spec (subscriptions, pools, chains, ...)
// plus the listeners, a private dataDir/cache/socket and the e2e xray, and
// starts kudzu on it. The probe is off: its destinations are public sites.
func newDaemon(t *testing.T, spec map[string]any, ls ...listener) *daemon {
	t.Helper()
	d := &daemon{t: t, dir: t.TempDir(), spec: spec, listeners: map[string]string{}}
	if len(ls) == 0 {
		ls = []listener{{name: "http", typ: "http"}, {name: "socks", typ: "socks"}}
	}
	var cfgListeners []any
	for _, l := range ls {
		cfgListeners = append(cfgListeners, d.listenerConfig(l))
	}
	spec["listeners"] = cfgListeners
	d.config = filepath.Join(d.dir, "config.yaml")
	d.socket = filepath.Join(d.dir, "kudzu.sock")
	d.writeConfig()
	d.start()
	return d
}

func (d *daemon) listenerConfig(l listener) map[string]any {
	port := freePort(d.t)
	scheme := "http"
	if l.typ == "socks" {
		scheme = "socks5"
	}
	d.listeners[l.name] = fmt.Sprintf("%s://127.0.0.1:%d", scheme, port)
	c := map[string]any{"name": l.name, "type": l.typ, "listen": fmt.Sprintf("127.0.0.1:%d", port)}
	if l.route != "" {
		c["route"] = l.route
	}
	return c
}

func (d *daemon) writeConfig() {
	d.t.Helper()
	d.spec["cores"] = map[string]any{"binaries": map[string]any{"xray": xrayBin}}
	d.spec["dataDir"] = d.dir
	d.spec["cacheFile"] = filepath.Join(d.dir, "cache.json")
	d.spec["controlSocket"] = d.socket
	d.spec["logLevel"] = "debug"
	d.spec["probe"] = map[string]any{"enabled": false}
	writeManifest(d.t, d.config, d.spec)
}

func (d *daemon) start() {
	d.t.Helper()
	d.cmd = exec.Command(kudzuBin, "run", "--config", d.config)
	d.cmd.Stdout, d.cmd.Stderr = &testLog{t: d.t, prefix: "kudzu"}, &testLog{t: d.t, prefix: "kudzu"}
	if err := d.cmd.Start(); err != nil {
		d.t.Fatalf("start kudzu: %v", err)
	}
	d.exited = make(chan struct{})
	go func() { d.cmd.Wait(); close(d.exited) }()
	d.t.Cleanup(d.stop)
}

// stop sends SIGTERM and expects a clean exit.
func (d *daemon) stop() {
	select {
	case <-d.exited:
		return
	default:
	}
	d.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-d.exited:
		if code := d.cmd.ProcessState.ExitCode(); code != 0 {
			d.t.Errorf("kudzu exited %d after SIGTERM", code)
		}
	case <-time.After(20 * time.Second):
		d.cmd.Process.Kill()
		d.t.Errorf("kudzu did not exit within 20s of SIGTERM")
	}
}

func (d *daemon) client() *control.Client { return control.NewClient(d.socket) }

func (d *daemon) status() (*control.Status, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return d.client().Status(ctx)
}

// chain returns the named chain's status, failing the test when it is missing.
func (d *daemon) chain(name string) control.ChainStatus {
	d.t.Helper()
	s, err := d.status()
	if err != nil {
		d.t.Fatalf("status: %v", err)
	}
	for _, c := range s.Chains {
		if c.Name == name {
			return c
		}
	}
	d.t.Fatalf("no chain %q in status", name)
	return control.ChainStatus{}
}

// waitUp waits until every hop of the chain is up.
func (d *daemon) waitUp(chain string) control.ChainStatus {
	d.t.Helper()
	var last control.ChainStatus
	eventually(d.t, 60*time.Second, func() error {
		s, err := d.status()
		if err != nil {
			return err
		}
		for _, c := range s.Chains {
			if c.Name != chain {
				continue
			}
			last = c
			for i, h := range c.Hops {
				if !h.Up {
					return fmt.Errorf("chain %s hop %d not up", chain, i)
				}
			}
			if !c.Up {
				return fmt.Errorf("chain %s not up", chain)
			}
			return nil
		}
		return fmt.Errorf("no chain %q", chain)
	})
	return last
}

// get requests dest through the proxy at proxyURL (http:// or socks5://) on a
// fresh connection and returns the body.
func get(proxyURL string) (string, error) {
	pu, err := url.Parse(proxyURL)
	if err != nil {
		return "", err
	}
	c := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(pu), DisableKeepAlives: true},
	}
	res, err := c.Get(dest)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		return "", err
	}
	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("status %s: %s", res.Status, b)
	}
	return string(b), nil
}

// expectServer waits until a request through proxyURL is answered by want.
func expectServer(t *testing.T, proxyURL, want string, timeout time.Duration) {
	t.Helper()
	eventually(t, timeout, func() error {
		body, err := get(proxyURL)
		if err != nil {
			return err
		}
		if body != "server="+want {
			return fmt.Errorf("got %q, want server=%s", body, want)
		}
		return nil
	})
}

// eventually retries fn every 200ms until it returns nil or timeout passes.
func eventually(t *testing.T, timeout time.Duration, fn func() error) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		err := fn()
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("after %s: %v", timeout, err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// kudzu runs a kudzu subcommand to completion.
func kudzu(t *testing.T, args ...string) (string, int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, kudzuBin, args...).CombinedOutput()
	code := 0
	if err != nil {
		ee, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("kudzu %v: %v", args, err)
		}
		code = ee.ExitCode()
	}
	return string(out), code
}

// writeManifest writes spec as a NodeConfig.
func writeManifest(t *testing.T, path string, spec map[string]any) {
	t.Helper()
	b, err := yaml.Marshal(map[string]any{
		"apiVersion": "kudzu/v1",
		"kind":       "NodeConfig",
		"metadata":   map[string]any{"name": "e2e"},
		"spec":       spec,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeJSON(t *testing.T, path string, v any) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func freePort(t *testing.T) int {
	t.Helper()
	p, err := netutil.FreePort()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func uuid() string {
	b := make([]byte, 16)
	rand.Read(b)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

// testLog forwards a process's output to t.Log line by line, and drops it
// once the test is over.
type testLog struct {
	t      *testing.T
	prefix string
	mu     sync.Mutex
	buf    bytes.Buffer
	done   bool
}

func (l *testLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.done {
		return len(p), nil
	}
	l.buf.Write(p)
	for {
		line, err := l.buf.ReadString('\n')
		if err != nil {
			l.buf.WriteString(line)
			break
		}
		func() {
			// t.Log panics once the test has returned.
			defer func() {
				if recover() != nil {
					l.done = true
				}
			}()
			l.t.Logf("%s: %s", l.prefix, strings.TrimRight(line, "\n"))
		}()
	}
	return len(p), nil
}
