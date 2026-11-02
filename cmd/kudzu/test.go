package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"kudzu/internal/config"
	"kudzu/internal/link"
	"kudzu/internal/netutil"
	"kudzu/internal/trusttunnel"
	"kudzu/internal/xray"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const defaultTestURL = "https://www.gstatic.com/generate_204"

func testCmd(args []string) {
	fs := flag.NewFlagSet("test", flag.ExitOnError)
	configPath := fs.String("config", "", "config file for binary paths (default: discovered config, else built-in defaults)")
	testURL := fs.String("url", defaultTestURL, "endpoint to request through the proxy")
	timeout := fs.Duration("timeout", 15*time.Second, "time limit for the tunnel to come up and for the request")
	verbose := fs.Bool("v", false, "stream core logs to stderr")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: kudzu test [--url <url>] [--timeout 15s] [--config <path>] [-v] <proxy-link>")
		fmt.Fprintln(os.Stderr, "")
		fmt.Fprintln(os.Stderr, "Spawns a throwaway core on random loopback ports (separate from any running")
		fmt.Fprintln(os.Stderr, "daemon) and requests --url through the link. Exits 0 if any HTTP response arrives.")
		fmt.Fprintln(os.Stderr, "")
		fs.PrintDefaults()
	}
	fs.Parse(args)
	if fs.NArg() != 1 {
		fs.Usage()
		os.Exit(2)
	}
	os.Exit(runTest(fs.Arg(0), *configPath, *testURL, *timeout, *verbose))
}

// runTest returns the process exit code; it is split from testCmd so deferred
// cleanup of the spawned cores runs before os.Exit.
func runTest(rawLink, configPath, testURL string, timeout time.Duration, verbose bool) int {
	fail := func(format string, a ...any) int {
		fmt.Fprintf(os.Stderr, "FAIL "+format+"\n", a...)
		return 1
	}

	l, err := link.ParseLink(rawLink)
	if err != nil {
		return fail("parse link: %v", err)
	}
	if u, err := url.Parse(testURL); err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return fail("--url must be an http(s) URL: %q", testURL)
	}

	cfg, err := loadTestConfig(configPath)
	if err != nil {
		return fail("%v", err)
	}
	level := slog.LevelWarn
	if verbose {
		level = slog.LevelDebug
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level})))

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := ensureBinary(cfg.XrayBinary, "xray", func() error {
		xm := xray.NewManager(cfg.XrayBinary, cfg.XrayVersion)
		xm.SetSHA256(cfg.XraySHA256)
		return xm.EnsureBinary(ctx)
	}); err != nil {
		return fail("%v", err)
	}

	fmt.Printf("link    %s\n", describeLink(l))
	fmt.Printf("url     %s\n", testURL)

	// Helper-backed links (tt://) get their own client on a private port.
	var localPort xray.LocalPortFunc
	if l.Protocol == "tt" {
		if err := ensureBinary(cfg.TrustTunnelBinary, "trusttunnel_client", func() error {
			return trusttunnel.EnsureBinary(ctx, cfg.TrustTunnelBinary, cfg.TrustTunnelVersion, cfg.TrustTunnelSHA256)
		}); err != nil {
			return fail("%v", err)
		}
		ttPort, err := netutil.FreePort()
		if err != nil {
			return fail("allocate port: %v", err)
		}
		ttCfg, err := trusttunnel.RenderConfig(l, net.JoinHostPort("127.0.0.1", strconv.Itoa(ttPort)), cfg.LogLevel)
		if err != nil {
			return fail("%v", err)
		}
		var logw io.Writer
		if verbose {
			logw = os.Stderr
		} else {
			logw = io.Discard
		}
		tt, err := trusttunnel.Start(cfg.TrustTunnelBinary, ttCfg, logw)
		if err != nil {
			return fail("%v", err)
		}
		defer tt.Stop()

		start := time.Now()
		select {
		case <-tt.Ready():
			fmt.Printf("tunnel  trusttunnel connected in %s\n", ms(time.Since(start)))
		case <-tt.Done():
			return fail("trusttunnel_client exited (%v)%s", tt.ExitErr(), formatTail(tt.Tail()))
		case <-time.After(timeout):
			return fail("trusttunnel_client did not connect within %s%s", timeout, formatTail(tt.Tail()))
		case <-ctx.Done():
			return fail("interrupted")
		}
		localPort = func(*link.ProxyLink) (int, bool) { return ttPort, true }
	}

	httpPort, err := netutil.FreePort()
	if err != nil {
		return fail("allocate port: %v", err)
	}
	xcfg, err := xray.BuildTest(l, httpPort, localPort, cfg.LogLevel)
	if err != nil {
		return fail("build xray config: %v", err)
	}
	xlog := &tailWriter{max: 4096}
	var xlogw io.Writer = xlog
	if verbose {
		xlogw = os.Stderr
	}
	xs, err := xray.StartStandalone(cfg.XrayBinary, xcfg, xlogw)
	if err != nil {
		return fail("%v", err)
	}
	defer xs.Stop()

	if err := netutil.WaitPort(httpPort, 5*time.Second); err != nil {
		select {
		case <-xs.Done():
			return fail("xray exited at startup%s", formatTail(xlog.lines()))
		default:
		}
		return fail("xray inbound not ready: %v%s", err, formatTail(xlog.lines()))
	}

	res, err := requestThrough(ctx, httpPort, testURL, timeout)
	if err != nil {
		return fail("request: %v", err)
	}
	fmt.Printf("status  %s\n", res.status)
	if res.tls > 0 {
		fmt.Printf("tls     %s\n", ms(res.tls))
	}
	fmt.Printf("ttfb    %s\n", ms(res.ttfb))
	fmt.Printf("total   %s\n", ms(res.total))
	fmt.Println("OK")
	return 0
}

// loadTestConfig loads the config only for binary paths and versions; it is not
// validated (a test doesn't need subscriptions) and nothing is written back.
func loadTestConfig(path string) (*config.Config, error) {
	if path == "" {
		path = discoverConfig()
	}
	if path == "" {
		cfg := &config.Config{}
		cfg.Defaults()
		return cfg, nil
	}
	cfg, err := config.Load(path)
	if err != nil {
		return nil, fmt.Errorf("load config %s: %w", path, err)
	}
	return cfg, nil
}

func ensureBinary(path, name string, ensure func() error) error {
	if _, err := os.Stat(path); err != nil {
		fmt.Fprintf(os.Stderr, "%s not found at %s, downloading…\n", name, path)
	}
	return ensure()
}

func describeLink(l *link.ProxyLink) string {
	addr := net.JoinHostPort(l.Host, strconv.Itoa(l.Port))
	if l.Name != "" {
		return fmt.Sprintf("%s (%s %s)", l.Name, l.Protocol, addr)
	}
	return fmt.Sprintf("%s %s", l.Protocol, addr)
}

type testResult struct {
	status           string
	tls, ttfb, total time.Duration
}

// requestThrough GETs target via the throwaway core's HTTP inbound. Any HTTP
// response counts as success, matching the daemon's liveness probe.
func requestThrough(ctx context.Context, httpPort int, target string, timeout time.Duration) (*testResult, error) {
	proxyURL := &url.URL{Scheme: "http", Host: net.JoinHostPort("127.0.0.1", strconv.Itoa(httpPort))}
	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(proxyURL),
			DisableKeepAlives: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	var res testResult
	var tlsStart time.Time
	start := time.Now()
	trace := &httptrace.ClientTrace{
		TLSHandshakeStart: func() { tlsStart = time.Now() },
		TLSHandshakeDone: func(tls.ConnectionState, error) {
			if !tlsStart.IsZero() {
				res.tls = time.Since(tlsStart)
			}
		},
		GotFirstResponseByte: func() { res.ttfb = time.Since(start) },
	}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64; rv:126.0) Gecko/20100101 Firefox/126.0")
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	_, _ = io.CopyN(io.Discard, resp.Body, 64*1024)
	res.total = time.Since(start)
	res.status = resp.Status
	return &res, nil
}

func ms(d time.Duration) string {
	return d.Round(time.Millisecond).String()
}

func formatTail(lines []string) string {
	if len(lines) == 0 {
		return ""
	}
	return "\n  " + strings.Join(lines, "\n  ")
}

// tailWriter keeps the last max bytes written, for showing core output on failure.
type tailWriter struct {
	mu  sync.Mutex
	max int
	buf []byte
}

func (w *tailWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf = append(w.buf, p...)
	if len(w.buf) > w.max {
		w.buf = w.buf[len(w.buf)-w.max:]
	}
	return len(p), nil
}

func (w *tailWriter) lines() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	s := strings.TrimSpace(string(w.buf))
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}
