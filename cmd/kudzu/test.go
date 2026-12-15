package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"kudzu/internal/config"
	"kudzu/internal/cores"
	"kudzu/internal/coreunit"
	"kudzu/internal/link"
	"kudzu/internal/router"
)

const defaultTestURL = "https://www.gstatic.com/generate_204"

// viaFlags collects repeated --via links.
type viaFlags []string

func (v *viaFlags) String() string     { return strings.Join(*v, ",") }
func (v *viaFlags) Set(s string) error { *v = append(*v, s); return nil }

func testCmd(args []string) {
	fs := flag.NewFlagSet("test", flag.ExitOnError)
	configPath := fs.String("config", "", "config file for cores and dataDir (default: discovered config, else built-in defaults)")
	testURL := fs.String("url", defaultTestURL, "endpoint to request through the proxy")
	timeout := fs.Duration("timeout", 15*time.Second, "time limit for each core to come up and for the request")
	verbose := fs.Bool("v", false, "stream core logs to stderr")
	var via viaFlags
	fs.Var(&via, "via", "a hop to reach the link through, entry first (repeatable)")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: kudzu test [--via <link>]... [--url <url>] [--timeout 15s] [--config <path>] [-v] <proxy-link>")
		fmt.Fprintln(os.Stderr, "")
		fmt.Fprintln(os.Stderr, "Spawns throwaway cores on random loopback ports (separate from any running")
		fmt.Fprintln(os.Stderr, "daemon), chained through each --via link in order, and requests --url through")
		fmt.Fprintln(os.Stderr, "the last link. Exits 0 if any HTTP response arrives.")
		fmt.Fprintln(os.Stderr, "")
		fs.PrintDefaults()
	}
	fs.Parse(args)
	if fs.NArg() != 1 {
		fs.Usage()
		os.Exit(2)
	}
	if len(via)+1 > config.MaxHops {
		fmt.Fprintf(os.Stderr, "FAIL at most %d hops\n", config.MaxHops)
		os.Exit(2)
	}
	os.Exit(runTest(append(via, fs.Arg(0)), *configPath, *testURL, *timeout, *verbose))
}

// runTest returns the process exit code; it is split from testCmd so deferred
// cleanup of the spawned cores runs before os.Exit.
func runTest(rawLinks []string, configPath, testURL string, timeout time.Duration, verbose bool) int {
	fail := func(format string, a ...any) int {
		fmt.Fprintf(os.Stderr, "FAIL "+format+"\n", a...)
		if !verbose {
			fmt.Fprintln(os.Stderr, "     (run with -v for core logs)")
		}
		return 1
	}

	var chain []*link.ProxyLink
	for _, raw := range rawLinks {
		l, err := link.ParseLink(raw)
		if err != nil {
			return fail("parse link: %v", err)
		}
		chain = append(chain, l)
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

	if err := useOwnBundle(); err != nil {
		return fail("%v", err)
	}
	cat, err := cores.Load(cfg.Cores)
	if err != nil {
		return fail("cores: %v", err)
	}
	dataDir, _ := filepath.Abs(cfg.DataDir)
	runtimeDir, err := os.MkdirTemp("", "kudzu-test-")
	if err != nil {
		return fail("%v", err)
	}
	defer os.RemoveAll(runtimeDir)
	key := make([]byte, 32)
	rand.Read(key)

	r := router.New(0)
	defer r.Close()
	for i, l := range chain {
		fmt.Printf("hop %d   %s\n", i, describeLink(l))
		ob, err := l.Outbound()
		if err != nil {
			return fail("hop %d: %v", i, err)
		}
		placed, err := cat.Place(ob)
		if err != nil {
			return fail("hop %d: %v", i, err)
		}
		if i > 0 {
			host, port := placed.Server()
			rp, err := r.Relay(fmt.Sprintf("relay-%d", i), fmt.Sprintf("test/hop-%d", i-1), router.Addr{Host: host, Port: port})
			if err != nil {
				return fail("hop %d relay: %v", i, err)
			}
			placed = placed.Relayed(rp)
		}
		core := placed.Entry.Name
		bin, err := cat.Binary(cfg.DataDir, core)
		if err != nil {
			return fail("%s binary: %v", core, err)
		}
		start := time.Now()
		uctx, cancel := context.WithTimeout(ctx, timeout)
		u, err := coreunit.Start(uctx, coreunit.Spec{
			Name: fmt.Sprintf("hop-%d", i), Placed: placed, Binary: bin, Key: key,
			RuntimeDir: runtimeDir, AssetDir: filepath.Join(dataDir, "cores", core, "assets"),
		})
		cancel()
		if err != nil {
			return fail("hop %d: %v", i, err)
		}
		defer u.Stop()
		fmt.Printf("        %s ready in %s\n", core, ms(time.Since(start)))
		if err := r.Flip(fmt.Sprintf("test/hop-%d", i), u.Target()); err != nil {
			return fail("hop %d: %v", i, err)
		}
		if i == len(chain)-1 {
			r.Flip(testExit, u.Target())
		}
	}
	fmt.Printf("url     %s\n", testURL)

	res, err := requestThrough(ctx, r, testURL, timeout)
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

// loadTestConfig loads the config only for cores and dataDir; it is not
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

// requestThrough GETs target through the chain's exit, whatever the
// destination (a private one too). Any HTTP response counts as success,
// matching the daemon's liveness probe.
// testExit is the router target of the test chain's last hop.
const testExit = "test/exit"

func requestThrough(ctx context.Context, r *router.Router, target string, timeout time.Duration) (*testResult, error) {
	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				host, port, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				p, _ := strconv.Atoi(port)
				return r.DialVia(ctx, router.User, testExit, router.Addr{Host: host, Port: uint16(p)})
			},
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
