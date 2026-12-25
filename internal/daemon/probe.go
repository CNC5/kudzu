package daemon

import (
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"math"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptrace"
	"strconv"
	"sync"
	"time"

	"kudzu/internal/diag"
	"kudzu/internal/router"
)

// probeState is the last-probe snapshot published for the control socket.
type probeState struct {
	Dest   string
	OK     bool
	At     time.Time
	Streak int
	// Stage and Outcome are how far the last request got and how it ended.
	Stage   diag.Stage
	Outcome diag.Outcome
}

// probeRingSize is how many probe results a chain keeps for diagnosis and
// the history sampler.
const probeRingSize = 32

// probeRing is a chain's latest probe results (written by its probe, read
// by diagnosis and the sampler).
type probeRing struct {
	mu   sync.Mutex
	buf  [probeRingSize]diag.ProbeResult
	next int
	n    int
}

func (r *probeRing) add(p diag.ProbeResult) {
	r.mu.Lock()
	r.buf[r.next] = p
	r.next = (r.next + 1) % probeRingSize
	r.n = min(r.n+1, probeRingSize)
	r.mu.Unlock()
}

// since returns the results after t, oldest first.
func (r *probeRing) since(t time.Time) []diag.ProbeResult {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []diag.ProbeResult
	for i := 0; i < r.n; i++ {
		p := r.buf[(r.next-r.n+i+probeRingSize)%probeRingSize]
		if p.At.After(t) {
			out = append(out, p)
		}
	}
	return out
}

// startProbe runs a chain's liveness probe until the chain is removed.
func (d *Daemon) startProbe(ctx context.Context, cr *chainRun) {
	pctx, cancel := context.WithCancel(ctx)
	cr.stopProbe = cancel
	go d.livenessProbe(pctx, cr, func(onset time.Time) {
		d.triggerFailover(failReq{chain: cr.name, upTo: -1, trigger: "probe", onset: onset})
	})
}

// probeClient is an HTTP client whose connections dial through the router.
func probeClient(timeout time.Duration, dial func(context.Context, router.Addr) (net.Conn, error)) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				host, port, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				p, _ := strconv.Atoi(port)
				return dial(ctx, router.Addr{Host: host, Port: uint16(p)})
			},
		},
		// Don't chase redirects; the first response already proves the tunnel and
		// far side are reachable.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// probeDestinations is the default pool of high-traffic HTTPS homepages the probe
// rotates through. They are ubiquitous enough that a proxy exit connecting to them
// looks like ordinary browsing rather than a liveness beacon.
var probeDestinations = []string{
	"https://www.apple.com/",
	"https://www.cloudflare.com/",
	"https://www.microsoft.com/",
	"https://www.wikipedia.org/",
	"https://www.bing.com/",
	"https://cdn.jsdelivr.net/",
	"https://www.mozilla.org/",
	"https://www.amazon.com/",
}

// Probe body reads: most stop at a random point up to readBound, like a
// partial page load; one in deepReadEvery reads up to deepRead, past the
// 16-20 KB a volume cut-off lets through.
const (
	readBound     = 48 * 1024
	deepRead      = 128 * 1024
	deepReadEvery = 4
)

// probeReadBound is how much of a response body a probe reads (a variable
// for tests).
var probeReadBound = func() int64 {
	if rand.IntN(deepReadEvery) == 0 {
		return deepRead
	}
	return int64(rand.IntN(readBound))
}

// probeUserAgents is a small pool of realistic browser User-Agent strings, picked
// at random per request so the tunnelled requests don't share one signature.
var probeUserAgents = []string{
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
	"Mozilla/5.0 (X11; Linux x86_64; rv:126.0) Gecko/20100101 Firefox/126.0",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:125.0) Gecko/20100101 Firefox/125.0",
}

// livenessProbe actively verifies a chain is alive by driving synthetic
// browser-like traffic through it end to end. Timing mimics real web
// browsing (a two-timescale ON/OFF process) rather than a fixed beacon: short
// bursts of requests separated by long, heavy-tailed think-time gaps. It stays
// silent while genuine user traffic is flowing and triggers failover after
// FailureThreshold consecutive failed requests.
func (d *Daemon) livenessProbe(ctx context.Context, cr *chainRun, triggerFailover func(onset time.Time)) {
	pc := d.config().Probe
	// In-process through the router to the chain's exit, counted as probe
	// traffic so it never looks like user activity.
	client := probeClient(pc.Timeout, func(ctx context.Context, dst router.Addr) (net.Conn, error) {
		return d.rt.Dial(ctx, router.Probe, exitTarget(cr.name), dst)
	})
	publish := func(r diag.ProbeResult, streak int) {
		cr.probe.Store(&probeState{Dest: r.Dest, OK: r.OK, At: r.At, Streak: streak, Stage: r.Stage, Outcome: r.Outcome})
		cr.probes.add(r)
	}

	var (
		failStreak int
		// failSince is when the streak's first failed request went out.
		failSince time.Time
		prevGen   = cr.gen.Load()
	)

	sleep := func(dur time.Duration) bool {
		t := time.NewTimer(dur)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return false
		case <-t.C:
			return true
		}
	}

	for {
		// Re-read config each cycle so a hot-reload takes effect without a restart.
		pc = d.config().Probe

		// Honor a live disable, and a passive visibility profile, which
		// sends nothing at all.
		if !pc.IsEnabled() || !d.config().Diagnostics.Visibility.Probes() {
			if !sleep(30 * time.Second) {
				return
			}
			continue
		}

		// Slow inter-burst frequency: a heavy-tailed (log-normal) think-time
		// gap, cut short by a nudge (the local network came back).
		if !d.thinkOrNudge(ctx, cr, logNormalThink(pc.ThinkMedian, pc.ThinkMax)) {
			return
		}

		// Reset the failure streak when the chain changed under us so a fresh
		// link starts clean after a failover or reload.
		if g := cr.gen.Load(); g != prevGen {
			prevGen = g
			failStreak = 0
		}

		// Nothing to probe while a hop is down; the main loop is already
		// working on it.
		if !cr.routeUp(-1) {
			continue
		}

		// Traffic-awareness: skip the burst if real user traffic was seen recently.
		// The tunnel already looks like browsing, and probing would only add noise.
		if last := cr.lastActivity.Load(); last != 0 &&
			time.Since(time.Unix(0, last)) < pc.IdleGrace {
			continue
		}

		// Fast intra-page frequency: a small burst of requests. A burst mixes a
		// primary destination with a CDN-style one to mimic a page pulling
		// sub-resources.
		burst := pc.BurstMin
		if pc.BurstMax > pc.BurstMin {
			burst += rand.IntN(pc.BurstMax - pc.BurstMin + 1)
		}
		for i := 0; i < burst; i++ {
			if i > 0 && !sleep(expDuration(pc.IntraMean)) {
				return
			}

			r := d.doProbe(ctx, client, pickDestination(pc.Destinations), probeReadBound())
			if r.OK {
				failStreak = 0
				publish(r, 0)
				d.clearFault(cr, "probe")
				continue
			}

			if failStreak++; failStreak == 1 {
				failSince = r.At
			}
			publish(r, failStreak)
			if failStreak >= pc.FailureThreshold {
				slog.Warn("liveness probe failing, triggering failover",
					"chain", cr.name, "streak", failStreak, "dest", r.Dest, "stage", r.Stage, "outcome", r.Outcome)
				failStreak = 0
				triggerFailover(failSince)
				break // stop the burst; a restart is coming
			}
		}
	}
}

// doProbe issues a single GET through the proxy and reports whether an HTTP
// response came back and its body read on, how far the request got
// otherwise, and its timings. The status code is irrelevant: a response at
// all proves the tunnel and the far side are reachable. It reads a random
// bounded slice of the body (up to bound), so the tunnelled volume varies like a partial
// page load, and a body that stops short of it (a cut-off freezing the flow)
// fails the request.
func (d *Daemon) doProbe(ctx context.Context, client *http.Client, dest string, bound int64) diag.ProbeResult {
	res := diag.ProbeResult{Dest: dest, Stage: diag.StageDial}
	reqCtx, cancel := context.WithTimeout(ctx, client.Timeout)
	defer cancel()

	var getConn, tlsStart, tlsDone, wrote, first time.Time
	trace := &httptrace.ClientTrace{
		GetConn:              func(string) { getConn = time.Now() },
		TLSHandshakeStart:    func() { tlsStart = time.Now() },
		TLSHandshakeDone:     func(tls.ConnectionState, error) { tlsDone = time.Now() },
		WroteRequest:         func(httptrace.WroteRequestInfo) { wrote = time.Now() },
		GotFirstResponseByte: func() { first = time.Now() },
	}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(reqCtx, trace), http.MethodGet, dest, nil)
	if err != nil {
		res.At, res.Outcome = time.Now(), diag.Error
		return res
	}
	req.Header.Set("User-Agent", probeUserAgents[rand.IntN(len(probeUserAgents))])
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	// As a browser asks; set by hand, the transport leaves the body as
	// sent, so Body counts what crossed the tunnel.
	req.Header.Set("Accept-Encoding", "gzip, deflate, br, zstd")

	resp, err := client.Do(req)
	res.At = time.Now()
	if !getConn.IsZero() && !tlsStart.IsZero() {
		res.Connect = tlsStart.Sub(getConn)
	}
	if !tlsStart.IsZero() && !tlsDone.IsZero() {
		res.TLS = tlsDone.Sub(tlsStart)
	}
	if !wrote.IsZero() && !first.IsZero() {
		res.TTFB = first.Sub(wrote)
	}
	if err != nil {
		res.Outcome = diag.Classify(err)
		res.SOCKSCode = diag.SOCKSCode(err)
		switch {
		case res.Outcome == diag.SOCKS || res.Outcome == diag.NoTarget:
			res.Stage = diag.StageSOCKS
		case tlsStart.IsZero():
			res.Stage = diag.StageDial
		case tlsDone.IsZero():
			res.Stage = diag.StageTLS
		default:
			res.Stage = diag.StageHTTP
		}
		return res
	}
	defer resp.Body.Close()
	res.Body, err = io.CopyN(io.Discard, resp.Body, bound)
	res.At = time.Now()
	if err != nil && err != io.EOF {
		res.Stage, res.Outcome = diag.StageBody, diag.Classify(err)
		return res
	}
	res.OK, res.Stage, res.Outcome = true, diag.StageDone, diag.OK
	return res
}

// thinkOrNudge sleeps dur, or less when the chain's probe is nudged; it
// reports false when ctx ends.
func (d *Daemon) thinkOrNudge(ctx context.Context, cr *chainRun, dur time.Duration) bool {
	t := time.NewTimer(dur)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
	case <-cr.nudge:
	}
	return true
}

// pickDestination returns a random destination from the override list if set,
// otherwise from the built-in pool.
func pickDestination(override []string) string {
	pool := probeDestinations
	if len(override) > 0 {
		pool = override
	}
	return pool[rand.IntN(len(pool))]
}

// logNormalThink draws a heavy-tailed think-time gap with the given median,
// clamped to max. A log-normal (sigma=1) gives the long-tailed distribution
// characteristic of real user think time between page loads.
func logNormalThink(median, max time.Duration) time.Duration {
	const sigma = 1.0
	gap := time.Duration(float64(median) * math.Exp(sigma*rand.NormFloat64()))
	if gap < time.Second {
		gap = time.Second
	}
	if gap > max {
		gap = max
	}
	return gap
}

// expDuration draws an exponential delay with the given mean, used for the fast
// spacing between requests inside a burst.
func expDuration(mean time.Duration) time.Duration {
	return time.Duration(-float64(mean) * math.Log(1-rand.Float64()))
}
