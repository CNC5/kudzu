package daemon

import (
	"context"
	"io"
	"log/slog"
	"math"
	"math/rand/v2"
	"net"
	"net/http"
	"strconv"
	"time"

	"kudzu/internal/router"
)

// probeState is the last-probe snapshot published for the control socket.
type probeState struct {
	Dest   string
	OK     bool
	At     time.Time
	Streak int
}

// startProbe runs a chain's liveness probe until the chain is removed.
func (d *Daemon) startProbe(ctx context.Context, cr *chainRun) {
	pctx, cancel := context.WithCancel(ctx)
	cr.stopProbe = cancel
	go d.livenessProbe(pctx, cr, func() { d.triggerFailover(failReq{chain: cr.name, upTo: -1}) })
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
func (d *Daemon) livenessProbe(ctx context.Context, cr *chainRun, triggerFailover func()) {
	pc := d.config().Probe
	// In-process through the router to the chain's exit, counted as probe
	// traffic so it never looks like user activity.
	client := probeClient(pc.Timeout, func(ctx context.Context, dst router.Addr) (net.Conn, error) {
		return d.rt.Dial(ctx, router.Probe, exitTarget(cr.name), dst)
	})
	publish := func(dest string, ok bool, at time.Time, streak int) {
		cr.probe.Store(&probeState{Dest: dest, OK: ok, At: at, Streak: streak})
	}

	var (
		failStreak int
		prevGen    = cr.gen.Load()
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

		// Honor a live disable.
		if !pc.IsEnabled() {
			if !sleep(30 * time.Second) {
				return
			}
			continue
		}

		// Slow inter-burst frequency: a heavy-tailed (log-normal) think-time gap.
		if !sleep(logNormalThink(pc.ThinkMedian, pc.ThinkMax)) {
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

			dest := pickDestination(pc.Destinations)
			ok := d.doProbe(ctx, client, dest)

			now := time.Now()
			if ok {
				failStreak = 0
				publish(dest, true, now, 0)
				continue
			}

			failStreak++
			publish(dest, false, now, failStreak)
			if failStreak >= pc.FailureThreshold {
				slog.Warn("liveness probe failing, triggering failover",
					"chain", cr.name, "streak", failStreak, "dest", dest)
				failStreak = 0
				triggerFailover()
				break // stop the burst; a restart is coming
			}
		}
	}
}

// doProbe issues a single GET through the proxy and reports whether any HTTP
// response came back. The status code is irrelevant: a response at all proves the
// tunnel and the far side are reachable. On success it reads a random bounded slice
// of the body so the tunnelled volume varies like a partial page load.
func (d *Daemon) doProbe(ctx context.Context, client *http.Client, dest string) bool {
	reqCtx, cancel := context.WithTimeout(ctx, client.Timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, dest, nil)
	if err != nil {
		return false
	}
	req.Header.Set("User-Agent", probeUserAgents[rand.IntN(len(probeUserAgents))])
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")

	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	// Read a random bounded amount to vary tunnel volume, then discard.
	_, _ = io.CopyN(io.Discard, resp.Body, int64(rand.IntN(48*1024)))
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
