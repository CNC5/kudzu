// Package router is everything in front of kudzu's cores: the user-facing
// listeners (http, socks, tun) and the liveness probe hand every flow to the
// router, which sends a private destination direct and everything else to the
// listener's target (a chain's exit, or one of its hops) — that hop's core,
// dialled on its SOCKS5 ingress with a per-unit credential. Relays carry
// a chained hop's own connection to its server through the hop before it.
//
// The router owns the user-facing side, so it survives every core restart:
// failover is a Flip of a target, never a listener or a TUN device coming and
// going. It also counts every byte, which is all failover detection needs, for
// any core.
package router

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// dialTimeout bounds opening a flow through a target.
const dialTimeout = 10 * time.Second

// Class is who opened a flow.
type Class int

const (
	// User flows come from the http, socks and tun listeners.
	User Class = iota
	// Probe flows come from the liveness probe; they never count as user
	// activity.
	Probe
	// Relay flows carry a chained hop's connection to its server.
	Relay
	numClasses
)

// ErrNoTarget fails a flow while its target is unset: fail closed.
var ErrNoTarget = errors.New("no active proxy")

// Counters are cumulative byte counts since the router started. Up is towards
// the destination, Down back.
type Counters struct {
	// UserUp/UserDown are every byte through the user listeners, direct
	// ones included; ProbeUp/ProbeDown the probe's.
	UserUp, UserDown   int64
	ProbeUp, ProbeDown int64
	// Targets are the counts of each target, keyed by target name.
	Targets map[string]TargetCounters
}

// TargetCounters are one target's counts.
type TargetCounters struct {
	// Traffic is every byte through the target, whoever opened the flow.
	Traffic
	// User and Probe are the bytes of user and probe flows alone (relay
	// flows of the next hop make up the rest).
	User, Probe Traffic
	// OK counts user flows through the target that got a byte back; Dead
	// those that failed to open or closed having sent but never received
	// anything. A core answers a dead server by closing the flow, which the
	// byte counts alone (bytes to the core) cannot tell from a short request.
	OK, Dead int64
}

// Traffic is one direction pair of a target.
type Traffic struct{ Up, Down int64 }

// Router routes flows to targets.
type Router struct {
	drain time.Duration

	mu      sync.Mutex
	targets map[string]*target
	relays  map[string]*relay
	closers []io.Closer
	closed  bool

	userUp, userDown, probeUp, probeDown atomic.Int64
}

// target is one named destination for flows: a core's ingress, swapped
// by Flip. Flows opened under an older dialer are closed after the drain.
type target struct {
	name string
	d    *dialer
	gen  uint64
	// flows maps an open flow to the generation it was opened under.
	flows    map[io.Closer]uint64
	up, down atomic.Int64
	// cls counts each class's bytes apart (Relay's too, though unreported).
	cls      [numClasses]struct{ up, down atomic.Int64 }
	ok, dead atomic.Int64
	// recent are the last user flows that ended (guarded by Router.mu).
	recent flowRing
}

// flowRingSize is how many ended user flows a target remembers.
const flowRingSize = 32

// Flow is one user flow through a target, for fault diagnosis: ended, or
// (Open) as it stands.
type Flow struct {
	// End is when the flow closed (or failed to open); for an open flow,
	// when it was looked at.
	End  time.Time
	Open bool
	// Up and Down are its bytes each way.
	Up, Down int64
	// Dur is how long it was open; Idle how long it had carried no byte
	// either way when it closed.
	Dur, Idle time.Duration
	// Unanswered is the bytes sent after the last byte back: a flow that
	// froze waiting has some, one closed idle after its answer none.
	Unanswered int64
	// Failed is a flow that never opened; SOCKSCode the ingress's reply
	// when that was the reason (0 otherwise).
	Failed    bool
	SOCKSCode byte
}

type flowRing struct {
	buf  [flowRingSize]Flow
	next int
	n    int
}

func (r *flowRing) add(f Flow) {
	r.buf[r.next] = f
	r.next = (r.next + 1) % flowRingSize
	if r.n < flowRingSize {
		r.n++
	}
}

// list returns the flows oldest first.
func (r *flowRing) list() []Flow {
	out := make([]Flow, 0, r.n)
	for i := 0; i < r.n; i++ {
		out = append(out, r.buf[(r.next-r.n+i+flowRingSize)%flowRingSize])
	}
	return out
}

// New returns a router that drains a replaced target's flows for drain.
func New(drain time.Duration) *Router {
	return &Router{drain: drain, targets: map[string]*target{}, relays: map[string]*relay{}}
}

// Flip points the named target at t; nil unsets it (flows fail closed).
// Flows already open through the previous dialer keep running for the drain
// and are closed after it.
func (r *Router) Flip(name string, t *Target) error {
	var d *dialer
	if t != nil {
		var err error
		if d, err = newDialer(*t); err != nil {
			return err
		}
	}
	r.mu.Lock()
	tg := r.targetLocked(name)
	tg.d = d
	tg.gen++
	gen := tg.gen
	r.mu.Unlock()
	go func() {
		if r.drain > 0 {
			time.Sleep(r.drain)
		}
		r.mu.Lock()
		var stale []io.Closer
		for c, g := range tg.flows {
			if g < gen {
				stale = append(stale, c)
				delete(tg.flows, c)
			}
		}
		r.mu.Unlock()
		for _, c := range stale {
			c.Close()
		}
	}()
	return nil
}

func (r *Router) targetLocked(name string) *target {
	tg := r.targets[name]
	if tg == nil {
		tg = &target{name: name, flows: map[io.Closer]uint64{}}
		r.targets[name] = tg
	}
	return tg
}

// dialer returns the target's current dialer and generation.
func (r *Router) dialer(name string) (*target, *dialer, uint64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil, nil, 0, net.ErrClosed
	}
	tg := r.targetLocked(name)
	if tg.d == nil {
		return nil, nil, 0, fmt.Errorf("%s: %w", name, ErrNoTarget)
	}
	return tg, tg.d, tg.gen, nil
}

// Active reports whether the named target is set.
func (r *Router) Active(name string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	tg := r.targets[name]
	return tg != nil && tg.d != nil
}

func (r *Router) track(tg *target, c io.Closer, gen uint64) {
	r.mu.Lock()
	if tg.gen == gen && !r.closed {
		tg.flows[c] = gen
		r.mu.Unlock()
		return
	}
	r.mu.Unlock()
	// Flipped (or closed) while dialling: the flow belongs to a target that
	// is already draining or gone.
	if r.drain == 0 {
		c.Close()
	}
}

func (r *Router) untrack(tg *target, c io.Closer) {
	r.mu.Lock()
	delete(tg.flows, c)
	r.mu.Unlock()
}

// Counters returns the cumulative counts.
func (r *Router) Counters() Counters {
	c := Counters{
		UserUp: r.userUp.Load(), UserDown: r.userDown.Load(),
		ProbeUp: r.probeUp.Load(), ProbeDown: r.probeDown.Load(),
		Targets: map[string]TargetCounters{},
	}
	r.mu.Lock()
	for n, tg := range r.targets {
		c.Targets[n] = TargetCounters{
			Traffic: Traffic{Up: tg.up.Load(), Down: tg.down.Load()},
			User:    Traffic{Up: tg.cls[User].up.Load(), Down: tg.cls[User].down.Load()},
			Probe:   Traffic{Up: tg.cls[Probe].up.Load(), Down: tg.cls[Probe].down.Load()},
			OK:      tg.ok.Load(),
			Dead:    tg.dead.Load(),
		}
	}
	r.mu.Unlock()
	return c
}

// RecentFlows returns the last user flows through the named target that
// ended, oldest first.
func (r *Router) RecentFlows(name string) []Flow {
	r.mu.Lock()
	defer r.mu.Unlock()
	tg := r.targets[name]
	if tg == nil {
		return nil
	}
	return tg.recent.list()
}

// ActiveFlows returns the user flows open through the named target as they
// stand now.
func (r *Router) ActiveFlows(name string) []Flow {
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	tg := r.targets[name]
	if tg == nil {
		return nil
	}
	var out []Flow
	for c := range tg.flows {
		cc, ok := c.(*countConn)
		if !ok || !cc.user {
			continue
		}
		out = append(out, cc.flow(now, true))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Dur > out[j].Dur })
	return out
}

func (r *Router) recordFlow(tg *target, f Flow) {
	r.mu.Lock()
	tg.recent.add(f)
	r.mu.Unlock()
}

// classCounters returns the router-wide counters of cl (nil for Relay,
// which only targets count).
func (r *Router) classCounters(cl Class) (up, down *atomic.Int64) {
	switch cl {
	case Probe:
		return &r.probeUp, &r.probeDown
	case User:
		return &r.userUp, &r.userDown
	}
	return nil, nil
}

// counters lists the non-nil counters of a pair.
func counters(cs ...*atomic.Int64) []*atomic.Int64 {
	out := cs[:0:0]
	for _, c := range cs {
		if c != nil {
			out = append(out, c)
		}
	}
	return out
}

// Dial opens a TCP flow for cl to dst: direct for a private IP, else through
// the target via.
func (r *Router) Dial(ctx context.Context, cl Class, via string, dst Addr) (net.Conn, error) {
	if isPrivate(dst.Host) {
		up, down := r.classCounters(cl)
		var d net.Dialer
		c, err := d.DialContext(ctx, "tcp", dst.String())
		if err != nil {
			return nil, err
		}
		return &countConn{Conn: c, up: counters(up), down: counters(down)}, nil
	}
	return r.DialVia(ctx, cl, via, dst)
}

// DialVia opens a TCP flow for cl to dst through the named target, whatever
// dst is (relays and chain-prefix probes).
func (r *Router) DialVia(ctx context.Context, cl Class, name string, dst Addr) (net.Conn, error) {
	tg, d, gen, err := r.dialer(name)
	if err != nil {
		return nil, err
	}
	c, err := d.DialTCP(ctx, dst)
	if err != nil {
		if cl == User {
			tg.dead.Add(1)
			f := Flow{End: time.Now(), Failed: true}
			var re *SOCKSReplyError
			if errors.As(err, &re) {
				f.SOCKSCode = re.Code
			}
			r.recordFlow(tg, f)
		}
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	up, down := r.classCounters(cl)
	cc := &countConn{
		Conn: c,
		up:   counters(&tg.up, &tg.cls[cl].up, up),
		down: counters(&tg.down, &tg.cls[cl].down, down),
	}
	cc.opened = time.Now()
	if cl == User {
		cc.user = true
		cc.last.Store(cc.opened.UnixNano())
	}
	cc.onClose = func() {
		r.untrack(tg, cc)
		if cl != User {
			return
		}
		if cc.got.Load() {
			tg.ok.Add(1)
		} else if cc.sent.Load() {
			tg.dead.Add(1)
		}
		r.recordFlow(tg, cc.flow(time.Now(), false))
	}
	r.track(tg, cc, gen)
	return cc, nil
}

// Close stops every listener and relay and ends every flow.
func (r *Router) Close() {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	r.closed = true
	closers := r.closers
	var flows []io.Closer
	for _, tg := range r.targets {
		for c := range tg.flows {
			flows = append(flows, c)
		}
		tg.flows = map[io.Closer]uint64{}
	}
	for _, rl := range r.relays {
		closers = append(closers, rl)
	}
	r.relays = map[string]*relay{}
	r.mu.Unlock()
	for _, c := range closers {
		c.Close()
	}
	for _, c := range flows {
		c.Close()
	}
}

func (r *Router) addCloser(c io.Closer) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		c.Close()
		return net.ErrClosed
	}
	r.closers = append(r.closers, c)
	return nil
}

// privateRanges never leave through a proxy: they are the host's own and its
// LAN's (what xray's `private -> direct` rule covered).
var privateRanges = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fc00::/7"),
}

// isPrivate reports whether host is an IP in a private range. A domain is
// never private: like xray with domainStrategy AsIs, the router does not
// resolve names, so the exit resolves them.
func isPrivate(host string) bool {
	a, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	a = a.Unmap()
	for _, p := range privateRanges {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// countConn counts the bytes of one flow into every counter it is given.
type countConn struct {
	net.Conn
	up, down []*atomic.Int64
	// sent and got are whether any byte went each way; upN and downN how
	// many, unanswered how many went up since the last came down, and last
	// when the latest one did (unix ns; only kept when set non-zero at the
	// start).
	sent, got              atomic.Bool
	upN, downN, unanswered atomic.Int64
	last                   atomic.Int64
	// opened is when the flow opened; user whether a user opened it.
	opened  time.Time
	user    bool
	once    sync.Once
	onClose func()
}

func (c *countConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.got.Store(true)
		c.downN.Add(int64(n))
		c.unanswered.Store(0)
		c.touch()
	}
	for _, x := range c.down {
		x.Add(int64(n))
	}
	return n, err
}

func (c *countConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.sent.Store(true)
		c.upN.Add(int64(n))
		c.unanswered.Add(int64(n))
		c.touch()
	}
	for _, x := range c.up {
		x.Add(int64(n))
	}
	return n, err
}

// flow is the flow's state at now.
func (c *countConn) flow(now time.Time, open bool) Flow {
	return Flow{
		End: now, Open: open, Up: c.upN.Load(), Down: c.downN.Load(),
		Dur: now.Sub(c.opened), Idle: now.Sub(time.Unix(0, c.last.Load())),
		Unanswered: c.unanswered.Load(),
	}
}

// touch notes a byte's time, when the flow keeps it.
func (c *countConn) touch() {
	if c.last.Load() != 0 {
		c.last.Store(time.Now().UnixNano())
	}
}

func (c *countConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() {
		if c.onClose != nil {
			c.onClose()
		}
	})
	return err
}

// CloseWrite half-closes when the underlying connection can.
func (c *countConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// pipe copies a and b into each other until both directions end, half-closing
// as each finishes.
func pipe(a, b net.Conn) {
	var wg sync.WaitGroup
	cp := func(dst, src net.Conn) {
		defer wg.Done()
		io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		} else {
			dst.Close()
		}
	}
	wg.Add(2)
	go cp(a, b)
	go cp(b, a)
	wg.Wait()
	a.Close()
	b.Close()
}

func recoverFlow(what string, c io.Closer) {
	if v := recover(); v != nil {
		slog.Error("router: recovered panic", "flow", what, "panic", fmt.Sprint(v))
		if c != nil {
			c.Close()
		}
	}
}
