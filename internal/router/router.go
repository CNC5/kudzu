// Package router is everything in front of kudzu's cores: the user-facing
// listeners (http, socks, tun) and the liveness probe hand every flow to the
// router, which sends a private destination direct and everything else to the
// active target — the exit hop's core, dialled on its SOCKS5 ingress with a
// per-unit credential. Relays carry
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
	"sync"
	"sync/atomic"
	"time"
)

// dialTimeout bounds opening a flow through a target.
const dialTimeout = 10 * time.Second

// Exit is the target user and probe flows go to.
const Exit = "exit"

// Class is who opened a flow.
type Class int

const (
	// User flows come from the http, socks and tun listeners.
	User Class = iota
	// Probe flows come from the liveness probe; they never count as user
	// activity.
	Probe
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
	// Targets are the bytes through each target (Exit, and every relay's
	// upstream), keyed by target name.
	Targets map[string]Traffic
	// ExitOK counts user flows through the exit that got a byte back;
	// ExitDead those that failed to open or closed having sent but never
	// received anything. A core answers a dead server by closing the flow,
	// which the byte counts alone (bytes to the core) cannot tell from a
	// short request.
	ExitOK, ExitDead int64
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
	exitOK, exitDead                     atomic.Int64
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
		ExitOK: r.exitOK.Load(), ExitDead: r.exitDead.Load(),
		Targets: map[string]Traffic{},
	}
	r.mu.Lock()
	for n, tg := range r.targets {
		c.Targets[n] = Traffic{Up: tg.up.Load(), Down: tg.down.Load()}
	}
	r.mu.Unlock()
	return c
}

func (r *Router) classCounters(cl Class) (up, down *atomic.Int64) {
	if cl == Probe {
		return &r.probeUp, &r.probeDown
	}
	return &r.userUp, &r.userDown
}

// Dial opens a TCP flow for cl to dst: direct for a private IP, else through
// the exit target.
func (r *Router) Dial(ctx context.Context, cl Class, dst Addr) (net.Conn, error) {
	up, down := r.classCounters(cl)
	if isPrivate(dst.Host) {
		var d net.Dialer
		c, err := d.DialContext(ctx, "tcp", dst.String())
		if err != nil {
			return nil, err
		}
		return &countConn{Conn: c, up: []*atomic.Int64{up}, down: []*atomic.Int64{down}}, nil
	}
	c, err := r.DialVia(ctx, Exit, dst)
	if err != nil {
		if cl == User && !errors.Is(err, ErrNoTarget) && !errors.Is(err, net.ErrClosed) {
			r.exitDead.Add(1)
		}
		return nil, err
	}
	cc := c.(*countConn)
	cc.up, cc.down = append(cc.up, up), append(cc.down, down)
	if cl == User {
		untrack := cc.onClose
		cc.onClose = func() {
			untrack()
			if cc.got.Load() {
				r.exitOK.Add(1)
			} else if cc.sent.Load() {
				r.exitDead.Add(1)
			}
		}
	}
	return cc, nil
}

// DialVia opens a TCP flow to dst through the named target, whatever dst is
// (relays and chain-prefix probes).
func (r *Router) DialVia(ctx context.Context, name string, dst Addr) (net.Conn, error) {
	tg, d, gen, err := r.dialer(name)
	if err != nil {
		return nil, err
	}
	c, err := d.DialTCP(ctx, dst)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	cc := &countConn{Conn: c, up: []*atomic.Int64{&tg.up}, down: []*atomic.Int64{&tg.down}}
	cc.onClose = func() { r.untrack(tg, cc) }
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
	// sent and got are whether any byte went each way.
	sent, got atomic.Bool
	once      sync.Once
	onClose   func()
}

func (c *countConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.got.Store(true)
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
	}
	for _, x := range c.up {
		x.Add(int64(n))
	}
	return n, err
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
