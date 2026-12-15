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
	"time"
)

// relayUDPIdle ends a relay's UDP session after this long without traffic.
const relayUDPIdle = 2 * time.Minute

// relay is a loopback listener with a fixed destination: a chained hop's core
// dials it in place of its server, and every connection (or UDP datagram) is
// carried to the server through the previous hop's target.
type relay struct {
	r    *Router
	name string
	via  string
	dst  Addr
	ln   net.Listener
	pc   *net.UDPConn

	mu       sync.Mutex
	sessions map[netip.AddrPort]*relaySession
}

type relaySession struct {
	path interface {
		Send(Addr, []byte) error
		Close()
	}
	// closer ends the path and untracks the flow; idempotent.
	closer io.Closer
	last   time.Time
}

// Relay starts (or replaces) the relay name: a loopback TCP and UDP listener
// on one port whose traffic goes to dst through the target via. It returns
// the port. Replacing keeps nothing: callers rebuild the hop that dials it.
func (r *Router) Relay(name, via string, dst Addr) (uint16, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		ln.Close()
		return 0, fmt.Errorf("relay %s: udp on port %d: %w", name, port, err)
	}
	rl := &relay{r: r, name: name, via: via, dst: dst, ln: ln, pc: pc, sessions: map[netip.AddrPort]*relaySession{}}

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		rl.Close()
		return 0, net.ErrClosed
	}
	old := r.relays[name]
	r.relays[name] = rl
	r.mu.Unlock()
	if old != nil {
		old.Close()
	}
	go rl.serveTCP()
	go rl.serveUDP()
	return uint16(port), nil
}

// CloseRelay stops the relay name, if any.
func (r *Router) CloseRelay(name string) {
	r.mu.Lock()
	rl := r.relays[name]
	delete(r.relays, name)
	r.mu.Unlock()
	if rl != nil {
		rl.Close()
	}
}

func (rl *relay) Close() error {
	rl.ln.Close()
	rl.pc.Close()
	rl.mu.Lock()
	var all []*relaySession
	for k, s := range rl.sessions {
		all = append(all, s)
		delete(rl.sessions, k)
	}
	rl.mu.Unlock()
	for _, s := range all {
		s.closer.Close()
	}
	return nil
}

func (rl *relay) serveTCP() {
	for {
		c, err := rl.ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer recoverFlow("relay "+rl.name, c)
			ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
			up, err := rl.r.DialVia(ctx, Relay, rl.via, rl.dst)
			cancel()
			if err != nil {
				slog.Debug("relay dial failed", "relay", rl.name, "dst", rl.dst.String(), "err", err)
				c.Close()
				return
			}
			pipe(c, up)
		}()
	}
}

func (rl *relay) serveUDP() {
	go rl.reapUDP()
	buf := make([]byte, 65535)
	for {
		n, from, err := rl.pc.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		s, err := rl.session(from)
		if err != nil {
			slog.Debug("relay udp session failed", "relay", rl.name, "err", err)
			continue
		}
		if err := s.path.Send(rl.dst, buf[:n]); err != nil {
			rl.drop(from, s)
		}
	}
}

func (rl *relay) session(from netip.AddrPort) (*relaySession, error) {
	rl.mu.Lock()
	if s := rl.sessions[from]; s != nil {
		s.last = time.Now()
		rl.mu.Unlock()
		return s, nil
	}
	rl.mu.Unlock()
	tg, d, gen, err := rl.r.dialer(rl.via)
	if err != nil {
		return nil, err
	}
	s := &relaySession{last: time.Now()}
	path, err := d.ListenPacket(context.Background(), func(_ Addr, p []byte) {
		tg.down.Add(int64(len(p)))
		rl.pc.WriteToUDPAddrPort(p, from)
	}, func() { rl.drop(from, s) })
	if err != nil {
		return nil, err
	}
	s.path = countPath{path, tg}
	s.closer = onClose(func() error {
		rl.mu.Lock()
		if rl.sessions[from] == s {
			delete(rl.sessions, from)
		}
		rl.mu.Unlock()
		rl.r.untrack(tg, s.closer)
		path.Close()
		return nil
	})
	rl.mu.Lock()
	rl.sessions[from] = s
	rl.mu.Unlock()
	rl.r.track(tg, s.closer, gen)
	return s, nil
}

func (rl *relay) drop(_ netip.AddrPort, s *relaySession) {
	if s.closer != nil {
		s.closer.Close()
	}
}

func (rl *relay) reapUDP() {
	t := time.NewTicker(relayUDPIdle / 4)
	defer t.Stop()
	for range t.C {
		if errors.Is(rl.pc.SetDeadline(time.Time{}), net.ErrClosed) {
			return
		}
		var idle []netip.AddrPort
		rl.mu.Lock()
		for k, s := range rl.sessions {
			if time.Since(s.last) > relayUDPIdle {
				idle = append(idle, k)
			}
		}
		rl.mu.Unlock()
		for _, k := range idle {
			rl.mu.Lock()
			s := rl.sessions[k]
			rl.mu.Unlock()
			if s != nil {
				rl.drop(k, s)
			}
		}
	}
}

// countPath counts a relay session's uplink on its target.
type countPath struct {
	p interface {
		Send(Addr, []byte) error
		Close()
	}
	tg *target
}

func (c countPath) Send(dst Addr, p []byte) error {
	err := c.p.Send(dst, p)
	if err == nil {
		c.tg.up.Add(int64(len(p)))
	}
	return err
}

func (c countPath) Close() { c.p.Close() }
