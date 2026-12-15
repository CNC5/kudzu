package router

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
)

// Session is one UDP session for a listener: datagrams to a private IP go
// direct from kudzu, the rest through the listener's target. Both paths open
// on first use.
type Session struct {
	r       *Router
	cl      Class
	via     string
	ctx     context.Context
	deliver func(src Addr, p []byte)

	mu         sync.Mutex
	closed     bool
	exit       PacketPath
	exitTg     *target
	exitCloser io.Closer
	direct     *net.UDPConn
}

// ListenPacket opens a UDP session for cl through the target via. Replies go
// to deliver with the address they came from.
func (r *Router) ListenPacket(ctx context.Context, cl Class, via string, deliver func(src Addr, p []byte)) *Session {
	return &Session{r: r, cl: cl, via: via, ctx: ctx, deliver: deliver}
}

// Send sends p to dst.
func (s *Session) Send(dst Addr, p []byte) error {
	up, down := s.r.classCounters(s.cl)
	if isPrivate(dst.Host) {
		c, err := s.directConn(down)
		if err != nil {
			return err
		}
		ua, err := net.ResolveUDPAddr("udp", dst.String())
		if err != nil {
			return err
		}
		n, err := c.WriteToUDP(p, ua)
		if up != nil {
			up.Add(int64(n))
		}
		return err
	}
	path, tg, err := s.exitPath(down)
	if err != nil {
		return err
	}
	if err := path.Send(dst, p); err != nil {
		return err
	}
	if up != nil {
		up.Add(int64(len(p)))
	}
	tg.up.Add(int64(len(p)))
	tg.cls[s.cl].up.Add(int64(len(p)))
	return nil
}

func (s *Session) exitPath(down *atomic.Int64) (PacketPath, *target, error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, nil, net.ErrClosed
	}
	if s.exit != nil {
		defer s.mu.Unlock()
		return s.exit, s.exitTg, nil
	}
	tg, d, gen, err := s.r.dialer(s.via)
	if err != nil {
		s.mu.Unlock()
		return nil, nil, err
	}
	var fc io.Closer
	path, err := d.ListenPacket(s.ctx, func(src Addr, p []byte) {
		if down != nil {
			down.Add(int64(len(p)))
		}
		tg.down.Add(int64(len(p)))
		tg.cls[s.cl].down.Add(int64(len(p)))
		s.deliver(src, p)
	}, func() {
		// The emitter ended the session: drop it so the next datagram opens
		// a fresh one (through whatever the target is by then).
		if fc != nil {
			fc.Close()
		}
	})
	if err != nil {
		s.mu.Unlock()
		return nil, nil, err
	}
	fc = onClose(func() error {
		s.mu.Lock()
		if s.exit == path {
			s.exit, s.exitCloser = nil, nil
		}
		s.mu.Unlock()
		s.r.untrack(tg, fc)
		path.Close()
		return nil
	})
	s.exit, s.exitTg, s.exitCloser = path, tg, fc
	s.mu.Unlock()
	// Outside s.mu: track closes the flow itself when a Flip raced the dial.
	s.r.track(tg, fc, gen)
	return path, tg, nil
}

func (s *Session) directConn(down *atomic.Int64) (*net.UDPConn, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, net.ErrClosed
	}
	if s.direct != nil {
		return s.direct, nil
	}
	c, err := net.ListenUDP("udp", nil)
	if err != nil {
		return nil, err
	}
	s.direct = c
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if down != nil {
				down.Add(int64(n))
			}
			ap := from.AddrPort()
			s.deliver(Addr{Host: ap.Addr().Unmap().String(), Port: ap.Port()}, buf[:n])
		}
	}()
	return c, nil
}

// Close ends the session.
func (s *Session) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	exit, direct := s.exitCloser, s.direct
	s.mu.Unlock()
	if exit != nil {
		exit.Close()
	}
	if direct != nil {
		direct.Close()
	}
}

// closerFunc is a flow closer that runs f once; a pointer, so it can key a
// flow set.
type closerFunc struct {
	once sync.Once
	f    func() error
}

func (c *closerFunc) Close() error {
	var err error
	c.once.Do(func() { err = c.f() })
	return err
}

func onClose(f func() error) io.Closer { return &closerFunc{f: f} }
