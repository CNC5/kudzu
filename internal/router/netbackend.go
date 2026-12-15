package router

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
)

// NetBackend is a SOCKSBackend that dials the destinations itself, with
// whatever sockets its functions make (a network namespace's, say).
type NetBackend struct {
	// DialContext dials a TCP address (an IP and port).
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	// ListenUDP opens an unconnected UDP socket.
	ListenUDP func() (*net.UDPConn, error)
	// Resolver resolves domain destinations; nil uses the default one.
	Resolver *net.Resolver
}

// resolve turns dst into an address, resolving a domain with b's resolver
// (never by DialContext, whose sockets the resolver alone controls).
func (b *NetBackend) resolve(ctx context.Context, dst Addr) (netip.AddrPort, error) {
	if ip, err := netip.ParseAddr(dst.Host); err == nil {
		return netip.AddrPortFrom(ip.Unmap(), dst.Port), nil
	}
	res := b.Resolver
	if res == nil {
		res = net.DefaultResolver
	}
	ips, err := res.LookupNetIP(ctx, "ip", dst.Host)
	if err != nil {
		return netip.AddrPort{}, err
	}
	// IPv4 first: a tunnel is likelier to carry it.
	for _, ip := range ips {
		if ip.Unmap().Is4() {
			return netip.AddrPortFrom(ip.Unmap(), dst.Port), nil
		}
	}
	if len(ips) == 0 {
		return netip.AddrPort{}, errors.New("no address for " + dst.Host)
	}
	return netip.AddrPortFrom(ips[0], dst.Port), nil
}

func (b *NetBackend) Dial(ctx context.Context, dst Addr) (net.Conn, error) {
	ap, err := b.resolve(ctx, dst)
	if err != nil {
		return nil, err
	}
	return b.DialContext(ctx, "tcp", ap.String())
}

func (b *NetBackend) ListenPacket(ctx context.Context, deliver func(Addr, []byte)) PacketSender {
	s := &netSession{b: b, ctx: ctx}
	pc, err := b.ListenUDP()
	if err != nil {
		s.err = err
		return s
	}
	s.pc = pc
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := pc.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			deliver(Addr{Host: from.Addr().Unmap().String(), Port: from.Port()}, buf[:n])
		}
	}()
	return s
}

// netSession is a NetBackend UDP session; domains are resolved once each.
type netSession struct {
	b   *NetBackend
	ctx context.Context
	pc  *net.UDPConn
	err error

	mu    sync.Mutex
	names map[string]netip.AddrPort
}

func (s *netSession) Send(dst Addr, p []byte) error {
	if s.err != nil {
		return s.err
	}
	key := net.JoinHostPort(dst.Host, strconv.Itoa(int(dst.Port)))
	s.mu.Lock()
	ap, ok := s.names[key]
	s.mu.Unlock()
	if !ok {
		var err error
		if ap, err = s.b.resolve(s.ctx, dst); err != nil {
			return err
		}
		s.mu.Lock()
		if s.names == nil {
			s.names = map[string]netip.AddrPort{}
		}
		s.names[key] = ap
		s.mu.Unlock()
	}
	_, err := s.pc.WriteToUDPAddrPort(p, ap)
	return err
}

func (s *netSession) Close() {
	if s.pc != nil {
		s.pc.Close()
	}
}
