package router

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"
)

// Addr is a flow's destination: an IP or a domain, and a port.
type Addr struct {
	Host string
	Port uint16
}

func (a Addr) String() string { return net.JoinHostPort(a.Host, strconv.Itoa(int(a.Port))) }

// Target is a core's ingress: a SOCKS5 server on loopback that takes one
// username/password.
type Target struct {
	Addr     netip.AddrPort
	User     string
	Password string
}

// PacketPath is a UDP association through a target.
type PacketPath interface {
	Send(dst Addr, p []byte) error
	Close()
}

// SOCKSReplyError is a core's ingress refusing a request: Code is the
// RFC 1928 reply (1 general failure, 3 network unreachable, 4 host
// unreachable, 5 connection refused, ...).
type SOCKSReplyError struct {
	Dst  Addr
	Code byte
}

func (e *SOCKSReplyError) Error() string { return fmt.Sprintf("socks: %s: reply %d", e.Dst, e.Code) }

// socksUserPass is the RFC 1929 username/password method.
const socksUserPass = 0x02

// dialer is the SOCKS5 client side of a target.
type dialer struct{ t Target }

func newDialer(t Target) (*dialer, error) {
	if !t.Addr.IsValid() {
		return nil, errors.New("target has no address")
	}
	if len(t.User) == 0 || len(t.User) > 255 || len(t.Password) > 255 {
		return nil, errors.New("target credential must be 1-255 bytes")
	}
	return &dialer{t: t}, nil
}

// handshake connects to the ingress, authenticates and sends cmd for dst. It
// returns the connection (reading through br) and the address the server
// bound.
func (d *dialer) handshake(ctx context.Context, cmd byte, dst Addr) (net.Conn, *bufio.Reader, Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	var nd net.Dialer
	c, err := nd.DialContext(ctx, "tcp", d.t.Addr.String())
	if err != nil {
		return nil, nil, Addr{}, err
	}
	stop := context.AfterFunc(ctx, func() { c.SetDeadline(time.Unix(1, 0)) })
	fail := func(err error) (net.Conn, *bufio.Reader, Addr, error) {
		stop()
		c.Close()
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return nil, nil, Addr{}, err
	}
	br := bufio.NewReader(c)
	// Greeting offering username/password only, then RFC 1929 auth and the
	// request, written at once: the server answers them in order.
	req := []byte{socksVersion, 1, socksUserPass, 1, byte(len(d.t.User))}
	req = append(req, d.t.User...)
	req = append(req, byte(len(d.t.Password)))
	req = append(req, d.t.Password...)
	req = appendSocksAddr(append(req, socksVersion, cmd, 0), dst)
	if _, err := c.Write(req); err != nil {
		return fail(err)
	}
	var b [2]byte
	if _, err := io.ReadFull(br, b[:]); err != nil {
		return fail(err)
	}
	if b[0] != socksVersion || b[1] != socksUserPass {
		return fail(errors.New("socks: ingress refused username/password auth"))
	}
	if _, err := io.ReadFull(br, b[:]); err != nil {
		return fail(err)
	}
	if b[1] != 0 {
		return fail(errors.New("socks: ingress refused the credential"))
	}
	var rep [3]byte
	if _, err := io.ReadFull(br, rep[:]); err != nil {
		return fail(err)
	}
	bound, err := readSocksAddr(br)
	if err != nil {
		return fail(err)
	}
	if rep[1] != socksSucceeded {
		return fail(&SOCKSReplyError{Dst: dst, Code: rep[1]})
	}
	if !stop() {
		return fail(ctx.Err())
	}
	return c, br, bound, nil
}

// DialTCP opens a TCP flow to dst through the target. A domain is passed on
// unresolved.
func (d *dialer) DialTCP(ctx context.Context, dst Addr) (net.Conn, error) {
	c, br, _, err := d.handshake(ctx, socksConnect, dst)
	if err != nil {
		return nil, err
	}
	return &bufConn{Conn: c, r: br}, nil
}

// ListenPacket opens a UDP association through the target. Datagrams back
// go to deliver; end runs once when the association ends without Close
// (the server closed its control connection).
func (d *dialer) ListenPacket(ctx context.Context, deliver func(src Addr, p []byte), end func()) (PacketPath, error) {
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, err
	}
	// 0.0.0.0:0: the client's UDP address is not known to the server in
	// advance (RFC 1928 lets it take the first datagram's).
	c, br, bound, err := d.handshake(ctx, socksAssociate, Addr{Host: "0.0.0.0"})
	if err != nil {
		pc.Close()
		return nil, err
	}
	relay, err := netip.ParseAddrPort(bound.String())
	if err != nil {
		pc.Close()
		c.Close()
		return nil, fmt.Errorf("socks: associate bound %s", bound)
	}
	if relay.Addr().IsUnspecified() {
		relay = netip.AddrPortFrom(d.t.Addr.Addr(), relay.Port())
	}
	p := &packetPath{pc: pc, ctrl: c, relay: relay}
	go func() {
		io.Copy(io.Discard, br)
		if !p.close() && end != nil {
			end()
		}
	}()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := pc.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			if from != relay {
				continue
			}
			src, payload, err := parseSocksUDP(buf[:n])
			if err != nil {
				continue
			}
			deliver(src, payload)
		}
	}()
	return p, nil
}

type packetPath struct {
	pc     *net.UDPConn
	ctrl   net.Conn
	relay  netip.AddrPort
	mu     sync.Mutex
	closed bool
}

func (p *packetPath) Send(dst Addr, b []byte) error {
	_, err := p.pc.WriteToUDPAddrPort(append(socksUDPHeader(dst), b...), p.relay)
	return err
}

func (p *packetPath) Close() { p.close() }

// close ends the association and reports whether it was already closed.
func (p *packetPath) close() bool {
	p.mu.Lock()
	was := p.closed
	p.closed = true
	p.mu.Unlock()
	if !was {
		p.ctrl.Close()
		p.pc.Close()
	}
	return was
}
