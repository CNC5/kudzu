package router

import (
	"bufio"
	"context"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"
)

const (
	socksVersion   = 0x05
	socksNoAuth    = 0x00
	socksConnect   = 0x01
	socksAssociate = 0x03

	socksIPv4   = 0x01
	socksDomain = 0x03
	socksIPv6   = 0x04

	socksSucceeded      = 0x00
	socksGeneralFailure = 0x01
	socksNotSupported   = 0x07
)

// ServeSOCKS accepts SOCKS5 clients (no authentication; CONNECT and UDP
// ASSOCIATE) on ln until the router closes, routing them through the target
// via.
func (r *Router) ServeSOCKS(ln net.Listener, via string) error {
	if err := r.addCloser(ln); err != nil {
		return err
	}
	go ServeSOCKS5(ln, routerBackend{r, via}, "", "")
	return nil
}

// SOCKSBackend is where a SOCKS5 server sends its clients' flows.
type SOCKSBackend interface {
	Dial(ctx context.Context, dst Addr) (net.Conn, error)
	// ListenPacket opens a UDP session; replies go to deliver.
	ListenPacket(ctx context.Context, deliver func(src Addr, p []byte)) PacketSender
}

// PacketSender is one UDP session of a SOCKSBackend.
type PacketSender interface {
	Send(dst Addr, p []byte) error
	Close()
}

// routerBackend sends a listener's flows through the router to target via.
type routerBackend struct {
	r   *Router
	via string
}

func (b routerBackend) Dial(ctx context.Context, dst Addr) (net.Conn, error) {
	return b.r.Dial(ctx, User, b.via, dst)
}

func (b routerBackend) ListenPacket(ctx context.Context, deliver func(Addr, []byte)) PacketSender {
	return b.r.ListenPacket(ctx, User, b.via, deliver)
}

// ServeSOCKS5 serves SOCKS5 (CONNECT and UDP ASSOCIATE) on ln until it is
// closed, handing every flow to b. With a user, clients must authenticate
// with it and password (RFC 1929); without, no authentication is offered.
func ServeSOCKS5(ln net.Listener, b SOCKSBackend, user, password string) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go socksConn(c, b, user, password)
	}
}

func socksConn(c net.Conn, b SOCKSBackend, user, password string) {
	defer recoverFlow("socks", c)
	c.SetDeadline(time.Now().Add(dialTimeout))
	br := bufio.NewReader(c)

	// Greeting: version, methods. Only one method is offered: username and
	// password when the server has a user, else none.
	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil || hdr[0] != socksVersion {
		c.Close()
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(br, methods); err != nil {
		c.Close()
		return
	}
	method := byte(socksNoAuth)
	if user != "" {
		method = socksUserPass
	}
	if !bytesContain(methods, method) {
		c.Write([]byte{socksVersion, 0xff})
		c.Close()
		return
	}
	c.Write([]byte{socksVersion, method})
	if user != "" && !socksAuthenticate(c, br, user, password) {
		c.Close()
		return
	}

	// Request: version, command, reserved, address.
	var req [3]byte
	if _, err := io.ReadFull(br, req[:]); err != nil || req[0] != socksVersion {
		c.Close()
		return
	}
	dst, err := readSocksAddr(br)
	if err != nil {
		c.Close()
		return
	}
	switch req[1] {
	case socksConnect:
		ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
		up, err := b.Dial(ctx, dst)
		cancel()
		if err != nil {
			slog.Debug("socks connect failed", "dst", dst.String(), "err", err)
			socksReply(c, socksGeneralFailure, netip.AddrPort{})
			c.Close()
			return
		}
		socksReply(c, socksSucceeded, netip.AddrPort{})
		c.SetDeadline(time.Time{})
		pipe(&bufConn{Conn: c, r: br}, up)
	case socksAssociate:
		socksUDPAssociate(c, b)
	default:
		socksReply(c, socksNotSupported, netip.AddrPort{})
		c.Close()
	}
}

// socksAuthenticate runs the RFC 1929 subnegotiation.
func socksAuthenticate(c net.Conn, br *bufio.Reader, user, password string) bool {
	var v [2]byte
	if _, err := io.ReadFull(br, v[:]); err != nil || v[0] != 0x01 {
		return false
	}
	u := make([]byte, v[1])
	if _, err := io.ReadFull(br, u); err != nil {
		return false
	}
	var pl [1]byte
	if _, err := io.ReadFull(br, pl[:]); err != nil {
		return false
	}
	p := make([]byte, pl[0])
	if _, err := io.ReadFull(br, p); err != nil {
		return false
	}
	okU := subtle.ConstantTimeCompare(u, []byte(user))
	okP := subtle.ConstantTimeCompare(p, []byte(password))
	if okU&okP != 1 {
		c.Write([]byte{0x01, 0x01})
		return false
	}
	c.Write([]byte{0x01, 0x00})
	return true
}

// socksUDPAssociate relays a UDP ASSOCIATE: a UDP socket on the control
// connection's local address carries the client's datagrams for as long as
// the control connection stays open.
func socksUDPAssociate(c net.Conn, b SOCKSBackend) {
	defer c.Close()
	local := c.LocalAddr().(*net.TCPAddr)
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: local.IP})
	if err != nil {
		socksReply(c, socksGeneralFailure, netip.AddrPort{})
		return
	}
	defer pc.Close()
	socksReply(c, socksSucceeded, pc.LocalAddr().(*net.UDPAddr).AddrPort())
	c.SetDeadline(time.Time{})

	// The client is whoever sends first from the control connection's host.
	clientIP := c.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
	var (
		mu     sync.Mutex
		client netip.AddrPort
	)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := b.ListenPacket(ctx, func(src Addr, p []byte) {
		mu.Lock()
		to := client
		mu.Unlock()
		if !to.IsValid() {
			return
		}
		pc.WriteToUDPAddrPort(append(socksUDPHeader(src), p...), to)
	})
	defer s.Close()

	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := pc.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			if from.Addr().Unmap() != clientIP {
				continue
			}
			mu.Lock()
			if !client.IsValid() {
				client = from
			}
			ok := client == from
			mu.Unlock()
			if !ok {
				continue
			}
			dst, payload, err := parseSocksUDP(buf[:n])
			if err != nil {
				continue
			}
			s.Send(dst, payload)
		}
	}()
	// The association lives as long as the control connection.
	io.Copy(io.Discard, c)
}

func readSocksAddr(r io.Reader) (Addr, error) {
	var t [1]byte
	if _, err := io.ReadFull(r, t[:]); err != nil {
		return Addr{}, err
	}
	var host string
	switch t[0] {
	case socksIPv4, socksIPv6:
		b := make([]byte, 4)
		if t[0] == socksIPv6 {
			b = make([]byte, 16)
		}
		if _, err := io.ReadFull(r, b); err != nil {
			return Addr{}, err
		}
		a, _ := netip.AddrFromSlice(b)
		host = a.Unmap().String()
	case socksDomain:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return Addr{}, err
		}
		b := make([]byte, l[0])
		if _, err := io.ReadFull(r, b); err != nil {
			return Addr{}, err
		}
		host = string(b)
	default:
		return Addr{}, fmt.Errorf("socks: address type %d", t[0])
	}
	var p [2]byte
	if _, err := io.ReadFull(r, p[:]); err != nil {
		return Addr{}, err
	}
	return Addr{Host: host, Port: binary.BigEndian.Uint16(p[:])}, nil
}

func appendSocksAddr(b []byte, a Addr) []byte {
	if ip, err := netip.ParseAddr(a.Host); err == nil {
		ip = ip.Unmap()
		if ip.Is4() {
			b = append(b, socksIPv4)
		} else {
			b = append(b, socksIPv6)
		}
		b = append(b, ip.AsSlice()...)
	} else {
		b = append(b, socksDomain, byte(len(a.Host)))
		b = append(b, a.Host...)
	}
	return binary.BigEndian.AppendUint16(b, a.Port)
}

func socksReply(c net.Conn, code byte, bound netip.AddrPort) {
	b := []byte{socksVersion, code, 0x00}
	a := Addr{Host: "0.0.0.0"}
	if bound.IsValid() {
		a = Addr{Host: bound.Addr().Unmap().String(), Port: bound.Port()}
	}
	c.Write(appendSocksAddr(b, a))
}

func socksUDPHeader(src Addr) []byte {
	return appendSocksAddr([]byte{0, 0, 0}, src)
}

func parseSocksUDP(b []byte) (Addr, []byte, error) {
	if len(b) < 4 || b[2] != 0 {
		return Addr{}, nil, errors.New("socks: fragmented or short datagram")
	}
	r := &sliceReader{b: b[3:]}
	a, err := readSocksAddr(r)
	if err != nil {
		return Addr{}, nil, err
	}
	return a, r.b, nil
}

type sliceReader struct{ b []byte }

func (s *sliceReader) Read(p []byte) (int, error) {
	if len(s.b) == 0 {
		return 0, io.EOF
	}
	n := copy(p, s.b)
	s.b = s.b[n:]
	return n, nil
}

func bytesContain(b []byte, x byte) bool {
	for _, v := range b {
		if v == x {
			return true
		}
	}
	return false
}

// bufConn reads what a bufio.Reader already buffered before the connection.
type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufConn) Read(p []byte) (int, error) { return c.r.Read(p) }

func (c *bufConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func splitAddr(hostport, defPort string) (Addr, error) {
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		host, port = hostport, defPort
	}
	host = trimBrackets(host)
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil || host == "" || p == 0 {
		return Addr{}, fmt.Errorf("bad address %q", hostport)
	}
	return Addr{Host: host, Port: uint16(p)}, nil
}

func trimBrackets(h string) string {
	if len(h) > 1 && h[0] == '[' && h[len(h)-1] == ']' {
		return h[1 : len(h)-1]
	}
	return h
}
