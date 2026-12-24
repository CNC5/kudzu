package router

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeIngress is a core's socks5 ingress (username/password auth,
// CONNECT and UDP ASSOCIATE) that records every destination it is asked for
// and connects to it directly.
type fakeIngress struct {
	ln   net.Listener
	mu   sync.Mutex
	dsts []string
}

func newFakeIngress(t *testing.T) *fakeIngress {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeIngress{ln: ln}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
	return f
}

func (f *fakeIngress) target() *Target {
	return &Target{Addr: f.ln.Addr().(*net.TCPAddr).AddrPort(), User: "u", Password: "p"}
}

func (f *fakeIngress) seen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.dsts...)
}

func (f *fakeIngress) serve(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	var hdr [2]byte
	io.ReadFull(br, hdr[:])
	io.ReadFull(br, make([]byte, hdr[1]))
	c.Write([]byte{5, 2})
	// RFC 1929: ver, ulen, user, plen, pass.
	var v [2]byte
	io.ReadFull(br, v[:])
	io.ReadFull(br, make([]byte, v[1]))
	io.ReadFull(br, v[:1])
	io.ReadFull(br, make([]byte, v[0]))
	c.Write([]byte{1, 0})
	var req [3]byte
	if _, err := io.ReadFull(br, req[:]); err != nil {
		return
	}
	dst, err := readSocksAddr(br)
	if err != nil {
		return
	}
	f.mu.Lock()
	f.dsts = append(f.dsts, dst.String())
	f.mu.Unlock()
	switch req[1] {
	case socksConnect:
		up, err := net.Dial("tcp", dst.String())
		if err != nil {
			socksReply(c, socksGeneralFailure, netip.AddrPort{})
			return
		}
		socksReply(c, socksSucceeded, netip.AddrPort{})
		pipe(&bufConn{Conn: c, r: br}, up)
	case socksAssociate:
		pc, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		defer pc.Close()
		socksReply(c, socksSucceeded, pc.LocalAddr().(*net.UDPAddr).AddrPort())
		out, _ := net.ListenUDP("udp", nil)
		defer out.Close()
		var client netip.AddrPort
		go func() {
			buf := make([]byte, 65535)
			for {
				n, from, err := out.ReadFromUDPAddrPort(buf)
				if err != nil {
					return
				}
				src := Addr{Host: from.Addr().Unmap().String(), Port: from.Port()}
				pc.WriteToUDPAddrPort(append(socksUDPHeader(src), buf[:n]...), client)
			}
		}()
		go func() {
			buf := make([]byte, 65535)
			for {
				n, from, err := pc.ReadFromUDPAddrPort(buf)
				if err != nil {
					return
				}
				client = from
				d, p, err := parseSocksUDP(buf[:n])
				if err != nil {
					continue
				}
				ua, _ := net.ResolveUDPAddr("udp", d.String())
				out.WriteToUDP(p, ua)
			}
		}()
		io.Copy(io.Discard, c)
	}
}

// echoServer echoes TCP and UDP on one loopback port.
func echoServer(t *testing.T) Addr {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close(); pc.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := pc.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			pc.WriteToUDPAddrPort(buf[:n], from)
		}
	}()
	return Addr{Host: "127.0.0.1", Port: uint16(port)}
}

func roundTrip(t *testing.T, c net.Conn, msg string) {
	t.Helper()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte(msg)); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != msg {
		t.Fatalf("echo = %q", got)
	}
}

func listen(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return ln
}

// A public destination goes through the exit; with no exit it fails closed.
// exit is the target the tests' flows go through.
const exit = "main/exit"

func TestDialRoutesThroughExit(t *testing.T) {
	r := New(0)
	defer r.Close()
	if _, err := r.Dial(context.Background(), User, exit, Addr{Host: "example.com", Port: 80}); err == nil {
		t.Fatal("dial without a target must fail closed")
	}
	f := newFakeIngress(t)
	if err := r.Flip(exit, f.target()); err != nil {
		t.Fatal(err)
	}
	echo := echoServer(t)
	// The fake ingress connects to whatever it is asked, so a domain that
	// resolves to loopback stands in for a public destination.
	c, err := r.Dial(context.Background(), User, exit, Addr{Host: "localhost", Port: echo.Port})
	if err != nil {
		t.Fatal(err)
	}
	roundTrip(t, c, "hello")
	c.Close()
	if got := f.seen(); len(got) != 1 || got[0] != net.JoinHostPort("localhost", itoa(echo.Port)) {
		t.Fatalf("ingress saw %v (domain must pass through unresolved)", got)
	}
	cn := r.Counters()
	if cn.UserUp != 5 || cn.UserDown != 5 || cn.Targets[exit].Up != 5 || cn.Targets[exit].Down != 5 {
		t.Fatalf("counters = %+v", cn)
	}
}

// Each listener's flows go to its own target, counted there by class.
func TestDialPerTarget(t *testing.T) {
	r := New(0)
	defer r.Close()
	a, b := newFakeIngress(t), newFakeIngress(t)
	r.Flip("a/exit", a.target())
	r.Flip("a/hop-0", b.target())
	echo := echoServer(t)
	dst := Addr{Host: "localhost", Port: echo.Port}
	for _, via := range []string{"a/exit", "a/hop-0"} {
		c, err := r.Dial(context.Background(), User, via, dst)
		if err != nil {
			t.Fatal(err)
		}
		roundTrip(t, c, "hi")
		c.Close()
	}
	p, err := r.Dial(context.Background(), Probe, "a/hop-0", dst)
	if err != nil {
		t.Fatal(err)
	}
	roundTrip(t, p, "probe")
	p.Close()
	if len(a.seen()) != 1 || len(b.seen()) != 2 {
		t.Fatalf("exit saw %v, hop-0 saw %v", a.seen(), b.seen())
	}
	cn := r.Counters()
	if h := cn.Targets["a/hop-0"]; h.OK != 1 || h.User.Up != 2 || h.Probe.Up != 5 || h.Up != 7 {
		t.Fatalf("hop-0 counters = %+v", h)
	}
	if e := cn.Targets["a/exit"]; e.User.Up != 2 || e.Probe.Up != 0 {
		t.Fatalf("exit counters = %+v", e)
	}
}

func TestPrivateGoesDirect(t *testing.T) {
	r := New(0)
	defer r.Close()
	f := newFakeIngress(t)
	r.Flip(exit, f.target())
	echo := echoServer(t)
	c, err := r.Dial(context.Background(), Probe, exit, echo)
	if err != nil {
		t.Fatal(err)
	}
	roundTrip(t, c, "x")
	c.Close()
	if len(f.seen()) != 0 {
		t.Fatalf("private destination went through the exit: %v", f.seen())
	}
	if cn := r.Counters(); cn.ProbeUp != 1 || cn.UserUp != 0 {
		t.Fatalf("counters = %+v", cn)
	}
}

// Flip sends new flows to the new target and closes the old ones after the
// drain.
func TestFlipDrains(t *testing.T) {
	r := New(100 * time.Millisecond)
	defer r.Close()
	a, b := newFakeIngress(t), newFakeIngress(t)
	r.Flip(exit, a.target())
	echo := echoServer(t)
	dst := Addr{Host: "localhost", Port: echo.Port}
	old, err := r.Dial(context.Background(), User, exit, dst)
	if err != nil {
		t.Fatal(err)
	}
	r.Flip(exit, b.target())
	roundTrip(t, old, "still") // within the drain
	c, err := r.Dial(context.Background(), User, exit, dst)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if len(a.seen()) != 1 || len(b.seen()) != 1 {
		t.Fatalf("a=%v b=%v", a.seen(), b.seen())
	}
	time.Sleep(300 * time.Millisecond)
	old.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := old.Read(make([]byte, 1)); err == nil {
		t.Fatal("old flow survived the drain")
	}
	roundTrip(t, c, "new")
}

func TestSOCKSConnectAndUDP(t *testing.T) {
	r := New(0)
	defer r.Close()
	f := newFakeIngress(t)
	r.Flip(exit, f.target())
	ln := listen(t)
	if err := r.ServeSOCKS(ln, exit); err != nil {
		t.Fatal(err)
	}
	echo := echoServer(t)

	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte{5, 1, 0})
	expect(t, c, []byte{5, 0})
	c.Write(appendSocksAddr([]byte{5, socksConnect, 0}, Addr{Host: "localhost", Port: echo.Port}))
	rep := make([]byte, 10)
	io.ReadFull(c, rep)
	if rep[1] != socksSucceeded {
		t.Fatalf("connect reply %v", rep)
	}
	roundTrip(t, c, "via socks")

	// UDP ASSOCIATE to a public-looking (domain) destination.
	u, _ := net.Dial("tcp", ln.Addr().String())
	defer u.Close()
	u.Write([]byte{5, 1, 0})
	expect(t, u, []byte{5, 0})
	u.Write(appendSocksAddr([]byte{5, socksAssociate, 0}, Addr{Host: "0.0.0.0"}))
	io.ReadFull(u, rep[:3])
	bound, err := readSocksAddr(u)
	if err != nil || rep[1] != socksSucceeded {
		t.Fatalf("associate: %v %v", rep[:3], err)
	}
	pc, _ := net.Dial("udp", bound.String())
	defer pc.Close()
	pc.Write(append(socksUDPHeader(Addr{Host: "localhost", Port: echo.Port}), "dgram"...))
	pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 1500)
	n, err := pc.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	_, payload, err := parseSocksUDP(buf[:n])
	if err != nil || string(payload) != "dgram" {
		t.Fatalf("udp reply %q %v", payload, err)
	}
}

func TestHTTPProxy(t *testing.T) {
	r := New(0)
	defer r.Close()
	f := newFakeIngress(t)
	r.Flip(exit, f.target())
	ln := listen(t)
	r.ServeHTTP(ln, exit)

	web := listen(t)
	defer web.Close()
	go http.Serve(web, http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.Header.Get("Proxy-Authorization") != "" || q.RequestURI != "/path" {
			w.WriteHeader(400)
			return
		}
		io.WriteString(w, "ok")
	}))
	port := web.Addr().(*net.TCPAddr).Port

	c, _ := net.Dial("tcp", ln.Addr().String())
	defer c.Close()
	io.WriteString(c, "GET http://localhost:"+itoa(uint16(port))+"/path HTTP/1.1\r\nHost: localhost\r\nProxy-Authorization: x\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(body) != "ok" {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}

	echo := echoServer(t)
	t2, _ := net.Dial("tcp", ln.Addr().String())
	defer t2.Close()
	io.WriteString(t2, "CONNECT localhost:"+itoa(echo.Port)+" HTTP/1.1\r\nHost: x\r\n\r\n")
	br := bufio.NewReader(t2)
	line, _ := br.ReadString('\n')
	br.ReadString('\n')
	if !strings.Contains(line, "200") {
		t.Fatalf("connect: %q", line)
	}
	roundTrip(t, &bufConn{Conn: t2, r: br}, "tunnel")
}

// A relay carries a chained hop's connection to its server through the
// previous hop's target, TCP and UDP.
func TestRelay(t *testing.T) {
	r := New(0)
	defer r.Close()
	f := newFakeIngress(t)
	r.Flip("hop-0", f.target())
	echo := echoServer(t)
	server := Addr{Host: "localhost", Port: echo.Port}
	port, err := r.Relay("hop-1", "hop-0", server)
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	roundTrip(t, c, "relayed")

	u, _ := net.Dial("udp", net.JoinHostPort("127.0.0.1", itoa(port)))
	defer u.Close()
	roundTrip(t, u, "relayed-udp")
	for _, d := range f.seen() {
		if !strings.HasPrefix(d, "localhost:") && !strings.HasPrefix(d, "0.0.0.0:") {
			t.Fatalf("relay asked the hop for %s", d)
		}
	}
	if tc := r.Counters().Targets["hop-0"]; tc.Up == 0 || tc.User.Up != 0 || tc.Probe.Up != 0 {
		t.Fatalf("relay traffic must count on its upstream target, as neither user nor probe: %+v", tc)
	}
	r.CloseRelay("hop-1")
	if _, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", itoa(port)), time.Second); err == nil {
		t.Fatal("relay still listening")
	}
}

func expect(t *testing.T, c net.Conn, want []byte) {
	t.Helper()
	got := make([]byte, len(want))
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(c, got); err != nil || string(got) != string(want) {
		t.Fatalf("got %v, %v; want %v", got, err, want)
	}
	c.SetReadDeadline(time.Time{})
}

func itoa(p uint16) string { return strconv.Itoa(int(p)) }

// A closed UDP session leaves nothing tracked on its target.
func TestSessionUntracks(t *testing.T) {
	r := New(0)
	defer r.Close()
	f := newFakeIngress(t)
	r.Flip(exit, f.target())
	echo := echoServer(t)
	got := make(chan string, 1)
	s := r.ListenPacket(context.Background(), User, exit, func(_ Addr, p []byte) { got <- string(p) })
	if err := s.Send(Addr{Host: "localhost", Port: echo.Port}, []byte("ping")); err != nil {
		t.Fatal(err)
	}
	select {
	case p := <-got:
		if p != "ping" {
			t.Fatalf("reply %q", p)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no reply")
	}
	s.Close()
	r.mu.Lock()
	n := len(r.targets[exit].flows)
	r.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d flows still tracked", n)
	}
}

// A user flow the core closes without a byte back is dead; one that got a
// reply is not.
func TestExitFlowOutcomes(t *testing.T) {
	r := New(0)
	defer r.Close()
	f := newFakeIngress(t)
	r.Flip(exit, f.target())
	echo := echoServer(t)
	c, err := r.Dial(context.Background(), User, exit, Addr{Host: "localhost", Port: echo.Port})
	if err != nil {
		t.Fatal(err)
	}
	roundTrip(t, c, "ok")
	c.Close()

	// A server that accepts and hangs up: the ingress connects, then EOF.
	ln := listen(t)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	defer ln.Close()
	d, err := r.Dial(context.Background(), User, exit, Addr{Host: "localhost", Port: uint16(ln.Addr().(*net.TCPAddr).Port)})
	if err != nil {
		t.Fatal(err)
	}
	d.Write([]byte("GET / HTTP/1.0\r\n\r\n"))
	d.SetReadDeadline(time.Now().Add(5 * time.Second))
	io.Copy(io.Discard, d)
	d.Close()

	// Probe flows never count.
	p, _ := r.Dial(context.Background(), Probe, exit, Addr{Host: "localhost", Port: echo.Port})
	p.Write([]byte("x"))
	p.Close()

	if cn := r.Counters(); cn.Targets[exit].OK != 1 || cn.Targets[exit].Dead != 1 {
		t.Fatalf("ok=%d dead=%d", cn.Targets[exit].OK, cn.Targets[exit].Dead)
	}
}

// A core that refuses the credential fails the flow instead of hanging.
func TestTargetRefusesCredential(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 512)
		c.Read(buf)
		c.Write([]byte{5, 2, 1, 1})
	}()
	r := New(0)
	defer r.Close()
	r.Flip(exit, &Target{Addr: ln.Addr().(*net.TCPAddr).AddrPort(), User: "u", Password: "bad"})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := r.Dial(ctx, User, exit, Addr{Host: "example.com", Port: 443}); err == nil || !strings.Contains(err.Error(), "credential") {
		t.Fatalf("dial: %v", err)
	}
}

// ServeSOCKS5 with a user is what the router's own targets dial: CONNECT and
// UDP ASSOCIATE pass its RFC 1929 check, a wrong password does not.
func TestServeSOCKS5Auth(t *testing.T) {
	ln := listen(t)
	defer ln.Close()
	var d net.Dialer
	b := &NetBackend{
		DialContext: d.DialContext,
		ListenUDP:   func() (*net.UDPConn, error) { return net.ListenUDP("udp", nil) },
	}
	go ServeSOCKS5(ln, b, "u", "p")
	r := New(0)
	defer r.Close()
	echo := echoServer(t)
	ap := ln.Addr().(*net.TCPAddr).AddrPort()

	r.Flip(exit, &Target{Addr: ap, User: "u", Password: "wrong"})
	if _, err := r.DialVia(context.Background(), User, exit, Addr{Host: "localhost", Port: echo.Port}); err == nil {
		t.Fatal("a wrong password must be refused")
	}

	r.Flip(exit, &Target{Addr: ap, User: "u", Password: "p"})
	c, err := r.DialVia(context.Background(), User, exit, Addr{Host: "localhost", Port: echo.Port})
	if err != nil {
		t.Fatal(err)
	}
	roundTrip(t, c, "authed")
	c.Close()

	got := make(chan string, 1)
	s := r.ListenPacket(context.Background(), User, exit, func(_ Addr, p []byte) { got <- string(p) })
	defer s.Close()
	if err := s.Send(Addr{Host: "localhost", Port: echo.Port}, []byte("dgram")); err != nil {
		t.Fatal(err)
	}
	select {
	case p := <-got:
		if p != "dgram" {
			t.Fatalf("udp reply %q", p)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no udp reply")
	}
}

// Ended user flows are remembered per target with their byte counts, and a
// refused request keeps the ingress's reply code.
func TestRecentFlows(t *testing.T) {
	r := New(0)
	defer r.Close()
	f := newFakeIngress(t)
	r.Flip(exit, f.target())
	echo := echoServer(t)
	c, err := r.Dial(context.Background(), User, exit, Addr{Host: "localhost", Port: echo.Port})
	if err != nil {
		t.Fatal(err)
	}
	roundTrip(t, c, "hello")
	c.Close()

	// The fake ingress answers a closed port with general failure.
	closed := listen(t)
	port := uint16(closed.Addr().(*net.TCPAddr).Port)
	closed.Close()
	_, err = r.Dial(context.Background(), User, exit, Addr{Host: "localhost", Port: port})
	var re *SOCKSReplyError
	if !errors.As(err, &re) || re.Code != socksGeneralFailure {
		t.Fatalf("err = %v", err)
	}

	// Probe flows are not remembered.
	p, _ := r.Dial(context.Background(), Probe, exit, Addr{Host: "localhost", Port: echo.Port})
	p.Close()

	fl := r.RecentFlows(exit)
	if len(fl) != 2 {
		t.Fatalf("flows = %+v", fl)
	}
	if fl[0].Failed || fl[0].Up != 5 || fl[0].Down != 5 || fl[0].Dur <= 0 {
		t.Errorf("first = %+v", fl[0])
	}
	if !fl[1].Failed || fl[1].SOCKSCode != socksGeneralFailure {
		t.Errorf("second = %+v", fl[1])
	}
	if r.RecentFlows("nope") != nil {
		t.Error("unknown target has flows")
	}
}

func TestFlowRingWraps(t *testing.T) {
	var r flowRing
	for i := 0; i < flowRingSize+5; i++ {
		r.add(Flow{Up: int64(i)})
	}
	l := r.list()
	if len(l) != flowRingSize || l[0].Up != 5 || l[len(l)-1].Up != flowRingSize+4 {
		t.Fatalf("ring = %d..%d (%d)", l[0].Up, l[len(l)-1].Up, len(l))
	}
}

// Open user flows show as they stand, and leave the list once closed.
func TestActiveFlows(t *testing.T) {
	r := New(0)
	defer r.Close()
	f := newFakeIngress(t)
	r.Flip(exit, f.target())
	echo := echoServer(t)
	c, err := r.Dial(context.Background(), User, exit, Addr{Host: "localhost", Port: echo.Port})
	if err != nil {
		t.Fatal(err)
	}
	roundTrip(t, c, "hello")
	c.Write([]byte("unanswered"))
	p, _ := r.Dial(context.Background(), Probe, exit, Addr{Host: "localhost", Port: echo.Port})
	defer p.Close()
	time.Sleep(50 * time.Millisecond)

	fl := r.ActiveFlows(exit)
	if len(fl) != 1 || !fl[0].Open || fl[0].Up != 15 || fl[0].Down < 5 || fl[0].Idle <= 0 || fl[0].Dur < fl[0].Idle {
		t.Fatalf("active = %+v", fl)
	}
	c.Close()
	if fl = r.ActiveFlows(exit); len(fl) != 0 {
		t.Fatalf("closed flow still active: %+v", fl)
	}
	if rec := r.RecentFlows(exit); len(rec) != 1 || rec[0].Open {
		t.Fatalf("recent = %+v", rec)
	}
}
