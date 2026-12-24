package diag

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"kudzu/internal/router"
)

var direct DialFunc = (&net.Dialer{}).DialContext

func serve(t *testing.T, handle func(net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go handle(c)
		}
	}()
	return ln.Addr().String()
}

// sniOf reads a ClientHello off c and returns the SNI it names.
func sniOf(c net.Conn) string {
	var sni string
	tls.Server(readOnly{c}, &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		sni = h.ServerName
		return nil, errors.New("seen")
	}}).Handshake()
	return sni
}

// readOnly lets tls.Server parse the hello without answering it.
type readOnly struct{ net.Conn }

func (readOnly) Write(p []byte) (int, error) { return len(p), nil }

// middlebox resets any ClientHello naming blocked and lets others through
// to a real TLS server (which answers with a handshake failure, as an
// unconfigured one does).
func middlebox(t *testing.T, blocked string) string {
	return serve(t, func(c net.Conn) {
		defer c.Close()
		if sniOf(c) == blocked {
			c.(*net.TCPConn).SetLinger(0)
			return
		}
		c.Write([]byte{21, 3, 3, 0, 2, 2, 40}) // alert: handshake failure
	})
}

func closedPort(t *testing.T) string {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

func TestCheckServerSNIFilter(t *testing.T) {
	addr := middlebox(t, "proxy.example")
	ev := CheckServer(context.Background(), ServerCheck{Addr: addr, Via: -1, Dial: direct, SNI: "proxy.example", Benign: "www.example.org"})
	if ev.TCP != OK || ev.TLSReal != Reset || ev.TLSBenign != Alert {
		t.Fatalf("%+v", ev)
	}
	if d := Analyze(Evidence{Server: &ev}); d.Cause != DPISNIFilter {
		t.Errorf("cause %s", d.Cause)
	}
}

func TestCheckOutcomes(t *testing.T) {
	ctx := context.Background()
	if o, _ := CheckTCP(ctx, direct, closedPort(t)); o != Refused {
		t.Errorf("closed port: %s", o)
	}
	hole := serve(t, func(c net.Conn) { io.Copy(io.Discard, c) })
	short, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel()
	if _, hs := CheckTLS(short, direct, hole, "x.example"); hs != Timeout {
		t.Errorf("black hole: %s", hs)
	}
	page := serve(t, func(c net.Conn) {
		bufio.NewReader(c).ReadByte()
		c.Write([]byte("HTTP/1.1 302 Found\r\nLocation: http://blocked.example/\r\n\r\n"))
		c.Close()
	})
	if _, hs := CheckTLS(ctx, direct, page, "x.example"); hs != Bogus {
		t.Errorf("block page: %s", hs)
	}
	hangup := serve(t, func(c net.Conn) { bufio.NewReader(c).ReadByte(); c.Close() })
	if _, hs := CheckTLS(ctx, direct, hangup, "x.example"); hs != EOF {
		t.Errorf("hang-up: %s", hs)
	}
}

func TestViaOutcome(t *testing.T) {
	for code, want := range map[byte]Outcome{4: Unreachable, 5: Refused, 6: Timeout, 1: SOCKS} {
		if got := viaOutcome(&router.SOCKSReplyError{Code: code}); got != want {
			t.Errorf("reply %d: %s", code, got)
		}
	}
	if Classify(router.ErrNoTarget) != NoTarget {
		t.Error("no target")
	}
}

func TestControl(t *testing.T) {
	up := middlebox(t, "")
	ev := Control(context.Background(), direct, []string{up, closedPort(t)}, "www.example.org")
	if ev.TCP[0] != OK || ev.TCP[1] != Refused || ev.TLS != Alert {
		t.Fatalf("%+v", ev)
	}
}

// fakeHost is a laptop on Wi-Fi.
func fakeHost(route, neigh string, gw DialFunc) Host {
	files := map[string]string{
		"/sys/class/net/wlan0/operstate": "up\n",
		"/sys/class/net/wlan0/carrier":   "1\n",
		"/proc/net/wireless":             "Inter-| sta-|   Quality\n face | tus | link level noise\n wlan0: 0000   49.  -61.  -256\n",
	}
	return Host{
		IP: func(_ context.Context, args ...string) ([]byte, error) {
			switch args[1] {
			case "route":
				if route == "" {
					return nil, errors.New("ip: RTNETLINK answers: Network is unreachable")
				}
				return []byte(route), nil
			case "neigh":
				return []byte(neigh), nil
			}
			return nil, errors.New("?")
		},
		ReadFile: func(n string) ([]byte, error) {
			if s, ok := files[n]; ok {
				return []byte(s), nil
			}
			return nil, errors.New("no")
		},
		Exists: func(n string) bool { return strings.HasSuffix(n, "/wireless") },
		Dial:   gw,
		Lookup: func(context.Context, string) ([]string, error) { return []string{"203.0.113.9"}, nil },
	}
}

const wifiRoute = `[{"dst":"203.0.113.9","gateway":"192.168.1.1","dev":"wlan0","prefsrc":"192.168.1.50","flags":[],"uid":0,"cache":[]}]`

func TestLocal(t *testing.T) {
	refused := func(context.Context, string, string) (net.Conn, error) { return nil, syscallErr("refused") }
	h := fakeHost(wifiRoute, `[{"dst":"192.168.1.1","lladdr":"aa:bb","state":["REACHABLE"]}]`, refused)
	ev := Local(context.Background(), h, "proxy.example", true)
	if !ev.Checked || ev.Iface != "wlan0" || ev.Gateway != "192.168.1.1" || !ev.Wireless || ev.Quality != 70 ||
		ev.Neigh != "REACHABLE" || ev.GatewayProbe != OK || ev.DNS != OK {
		t.Fatalf("%+v", ev)
	}

	unreach := func(context.Context, string, string) (net.Conn, error) { return nil, syscallErr("unreach") }
	h = fakeHost(wifiRoute, `[{"dst":"192.168.1.1","state":["FAILED"]}]`, unreach)
	ev = Local(context.Background(), h, "203.0.113.9", true)
	if d := Analyze(Evidence{Local: &ev}); d.Cause != GatewayUnreachable || d.Confidence != High {
		t.Errorf("router down: %s (%s) %+v", d.Cause, d.Confidence, ev)
	}

	// Passive: nothing dialled, nothing resolved.
	h = fakeHost(wifiRoute, `[]`, func(context.Context, string, string) (net.Conn, error) {
		t.Error("passive Local dialled")
		return nil, errors.New("no")
	})
	h.Lookup = func(context.Context, string) ([]string, error) { t.Error("passive Local resolved"); return nil, nil }
	if ev = Local(context.Background(), h, "proxy.example", false); ev.GatewayProbe != NotRun || ev.DNS != NotRun {
		t.Errorf("%+v", ev)
	}

	h = fakeHost("", "", nil)
	if ev = Local(context.Background(), h, "203.0.113.9", false); !ev.NoRoute {
		t.Errorf("%+v", ev)
	}
}

func syscallErr(kind string) error {
	if kind == "refused" {
		return &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}
	}
	return &net.OpError{Op: "dial", Err: syscall.EHOSTUNREACH}
}

// Without ip(8), the route and the gateway's ARP state come from /proc.
func TestLocalFromProc(t *testing.T) {
	files := map[string]string{
		"/proc/net/route": "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n" +
			"wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n" +
			"wlan0\t0001A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0\n" +
			"tun9\t0000000A\t00000000\t0001\t0\t0\t0\t000000FF\t0\t0\t0\n",
		"/proc/net/arp": "IP address       HW type     Flags       HW address            Mask     Device\n" +
			"192.168.1.1      0x1         0x0         00:00:00:00:00:00     *        wlan0\n",
		"/sys/class/net/wlan0/operstate": "up\n",
	}
	h := Host{
		IP: func(context.Context, ...string) ([]byte, error) {
			return nil, &exec.Error{Name: "ip", Err: exec.ErrNotFound}
		},
		ReadFile: func(n string) ([]byte, error) {
			if s, ok := files[n]; ok {
				return []byte(s), nil
			}
			return nil, os.ErrNotExist
		},
		Exists: func(string) bool { return false },
	}
	ev := Local(context.Background(), h, "203.0.113.9", false)
	if !ev.Checked || ev.Iface != "wlan0" || ev.Gateway != "192.168.1.1" || ev.Neigh != "INCOMPLETE" || ev.Oper != "up" {
		t.Fatalf("%+v", ev)
	}
	if d := Analyze(Evidence{Local: &ev}); d.Cause != GatewayUnreachable {
		t.Errorf("cause %s", d.Cause)
	}
	if ev = Local(context.Background(), h, "192.168.1.7", false); ev.Gateway != "" || ev.Iface != "wlan0" {
		t.Errorf("on-link: %+v", ev)
	}
	if ev = Local(context.Background(), h, "10.0.0.3", false); ev.Iface != "tun9" {
		t.Errorf("longest prefix: %+v", ev)
	}
	if ev = Local(context.Background(), h, "127.0.0.1", false); ev.NoRoute || ev.Iface != "lo" {
		t.Errorf("loopback: %+v", ev)
	}
	if ev = Local(context.Background(), h, "2001:db8::1", false); ev.Checked {
		t.Errorf("IPv6 from /proc: %+v", ev)
	}
}
