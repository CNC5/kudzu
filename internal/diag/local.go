package diag

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"kudzu/internal/netutil"
)

// localTimeout bounds Local as a whole.
const localTimeout = 2 * time.Second

// routeProbeIP is what the route is looked up for when the server's address
// is a name that may not be resolved (a route lookup sends nothing).
const routeProbeIP = "1.1.1.1"

// gatewayPorts are tried on the gateway: a home router answers on some, and
// an RST answers as well as a SYN-ACK.
var gatewayPorts = []string{"53", "80", "443"}

// Host is how Local reads the host; nil fields read the real one.
type Host struct {
	// IP runs `ip <args>` and returns its output.
	IP       func(ctx context.Context, args ...string) ([]byte, error)
	ReadFile func(name string) ([]byte, error)
	Exists   func(name string) bool
	Dial     func(ctx context.Context, network, addr string) (net.Conn, error)
	Lookup   func(ctx context.Context, host string) ([]string, error)
}

func (h Host) withDefaults() Host {
	if h.IP == nil {
		h.IP = netutil.IPOutput
	}
	if h.ReadFile == nil {
		h.ReadFile = os.ReadFile
	}
	if h.Exists == nil {
		h.Exists = func(name string) bool { _, err := os.Stat(name); return err == nil }
	}
	if h.Dial == nil {
		var d net.Dialer
		h.Dial = d.DialContext
	}
	if h.Lookup == nil {
		h.Lookup = net.DefaultResolver.LookupHost
	}
	return h
}

// Local reads the host's network towards server (an IP or a name; empty:
// the internet at large). Only active sends anything: the gateway check and
// resolving a name; otherwise it reads the kernel's state alone.
func Local(ctx context.Context, h Host, server string, active bool) LocalEvidence {
	h = h.withDefaults()
	ctx, cancel := context.WithTimeout(ctx, localTimeout)
	defer cancel()
	ev := LocalEvidence{Quality: -1}

	ip := server
	if _, err := netip.ParseAddr(server); err != nil {
		ip = routeProbeIP
		if active && server != "" {
			addrs, err := h.Lookup(ctx, server)
			ev.DNS = Classify(err)
			if err == nil && len(addrs) > 0 {
				ip = addrs[0]
			}
		}
	}

	out, err := h.IP(ctx, "-j", "route", "get", ip)
	if err != nil {
		var ee *exec.Error
		if errors.As(err, &ee) {
			// No ip(8) (a minimal container): the kernel's IPv4 tables
			// in /proc tell most of it.
			h.procLocal(ctx, &ev, ip, active)
			return ev
		}
		if ctx.Err() != nil {
			return ev
		}
		ev.Checked = true
		ev.NoRoute = noRoute(err.Error())
		return ev
	}
	var routes []struct {
		Gateway, Dev, Prefsrc, Type string
	}
	if json.Unmarshal(out, &routes) != nil || len(routes) == 0 {
		return ev
	}
	r := routes[0]
	ev.Checked = true
	switch r.Type {
	case "unreachable", "prohibit", "blackhole":
		ev.NoRoute = true
		return ev
	}
	ev.Iface, ev.Gateway, ev.Src = r.Dev, r.Gateway, r.Prefsrc
	h.readIface(&ev)

	if ev.Gateway != "" {
		if out, err := h.IP(ctx, "-j", "neigh", "show", ev.Gateway, "dev", ev.Iface); err == nil {
			var ns []struct{ State []string }
			if json.Unmarshal(out, &ns) == nil && len(ns) > 0 && len(ns[0].State) > 0 {
				ev.Neigh = ns[0].State[0]
			}
		}
		if active {
			ev.GatewayProbe, ev.GatewayRTT = h.probeGateway(ctx, ev.Gateway)
		}
	}
	return ev
}

// procLocal fills ev from /proc/net/route (the most specific IPv4 route
// towards ip, policy routing aside) and /proc/net/arp.
func (h Host) procLocal(ctx context.Context, ev *LocalEvidence, ip string, active bool) {
	a, err := netip.ParseAddr(ip)
	if err != nil || !a.Unmap().Is4() {
		return
	}
	if a.IsLoopback() {
		// The local table, which /proc/net/route leaves out.
		ev.Checked, ev.Iface, ev.Oper = true, "lo", "up"
		return
	}
	table, err := h.ReadFile("/proc/net/route")
	if err != nil {
		return
	}
	dev, gw, ok := procRoute(string(table), a.Unmap())
	ev.Checked = true
	if !ok {
		ev.NoRoute = true
		return
	}
	ev.Iface, ev.Gateway = dev, gw
	h.readIface(ev)
	if gw == "" {
		return
	}
	if arp, err := h.ReadFile("/proc/net/arp"); err == nil {
		ev.Neigh = procNeigh(string(arp), gw, dev)
	}
	if active {
		ev.GatewayProbe, ev.GatewayRTT = h.probeGateway(ctx, gw)
	}
}

// procRoute is the interface and gateway ("" on-link) of the longest
// prefix in a /proc/net/route table matching a.
func procRoute(table string, a netip.Addr) (dev, gw string, ok bool) {
	best := -1
	for _, line := range strings.Split(table, "\n")[1:] {
		f := strings.Fields(line)
		if len(f) < 8 {
			continue
		}
		dst, e1 := procIP(f[1])
		via, e2 := procIP(f[2])
		mask, e3 := procIP(f[7])
		flags, e4 := strconv.ParseUint(f[3], 16, 32)
		if e1 != nil || e2 != nil || e3 != nil || e4 != nil || flags&0x1 == 0 { // RTF_UP
			continue
		}
		bits := 0
		for _, b := range mask.As4() {
			for ; b&0x80 != 0; b <<= 1 {
				bits++
			}
		}
		p, err := dst.Prefix(bits)
		if err != nil || !p.Contains(a) || bits <= best {
			continue
		}
		best, dev, gw, ok = bits, f[0], "", true
		if flags&0x2 != 0 { // RTF_GATEWAY
			gw = via.String()
		}
	}
	return dev, gw, ok
}

// procIP reads /proc/net/route's little-endian hex IPv4 address.
func procIP(s string) (netip.Addr, error) {
	v, err := strconv.ParseUint(s, 16, 32)
	if err != nil {
		return netip.Addr{}, err
	}
	return netip.AddrFrom4([4]byte{byte(v), byte(v >> 8), byte(v >> 16), byte(v >> 24)}), nil
}

// procNeigh is gw's ARP state on dev from /proc/net/arp: COMPLETE,
// INCOMPLETE, or "" when it has no entry.
func procNeigh(table, gw, dev string) string {
	for _, line := range strings.Split(table, "\n")[1:] {
		f := strings.Fields(line)
		if len(f) < 6 || f[0] != gw || f[5] != dev {
			continue
		}
		if flags, err := strconv.ParseUint(strings.TrimPrefix(f[2], "0x"), 16, 32); err == nil && flags&0x2 != 0 { // ATF_COM
			return "COMPLETE"
		}
		return "INCOMPLETE"
	}
	return ""
}

func noRoute(msg string) bool {
	msg = strings.ToLower(msg)
	for _, s := range []string{"unreachable", "no route", "prohibit", "permission denied", "invalid argument"} {
		if strings.Contains(msg, s) {
			return true
		}
	}
	return false
}

// readIface fills in the interface's state from sysfs and /proc.
func (h Host) readIface(ev *LocalEvidence) {
	dir := "/sys/class/net/" + ev.Iface + "/"
	if b, err := h.ReadFile(dir + "operstate"); err == nil {
		ev.Oper = strings.TrimSpace(string(b))
	}
	// carrier cannot be read while the interface is down.
	if b, err := h.ReadFile(dir + "carrier"); err == nil {
		c := strings.TrimSpace(string(b)) == "1"
		ev.Carrier = &c
	}
	ev.Wireless = h.Exists(dir+"wireless") || h.Exists(dir+"phy80211")
	if ev.Wireless {
		if b, err := h.ReadFile("/proc/net/wireless"); err == nil {
			ev.Quality = wirelessQuality(string(b), ev.Iface)
		}
	}
}

// wirelessQuality is iface's link quality in /proc/net/wireless as a
// percentage of the usual 70, or -1.
func wirelessQuality(table, iface string) int {
	for _, line := range strings.Split(table, "\n") {
		name, rest, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok || name != iface {
			continue
		}
		f := strings.Fields(rest)
		if len(f) < 2 {
			return -1
		}
		q, err := strconv.ParseFloat(strings.TrimSuffix(f[1], "."), 64)
		if err != nil {
			return -1
		}
		return min(100, int(q*100/70))
	}
	return -1
}

// probeGateway connects to a few of the gateway's ports at once: anything
// that answers, even with an RST, proves it is alive.
func (h Host) probeGateway(ctx context.Context, gw string) (Outcome, time.Duration) {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	type res struct {
		o   Outcome
		rtt time.Duration
	}
	ch := make(chan res, len(gatewayPorts))
	var wg sync.WaitGroup
	for _, p := range gatewayPorts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			o, rtt := CheckTCP(ctx, h.Dial, net.JoinHostPort(gw, p))
			ch <- res{o, rtt}
		}()
	}
	wg.Wait()
	close(ch)
	best := Timeout
	var rtt time.Duration
	for r := range ch {
		switch {
		case r.o.Answered():
			if !best.Answered() || r.rtt < rtt {
				best, rtt = OK, r.rtt
			}
		case r.o == Unreachable && !best.Answered():
			// The kernel gave up resolving its link address.
			best = Unreachable
		}
	}
	return best, rtt
}
