package coreunit

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"kudzu/internal/netns"
	"kudzu/internal/router"
)

// A tunnel core (boot.tunnel: netns) only brings up a TUN device. Its unit
// creates a private network namespace and has the core run kudzu's hook
// (`kudzu _tunhook <socket>`) when the device is up; the hook hands the
// core's environment to the unit over a socket in the unit's dir, the unit
// moves the device into the namespace, and only then opens the ingress: a
// SOCKS5 server of kudzu's own whose sockets are made inside the namespace.
// The host's routes are never touched, and a dropped tunnel fails its flows
// rather than leak them.

// HookCommand is the hidden kudzu subcommand a tunnel core runs.
const HookCommand = "_tunhook"

// hookSocket is the hook's socket in the unit's dir.
const hookSocket = "hook.sock"

// fallbackDNS is asked through the tunnel when the server pushes no DNS.
var fallbackDNS = []string{"1.1.1.1", "8.8.8.8"}

// HookReply is the unit's answer to one hook call.
type HookReply struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

// tunnel is a tunnel unit's namespace, hook and ingress.
type tunnel struct {
	log      *slog.Logger
	ns       *netns.NS
	hook     net.Listener
	port     int
	password string

	mu      sync.Mutex
	adopted string // the device moved into the namespace
	ingress net.Listener
}

// startTunnel creates the namespace and listens for the hook in dir.
func startTunnel(ctx context.Context, log *slog.Logger, dir string, port int, password string) (*tunnel, error) {
	id := make([]byte, 5)
	rand.Read(id)
	ns, err := netns.New(ctx, netns.Name(hex.EncodeToString(id)))
	if err != nil {
		return nil, err
	}
	sock := filepath.Join(dir, hookSocket)
	ln, err := net.Listen("unix", sock)
	if err != nil {
		ns.Close()
		return nil, err
	}
	if err := os.Chmod(sock, 0o600); err != nil {
		ln.Close()
		ns.Close()
		return nil, err
	}
	t := &tunnel{log: log, ns: ns, hook: ln, port: port, password: password}
	go t.serveHook()
	return t, nil
}

// hookCommand is the command line the core runs as its hook, quoted for a
// shell (openconnect runs its script with sh -c; openvpn splits it alike).
func hookCommand(self, dir string) string {
	return shellQuote(self) + " " + HookCommand + " " + shellQuote(filepath.Join(dir, hookSocket))
}

func shellQuote(s string) string {
	if s != "" && strings.IndexFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("/._-+:=@", r))
	}) < 0 {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func (t *tunnel) serveHook() {
	for {
		c, err := t.hook.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			c.SetDeadline(time.Now().Add(30 * time.Second))
			var env map[string]string
			if err := json.NewDecoder(bufio.NewReader(c)).Decode(&env); err != nil {
				return
			}
			rep := HookReply{OK: true}
			if err := t.event(env); err != nil {
				t.log.Error("tunnel hook", "err", err)
				rep = HookReply{Error: err.Error()}
			}
			json.NewEncoder(c).Encode(rep)
		}()
	}
}

// event handles one hook call: the device coming up is adopted, the
// client's other events are acknowledged.
func (t *tunnel) event(env map[string]string) error {
	ev, err := parseHookEnv(env)
	if err != nil {
		return err
	}
	if ev.link == nil {
		t.log.Debug("tunnel event", "event", ev.name)
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.adopted != "" {
		// A client that reconnects keeps its device, now in the namespace.
		if ev.link.Dev == t.adopted {
			return nil
		}
		return fmt.Errorf("device %s is up but %s was adopted already", ev.link.Dev, t.adopted)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := t.ns.Adopt(ctx, *ev.link); err != nil {
		return err
	}
	t.adopted = ev.link.Dev
	dns := ev.dns
	if len(dns) == 0 {
		dns = fallbackDNS
	}
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(t.port)))
	if err != nil {
		return err
	}
	t.ingress = ln
	go router.ServeSOCKS5(ln, &router.NetBackend{
		DialContext: t.ns.DialContext,
		ListenUDP:   t.ns.ListenUDP,
		Resolver:    t.resolver(dns),
	}, user, t.password)
	t.log.Info("tunnel up", "device", ev.link.Dev, "netns", t.ns.Name(), "addrs", fmt.Sprint(ev.link.Addrs), "dns", strings.Join(dns, " "))
	return nil
}

// resolver asks the tunnel's DNS servers, in turn, from inside the
// namespace.
func (t *tunnel) resolver(servers []string) *net.Resolver {
	var mu sync.Mutex
	next := 0
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			mu.Lock()
			s := servers[next%len(servers)]
			next++
			mu.Unlock()
			return t.ns.DialContext(ctx, network, net.JoinHostPort(s, "53"))
		},
	}
}

func (t *tunnel) close() {
	t.hook.Close()
	t.mu.Lock()
	if t.ingress != nil {
		t.ingress.Close()
	}
	t.mu.Unlock()
	if err := t.ns.Close(); err != nil {
		t.log.Warn("remove network namespace", "netns", t.ns.Name(), "err", err)
	}
}

// hookEvent is a hook call: link is set when it reports the device up.
type hookEvent struct {
	name string
	link *netns.Link
	dns  []string
}

// parseHookEnv reads the environment of an openvpn up script
// (script_type=up) or an openconnect/vpnc script (reason=...).
func parseHookEnv(env map[string]string) (hookEvent, error) {
	switch {
	case env["script_type"] != "":
		ev := hookEvent{name: "openvpn " + env["script_type"]}
		if env["script_type"] != "up" {
			return ev, nil
		}
		l, err := openvpnLink(env)
		if err != nil {
			return ev, err
		}
		ev.link = l
		ev.dns = openvpnDNS(env)
		return ev, nil
	case env["reason"] != "":
		ev := hookEvent{name: env["reason"]}
		if env["reason"] != "connect" {
			return ev, nil
		}
		l, err := vpncLink(env)
		if err != nil {
			return ev, err
		}
		ev.link = l
		for _, k := range []string{"INTERNAL_IP4_DNS", "INTERNAL_IP6_DNS"} {
			for _, s := range strings.Fields(env[k]) {
				if _, err := netip.ParseAddr(s); err == nil {
					ev.dns = append(ev.dns, s)
				}
			}
		}
		return ev, nil
	}
	return hookEvent{}, errors.New("hook called with neither script_type (openvpn) nor reason (openconnect)")
}

func openvpnLink(env map[string]string) (*netns.Link, error) {
	l := &netns.Link{Dev: env["dev"]}
	if s := env["ifconfig_local"]; s != "" {
		ip, err := netip.ParseAddr(s)
		if err != nil || !ip.Is4() {
			return nil, fmt.Errorf("ifconfig_local %q", s)
		}
		bits := 32
		// topology subnet gives a netmask; net30/p2p a remote, for which
		// the address alone (and a route by device) does.
		if m := env["ifconfig_netmask"]; m != "" {
			if bits = maskBits(m); bits < 0 {
				return nil, fmt.Errorf("ifconfig_netmask %q", m)
			}
		}
		l.Addrs = append(l.Addrs, netip.PrefixFrom(ip, bits))
	}
	if s := env["ifconfig_ipv6_local"]; s != "" {
		ip, err := netip.ParseAddr(s)
		if err != nil || !ip.Is6() {
			return nil, fmt.Errorf("ifconfig_ipv6_local %q", s)
		}
		bits := 128
		if b := env["ifconfig_ipv6_netbits"]; b != "" {
			if bits, err = strconv.Atoi(b); err != nil || bits < 0 || bits > 128 {
				return nil, fmt.Errorf("ifconfig_ipv6_netbits %q", b)
			}
		}
		l.Addrs = append(l.Addrs, netip.PrefixFrom(ip, bits))
	}
	if s := env["tun_mtu"]; s != "" {
		l.MTU, _ = strconv.Atoi(s)
	}
	return l, l.Validate()
}

// openvpnDNS reads pushed DNS servers: "dhcp-option DNS x" foreign options
// and OpenVPN 2.6's dns_server_<n>_address_<m>.
func openvpnDNS(env map[string]string) []string {
	var keys []string
	for k := range env {
		if strings.HasPrefix(k, "foreign_option_") || strings.HasPrefix(k, "dns_server_") && strings.Contains(k, "_address_") {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	var out []string
	for _, k := range keys {
		v := env[k]
		if strings.HasPrefix(k, "foreign_option_") {
			f := strings.Fields(v)
			if len(f) != 3 || f[0] != "dhcp-option" || (f[1] != "DNS" && f[1] != "DNS6") {
				continue
			}
			v = f[2]
		}
		if _, err := netip.ParseAddr(v); err == nil {
			out = append(out, v)
		}
	}
	return out
}

func vpncLink(env map[string]string) (*netns.Link, error) {
	l := &netns.Link{Dev: env["TUNDEV"]}
	if s := env["INTERNAL_IP4_ADDRESS"]; s != "" {
		ip, err := netip.ParseAddr(s)
		if err != nil || !ip.Is4() {
			return nil, fmt.Errorf("INTERNAL_IP4_ADDRESS %q", s)
		}
		bits := 32
		if b := env["INTERNAL_IP4_NETMASKLEN"]; b != "" {
			if n, err := strconv.Atoi(b); err == nil && n >= 0 && n <= 32 {
				bits = n
			}
		} else if m := env["INTERNAL_IP4_NETMASK"]; m != "" {
			if n := maskBits(m); n >= 0 {
				bits = n
			}
		}
		l.Addrs = append(l.Addrs, netip.PrefixFrom(ip, bits))
	}
	// INTERNAL_IP6_NETMASK carries the address with its length.
	if s := env["INTERNAL_IP6_NETMASK"]; s != "" {
		p, err := netip.ParsePrefix(s)
		if err != nil || !p.Addr().Is6() {
			return nil, fmt.Errorf("INTERNAL_IP6_NETMASK %q", s)
		}
		l.Addrs = append(l.Addrs, p)
	} else if s := env["INTERNAL_IP6_ADDRESS"]; s != "" {
		ip, err := netip.ParseAddr(s)
		if err != nil || !ip.Is6() {
			return nil, fmt.Errorf("INTERNAL_IP6_ADDRESS %q", s)
		}
		l.Addrs = append(l.Addrs, netip.PrefixFrom(ip, 128))
	}
	if s := env["INTERNAL_IP4_MTU"]; s != "" {
		l.MTU, _ = strconv.Atoi(s)
	}
	return l, l.Validate()
}

// maskBits is a dotted netmask's length, or -1.
func maskBits(m string) int {
	ip, err := netip.ParseAddr(m)
	if err != nil || !ip.Is4() {
		return -1
	}
	ones, bits := net.IPMask(ip.AsSlice()).Size()
	if bits == 0 {
		return -1
	}
	return ones
}

// RunHook is `kudzu _tunhook <socket>`: it hands its environment to the
// unit listening on socket and returns the unit's verdict, which becomes
// its exit status (a failed adoption makes the core give up).
func RunHook(socket string) error {
	env := map[string]string{}
	for _, kv := range os.Environ() {
		if k, v, ok := strings.Cut(kv, "="); ok {
			env[k] = v
		}
	}
	c, err := net.DialTimeout("unix", socket, 5*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(30 * time.Second))
	if err := json.NewEncoder(c).Encode(env); err != nil {
		return err
	}
	var rep HookReply
	if err := json.NewDecoder(c).Decode(&rep); err != nil {
		return err
	}
	if !rep.OK {
		return errors.New(rep.Error)
	}
	return nil
}
