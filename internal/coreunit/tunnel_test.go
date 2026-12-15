package coreunit

import (
	"fmt"
	"log/slog"
	"net"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseHookEnv(t *testing.T) {
	for _, tc := range []struct {
		name string
		env  map[string]string
		want string // dev addrs mtu | dns, or "" for no link
		err  bool
	}{
		{"openvpn subnet", map[string]string{
			"script_type": "up", "dev": "tun3", "ifconfig_local": "10.8.0.6", "ifconfig_netmask": "255.255.255.0", "tun_mtu": "1500",
			"ifconfig_ipv6_local": "fd00::6", "ifconfig_ipv6_netbits": "64",
			"foreign_option_2": "dhcp-option DNS 10.8.0.1", "foreign_option_1": "dhcp-option DOMAIN corp", "dns_server_0_address_0": "10.8.0.2",
		}, "tun3 [10.8.0.6/24 fd00::6/64] 1500 | 10.8.0.2 10.8.0.1", false},
		{"openvpn net30", map[string]string{"script_type": "up", "dev": "tun0", "ifconfig_local": "10.8.0.6", "ifconfig_remote": "10.8.0.5"}, "tun0 [10.8.0.6/32] 0 | ", false},
		{"openvpn down", map[string]string{"script_type": "down", "dev": "tun0"}, "", false},
		{"openvpn no address", map[string]string{"script_type": "up", "dev": "tun0"}, "", true},
		{"openvpn bad dev", map[string]string{"script_type": "up", "dev": "-x", "ifconfig_local": "10.0.0.1"}, "", true},
		{"openconnect", map[string]string{
			"reason": "connect", "TUNDEV": "tun1", "INTERNAL_IP4_ADDRESS": "192.168.9.7", "INTERNAL_IP4_NETMASK": "255.255.255.255",
			"INTERNAL_IP6_NETMASK": "fd01::7/64", "INTERNAL_IP4_MTU": "1406", "INTERNAL_IP4_DNS": "192.168.9.1 bogus 192.168.9.2",
		}, "tun1 [192.168.9.7/32 fd01::7/64] 1406 | 192.168.9.1 192.168.9.2", false},
		{"openconnect pre-init", map[string]string{"reason": "pre-init"}, "", false},
		{"neither", map[string]string{"PATH": "/bin"}, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ev, err := parseHookEnv(tc.env)
			if (err != nil) != tc.err {
				t.Fatalf("err = %v", err)
			}
			if err != nil {
				return
			}
			got := ""
			if ev.link != nil {
				got = fmt.Sprintf("%s %v %d | %s", ev.link.Dev, ev.link.Addrs, ev.link.MTU, strings.Join(ev.dns, " "))
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestHookCommandQuotes(t *testing.T) {
	if got := hookCommand("/usr/bin/kudzu", "/run/kudzu/units/a"); got != "/usr/bin/kudzu _tunhook /run/kudzu/units/a/hook.sock" {
		t.Fatalf("plain: %s", got)
	}
	if got := hookCommand("/opt/my kudzu/kudzu", "/tmp/it's"); got != `'/opt/my kudzu/kudzu' _tunhook '/tmp/it'\''s/hook.sock'` {
		t.Fatalf("quoted: %s", got)
	}
}

// RunHook carries the environment to the unit and its verdict back.
func TestRunHook(t *testing.T) {
	sock := filepath.Join(t.TempDir(), hookSocket)
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	tn := &tunnel{log: slog.Default(), hook: ln}
	go tn.serveHook()
	defer ln.Close()

	t.Setenv("reason", "reconnect")
	if err := RunHook(sock); err != nil {
		t.Fatalf("an acknowledged event: %v", err)
	}
	t.Setenv("reason", "")
	if err := RunHook(sock); err == nil || !strings.Contains(err.Error(), "neither") {
		t.Fatalf("an unknown call must fail the hook: %v", err)
	}
}
