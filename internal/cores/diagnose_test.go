package cores

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kudzu/internal/config"
)

// Sample log lines of each default core and the signal each raises.
func TestLogSignals(t *testing.T) {
	c, err := Load(config.CoresConfig{})
	if err != nil {
		t.Fatal(err)
	}
	for core, lines := range map[string]map[string]string{
		"xray": {
			"2026/12/24 10:00:00 [Warning] [1] app/proxyman/outbound: failed to process outbound traffic > proxy/vless/outbound: failed to find an available destination > common/retry: [dial tcp 203.0.113.9:443: i/o timeout] > common/retry: all retry attempts failed": "timeout",
			"[Warning] [2] transport/internet/tcp: failed to dial to 203.0.113.9:443 > dial tcp 203.0.113.9:443: connect: connection refused":                                                                                                                               "refused",
			"[Warning] [3] proxy/vless/outbound: failed to decode response header > read tcp 10.0.0.2:51234->203.0.113.9:443: read: connection reset by peer":                                                                                                               "reset",
			"[Warning] [4] transport/internet/reality: REALITY: processed invalid connection":                                                                                                                                                                               "tls",
			"[Warning] [5] transport/internet: failed to lookup proxy.example > lookup proxy.example on 127.0.0.53:53: no such host":                                                                                                                                        "dns",
			"[Info] [6] proxy/socks: TCP Connect request to www.example.com:443":                                                                                                                                                                                            "",
		},
		"openvpn": {
			"2026-12-24 10:00:00 AUTH: Received control message: AUTH_FAILED":                                                        "auth",
			"2026-12-24 10:00:00 TLS Error: TLS key negotiation failed to occur within 60 seconds (check your network connectivity)": "timeout",
			"2026-12-24 10:00:00 RESOLVE: Cannot resolve host address: vpn.example:1194 (Name or service not known)":                 "dns",
			"2026-12-24 10:00:00 Initialization Sequence Completed":                                                                  "",
		},
		"openconnect": {
			"Login failed.": "auth",
			"SSL connection failure: The TLS connection was non-properly terminated.": "tls",
			"Failed to connect to host vpn.example: Connection refused":               "refused",
		},
		"trusttunnel": {
			"[WARN] endpoint: authentication failed (407)": "auth",
			"[WARN] connection to endpoint timed out":      "timeout",
		},
	} {
		e, ok := c.Entry(core)
		if !ok {
			t.Fatalf("no core %s", core)
		}
		for line, want := range lines {
			if got := e.LogSignal(line); got != want {
				t.Errorf("%s: %q raised %q, want %q", core, line, got, want)
			}
		}
	}
}

// Each core's links say how their server is reached.
func TestHandshake(t *testing.T) {
	c, err := Load(config.CoresConfig{})
	if err != nil {
		t.Fatal(err)
	}
	for raw, want := range map[string]string{
		"vless://00000000-0000-4000-8000-000000000000@vless.example:443?security=reality&sni=www.example.com&pbk=KEY&sid=ab&type=tcp#R": "www.example.com",
		"trojan://password@trojan.example:443?security=tls#T":                                                                           "trojan.example",
		"vless://00000000-0000-4000-8000-000000000000@203.0.113.9:443?security=none&type=tcp#Plain":                                     "",
		"vless://00000000-0000-4000-8000-000000000000@vless.example:443?security=tls&sni=a.example&type=kcp#K":                          "udp",
		"ss://YWVzLTI1Ni1nY206c2VjcmV0@ss.example:8388#S":                                                                               "",
		"openconnect://alice:secret@vpn.example/staff#O":                                                                                "vpn.example",
		"tt://?AAECAQp0dC5leGFtcGxlAg8yMDMuMC4xMTMuMTo0NDMFBWFsaWNlBgZzZWNyZXQ":                                                         "tt.example",
	} {
		links, err := c.ParseLink(raw)
		if err != nil || len(links) == 0 {
			t.Fatalf("%s: %v", raw, err)
		}
		p, err := c.Place(links[0].Outbound)
		if err != nil {
			t.Fatal(err)
		}
		sni, udp := p.Handshake()
		got := sni
		if udp {
			got = "udp"
		}
		if got != want {
			t.Errorf("%s: handshake %q, want %q", raw, got, want)
		}
	}
}

func TestDiagnoseValidation(t *testing.T) {
	base, err := os.ReadFile("defaults/openconnect.yaml")
	if err != nil {
		t.Fatal(err)
	}
	// Each edit breaks the manifest's diagnose section.
	for old, repl := range map[string]string{
		"signal: auth}":                                  "signal: bogus}",
		"{openconnect: [hostname]}":                      "{openconnect: [nope]}",
		"{match: 'Connection refused', signal: refused}": "{match: '(', signal: refused}",
	} {
		s := strings.Replace(string(base), old, repl, 1)
		if s == string(base) {
			t.Fatalf("%q is not in the manifest", old)
		}
		p := filepath.Join(t.TempDir(), "oc.yaml")
		os.WriteFile(p, []byte(s), 0o600)
		if _, err := Load(config.CoresConfig{Files: []string{p}}); err == nil || !strings.Contains(err.Error(), "diagnose") {
			t.Errorf("%q: %v", repl, err)
		}
	}
}
