// Package trusttunnel runs AdGuard's official trusttunnel_client as a supervised
// subprocess in SOCKS5-listener mode. xray-core has no TrustTunnel outbound, so
// kudzu points a plain xray socks outbound at the client's loopback listener.
package trusttunnel

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"kudzu/internal/link"
)

// RenderConfig produces the trusttunnel_client TOML config for a single tt link,
// exposing the tunnel as an unauthenticated SOCKS5 proxy on socksAddr (which
// must be loopback; the client refuses unauthenticated non-loopback listeners).
func RenderConfig(l *link.ProxyLink, socksAddr, logLevel string) ([]byte, error) {
	if l.Protocol != "tt" || l.TT == nil {
		return nil, fmt.Errorf("not a tt link: %s", l.Protocol)
	}
	tt := l.TT
	upstream := tt.UpstreamProtocol
	if upstream == "" {
		upstream = "http2"
	}

	var b strings.Builder
	kv := func(key, val string) { fmt.Fprintf(&b, "%s = %s\n", key, val) }
	str := func(key, val string) { kv(key, tomlString(val)) }
	boolean := func(key string, v bool) { kv(key, strconv.FormatBool(v)) }

	str("loglevel", clientLogLevel(logLevel))
	str("vpn_mode", "general")
	// Without the killswitch the client completes SOCKS requests directly
	// (bypassing the tunnel) while it reconnects; we'd rather fail and let the
	// daemon's probe trigger failover than leak traffic.
	boolean("killswitch_enabled", true)
	b.WriteString("\n[endpoint]\n")
	str("hostname", tt.Hostname)
	kv("addresses", tomlArray([]string{net.JoinHostPort(l.Host, strconv.Itoa(l.Port))}))
	if tt.CustomSNI != "" {
		str("custom_sni", tt.CustomSNI)
	}
	boolean("has_ipv6", tt.HasIPv6)
	str("username", l.User)
	str("password", tt.Password)
	str("client_random", tt.ClientRandom)
	boolean("skip_verification", tt.SkipVerify)
	str("certificate", tt.CertificatePEM)
	if len(tt.DNSUpstreams) > 0 {
		kv("dns_upstreams", tomlArray(tt.DNSUpstreams))
	}
	str("upstream_protocol", upstream)
	boolean("anti_dpi", tt.AntiDPI)
	b.WriteString("\n[listener.socks]\n")
	str("address", socksAddr)
	return []byte(b.String()), nil
}

// clientLogLevel maps kudzu's log level onto trusttunnel_client's
// (error, warn, info, debug, trace).
func clientLogLevel(level string) string {
	switch level {
	case "debug":
		return "debug"
	case "info":
		return "info"
	case "error":
		return "error"
	default:
		return "warn"
	}
}

func tomlArray(vals []string) string {
	quoted := make([]string, len(vals))
	for i, v := range vals {
		quoted[i] = tomlString(v)
	}
	return "[" + strings.Join(quoted, ", ") + "]"
}

// tomlString renders s as a TOML basic string, escaping per the TOML spec
// (which, unlike Go's strconv.Quote, has no \x escape).
func tomlString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 || r == 0x7f {
				fmt.Fprintf(&b, `\u%04X`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}
