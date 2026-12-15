package link

import (
	"fmt"
	"strings"
)

// Outbound is a link as a typed outbound resource, in the vocabulary of the
// default cores' CoreConfigs (internal/cores/defaults): the outbound type a
// core must declare, its settings, and the security it dials with. A core
// that declares the same type takes the same settings.
type Outbound struct {
	Type     string
	Settings map[string]any
	// Security is "" (none), "tls" or "reality"; SecuritySettings are that
	// security type's settings.
	Security         string
	SecuritySettings map[string]any
}

// outboundTypes maps a link scheme to its outbound type.
var outboundTypes = map[string]string{
	"vless":       "vless",
	"vmess":       "vmess",
	"trojan":      "trojan",
	"ss":          "shadowsocks",
	"tt":          "tt",
	"openvpn":     "openvpn",
	"openconnect": "openconnect",
}

// Outbound converts l. Empty values are left out, so a core's schema defaults
// apply.
func (l *ProxyLink) Outbound() (*Outbound, error) {
	typ, ok := outboundTypes[l.Protocol]
	if !ok {
		return nil, fmt.Errorf("unsupported protocol %q", l.Protocol)
	}
	p := l.Params
	s := map[string]any{"address": l.Host, "port": l.Port}
	set := func(k string, v any) {
		switch v := v.(type) {
		case string:
			if v == "" {
				return
			}
		case []string:
			if len(v) == 0 {
				return
			}
			// Settings are JSON-shaped, as a schema validates them.
			out := make([]any, len(v))
			for i, x := range v {
				out[i] = x
			}
			s[k] = out
			return
		}
		s[k] = v
	}
	stream := func() {
		set("network", p.Network)
		set("path", p.Path)
		set("host", p.Host)
		set("mode", p.Mode)
	}
	switch typ {
	case "vless":
		set("id", l.User)
		set("flow", p.Flow)
		stream()
	case "vmess":
		set("id", l.User)
		s["alterId"] = p.Aid
		stream()
	case "trojan":
		set("password", l.User)
		stream()
	case "shadowsocks":
		set("method", p.Method)
		set("password", l.User)
	case "tt":
		tt := l.TT
		if tt == nil {
			return nil, fmt.Errorf("tt link without TrustTunnel parameters")
		}
		set("hostname", tt.Hostname)
		set("customSni", tt.CustomSNI)
		set("username", l.User)
		set("password", tt.Password)
		s["hasIPv6"] = tt.HasIPv6
		s["skipVerification"] = tt.SkipVerify
		set("certificate", tt.CertificatePEM)
		set("clientRandom", tt.ClientRandom)
		set("dnsUpstreams", tt.DNSUpstreams)
		set("upstreamProtocol", tt.UpstreamProtocol)
		s["antiDpi"] = tt.AntiDPI
	case "openvpn":
		ov := l.OpenVPN
		if ov == nil {
			return nil, fmt.Errorf("openvpn link without its profile")
		}
		set("proto", ov.Proto)
		set("profile", ov.Profile)
		set("username", l.User)
		set("password", ov.Password)
	case "openconnect":
		oc := l.OpenConnect
		if oc == nil {
			return nil, fmt.Errorf("openconnect link without its parameters")
		}
		set("hostname", oc.Hostname)
		set("path", oc.Path)
		set("protocol", oc.Protocol)
		set("group", oc.Group)
		set("serverCert", oc.ServerCert)
		set("username", l.User)
		set("password", oc.Password)
	}
	ob := &Outbound{Type: typ, Settings: s}

	// Shadowsocks, TrustTunnel and the VPNs carry their own encryption; the
	// others name a TLS layer in the link.
	if typ == "shadowsocks" || typ == "tt" || typ == "openvpn" || typ == "openconnect" {
		return ob, nil
	}
	sec := map[string]any{}
	put := func(k, v string) {
		if v != "" {
			sec[k] = v
		}
	}
	switch p.Security {
	case "tls":
		ob.Security = "tls"
		put("serverName", p.SNI)
		put("fingerprint", p.Fingerprint)
		if p.ALPN != "" {
			var alpn []any
			for _, a := range strings.Split(p.ALPN, ",") {
				alpn = append(alpn, a)
			}
			sec["alpn"] = alpn
		}
	case "reality":
		ob.Security = "reality"
		put("serverName", p.SNI)
		put("fingerprint", p.Fingerprint)
		put("publicKey", p.PublicKey)
		put("shortId", p.ShortID)
	}
	if ob.Security != "" {
		ob.SecuritySettings = sec
	}
	return ob, nil
}
