// Package link holds proxy links as kudzu passes them around. Parsing them
// is the core catalog's (a CoreConfig's links templates, internal/cores);
// this package keeps the link type, the URI split the templates read, and
// the decoders for formats a template cannot take apart (TrustTunnel's TLV
// deep links, OpenVPN profiles).
package link

import (
	"encoding/base64"
	"fmt"
	"strings"
)

type ProxyLink struct {
	// Protocol is the link's scheme, as the CoreConfig that parsed it names
	// it (an alias like oc:// keeps its canonical name).
	Protocol string
	User     string
	Host     string
	Port     int
	Name     string
	Outbound *Outbound
	// Fields are filter fields the link template set itself; the others
	// derive from the outbound (see Field).
	Fields map[string]string
	Raw    string // original URI, stored verbatim for cache round-trips
}

// Key identifies a link for deduplication: two links with the same protocol,
// endpoint and credentials are the same proxy.
func (l *ProxyLink) Key() string {
	return fmt.Sprintf("%s:%s:%d:%s", l.Protocol, l.Host, l.Port, l.User)
}

// Field is one of the transport filter fields (network, security, sni,
// alpn, flow, path): the link template's own value, else the outbound's
// settings (network, flow, path), its security type, or its security's
// serverName and alpn.
func (l *ProxyLink) Field(name string) string {
	if v, ok := l.Fields[name]; ok {
		return v
	}
	ob := l.Outbound
	if ob == nil {
		return ""
	}
	switch name {
	case "network", "flow", "path":
		s, _ := ob.Settings[name].(string)
		return s
	case "security":
		return ob.Security
	case "sni":
		s, _ := ob.SecuritySettings["serverName"].(string)
		return s
	case "alpn":
		var parts []string
		switch a := ob.SecuritySettings["alpn"].(type) {
		case []any:
			for _, x := range a {
				parts = append(parts, fmt.Sprint(x))
			}
		case []string:
			parts = a
		case string:
			return a
		}
		return strings.Join(parts, ",")
	}
	return ""
}

// Base64DecodeLoose decodes standard or URL-safe base64, padded or not.
func Base64DecodeLoose(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "-", "+")
	s = strings.ReplaceAll(s, "_", "/")
	if rem := len(s) % 4; rem != 0 {
		s += strings.Repeat("=", 4-rem)
	}
	return base64.StdEncoding.DecodeString(s)
}
