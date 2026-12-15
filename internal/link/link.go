package link

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/url"
	"reflect"
	"strconv"
	"strings"
)

type ProxyLink struct {
	Protocol string
	User     string
	Host     string
	Port     int
	Name     string
	Params   LinkParams
	TT       *TrustTunnelParams // tt:// only
	// OpenVPN and OpenConnect are set for openvpn:// and openconnect:// links.
	OpenVPN     *OpenVPNParams
	OpenConnect *OpenConnectParams
	Raw         string // original URI, stored verbatim for cache round-trips
}

// Key identifies a link for deduplication: two links with the same protocol,
// endpoint and credentials are the same proxy.
func (l *ProxyLink) Key() string {
	return fmt.Sprintf("%s:%s:%d:%s", l.Protocol, l.Host, l.Port, l.User)
}

type LinkParams struct {
	Security    string `url:"security,omitempty"`
	SNI         string `url:"sni,omitempty"`
	Fingerprint string `url:"fp,omitempty"`
	ALPN        string `url:"alpn,omitempty"`
	Network     string `url:"type,omitempty"`
	Path        string `url:"path,omitempty"`
	Host        string `url:"host,omitempty"`
	Flow        string `url:"flow,omitempty"`
	PublicKey   string `url:"pbk,omitempty"`
	ShortID     string `url:"sid,omitempty"`
	Mode        string `url:"mode,omitempty"` // xhttp: stream-one, packet-up, etc.
	// vmess only (populated from JSON body)
	Aid    int
	Method string // ss cipher
}

// vmessJSON is the base64-encoded JSON body of vmess:// links.
type vmessJSON struct {
	PS   string `json:"ps"`
	Add  string `json:"add"`
	Port any    `json:"port"` // int or string in the wild
	ID   string `json:"id"`
	Aid  any    `json:"aid"` // int or string
	Net  string `json:"net"`
	Type string `json:"type"`
	Host string `json:"host"`
	Path string `json:"path"`
	TLS  string `json:"tls"`
	SNI  string `json:"sni"`
	ALPN string `json:"alpn"`
	FP   string `json:"fp"`
}

// ParseLink parses a single proxy URI. A tt:// link listing several server
// addresses (or an openvpn:// profile several remotes) yields only its first
// here; ParseLinks expands all of them.
func ParseLink(raw string) (*ProxyLink, error) {
	links, err := parseAll(raw)
	if err != nil {
		return nil, err
	}
	return links[0], nil
}

// parseAll parses a proxy URI into one or more links (more than one only for
// multi-address tt:// links and multi-remote openvpn:// profiles).
func parseAll(raw string) ([]*ProxyLink, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, fmt.Errorf("empty link")
	}
	original := raw

	name := ""
	if idx := strings.LastIndex(raw, "#"); idx >= 0 {
		name, _ = url.PathUnescape(raw[idx+1:])
		raw = raw[:idx]
	}

	scheme, _, ok := strings.Cut(raw, "://")
	if !ok {
		return nil, fmt.Errorf("no scheme in %q", raw)
	}

	var (
		l   *ProxyLink
		err error
	)
	switch scheme {
	case "vless", "trojan":
		l, err = parseURLLink(raw)
	case "vmess":
		l, err = parseVmess(raw)
	case "ss":
		l, err = parseSS(raw)
	case "tt":
		links, err := parseTrustTunnel(raw)
		if err != nil {
			return nil, err
		}
		for _, l := range links {
			// The deep link carries its own name (tag 0x0C); a fragment overrides it.
			if name != "" {
				l.Name = name
			}
			l.Raw = original
			if len(links) > 1 {
				// Give each expanded address its own single-address Raw so a cache
				// round-trip doesn't resurrect addresses a filter dropped.
				l.Raw = EncodeTrustTunnel(l)
			}
		}
		return links, nil
	case "openconnect", "oc":
		l, err = parseOpenConnect(raw)
	case "openvpn":
		links, err := parseOpenVPN(raw)
		if err != nil {
			return nil, err
		}
		for _, l := range links {
			l.Name = name
			l.Raw = original
			if len(links) > 1 {
				// One server per Raw, as for tt:// above.
				l.Raw = EncodeOpenVPN(l)
			}
		}
		return links, nil
	default:
		return nil, fmt.Errorf("unsupported scheme %q", scheme)
	}
	if err != nil {
		return nil, err
	}
	l.Name = name
	l.Raw = original
	return []*ProxyLink{l}, nil
}

func ParseLinks(lines []string) []*ProxyLink {
	out := make([]*ProxyLink, 0, len(lines))
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		links, err := parseAll(line)
		if err != nil {
			slog.Debug("skip unparseable link", "err", err, "raw", truncate(line, 80))
			continue
		}
		out = append(out, links...)
	}
	return out
}

// parseURLLink handles vless:// and trojan:// which share standard URL format.
func parseURLLink(raw string) (*ProxyLink, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("parse url: %w", err)
	}
	port, _ := strconv.Atoi(u.Port())
	user := ""
	if u.User != nil {
		user = u.User.Username()
	}
	l := &ProxyLink{
		Protocol: u.Scheme,
		User:     user,
		Host:     u.Hostname(),
		Port:     port,
	}
	applyQueryParams(u.Query(), &l.Params)
	return l, nil
}

func parseVmess(raw string) (*ProxyLink, error) {
	body := strings.TrimPrefix(raw, "vmess://")
	// vmess body may use standard or URL-safe base64, with or without padding
	decoded, err := base64DecodeLoose(body)
	if err != nil {
		return nil, fmt.Errorf("vmess base64: %w", err)
	}
	var v vmessJSON
	if err := json.Unmarshal(decoded, &v); err != nil {
		return nil, fmt.Errorf("vmess json: %w", err)
	}
	l := &ProxyLink{
		Protocol: "vmess",
		User:     v.ID,
		Host:     v.Add,
		Port:     toInt(v.Port),
		Name:     v.PS,
	}
	l.Params.Aid = toInt(v.Aid)
	l.Params.Network = v.Net
	l.Params.Path = v.Path
	l.Params.Host = v.Host
	if v.TLS == "tls" {
		l.Params.Security = "tls"
	}
	l.Params.SNI = v.SNI
	l.Params.ALPN = v.ALPN
	l.Params.Fingerprint = v.FP
	return l, nil
}

func parseSS(raw string) (*ProxyLink, error) {
	// SIP002: ss://BASE64(method:password)@host:port
	// Also: ss://BASE64(method:password@host:port) (legacy)
	body := strings.TrimPrefix(raw, "ss://")

	if strings.Contains(body, "@") {
		// SIP002
		u, err := url.Parse(raw)
		if err != nil {
			return nil, fmt.Errorf("ss sip002 parse: %w", err)
		}
		userInfo := u.User.Username()
		decoded, err := base64DecodeLoose(userInfo)
		if err != nil {
			// Already in plain method:password form (some clients omit base64)
			decoded = []byte(userInfo)
		}
		method, password, ok := strings.Cut(string(decoded), ":")
		if !ok {
			return nil, fmt.Errorf("ss userinfo missing colon: %q", string(decoded))
		}
		port, _ := strconv.Atoi(u.Port())
		l := &ProxyLink{
			Protocol: "ss",
			User:     password,
			Host:     u.Hostname(),
			Port:     port,
		}
		l.Params.Method = method
		return l, nil
	}

	// Legacy: base64(method:password@host:port)
	decoded, err := base64DecodeLoose(body)
	if err != nil {
		return nil, fmt.Errorf("ss legacy base64: %w", err)
	}
	// format: method:password@host:port
	u, err := url.Parse("ss://" + string(decoded))
	if err != nil {
		return nil, fmt.Errorf("ss legacy parse: %w", err)
	}
	method := u.User.Username()
	password, _ := u.User.Password()
	port, _ := strconv.Atoi(u.Port())
	l := &ProxyLink{
		Protocol: "ss",
		User:     password,
		Host:     u.Hostname(),
		Port:     port,
	}
	l.Params.Method = method
	return l, nil
}

func applyQueryParams(params url.Values, dst *LinkParams) {
	val := reflect.ValueOf(dst).Elem()
	typ := val.Type()
	for i := 0; i < val.NumField(); i++ {
		field := val.Field(i)
		fieldType := typ.Field(i)
		tag := fieldType.Tag.Get("url")
		if tag == "" {
			continue
		}
		key := strings.Split(tag, ",")[0]
		if v := params.Get(key); v != "" {
			if field.Kind() == reflect.String {
				field.SetString(v)
			}
		}
	}
}

func base64DecodeLoose(s string) ([]byte, error) {
	// Trim whitespace, try with padding restoration
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "-", "+")
	s = strings.ReplaceAll(s, "_", "/")
	if rem := len(s) % 4; rem != 0 {
		s += strings.Repeat("=", 4-rem)
	}
	return base64.StdEncoding.DecodeString(s)
}

func toInt(v any) int {
	switch x := v.(type) {
	case float64:
		return int(x)
	case string:
		n, _ := strconv.Atoi(x)
		return n
	}
	return 0
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
