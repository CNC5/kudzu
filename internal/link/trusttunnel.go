package link

import (
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// TrustTunnelParams holds a tt:// deep link's fields beyond the endpoint and
// its credentials' username.
type TrustTunnelParams struct {
	Hostname         string // TLS server name; also the verification name when CustomSNI is set
	CustomSNI        string
	Password         string
	SkipVerify       bool
	CertificatePEM   string // PEM chain converted from the link's concatenated DER
	UpstreamProtocol string // "http2" | "http3"
	AntiDPI          bool
	HasIPv6          bool
	ClientRandom     string // hex prefix[/mask]
	DNSUpstreams     []string
}

// TrustTunnel deep-link TLV tags (DEEP_LINK.md, spec version 2).
const (
	ttTagVersion          = 0x00
	ttTagHostname         = 0x01
	ttTagAddresses        = 0x02
	ttTagCustomSNI        = 0x03
	ttTagHasIPv6          = 0x04
	ttTagUsername         = 0x05
	ttTagPassword         = 0x06
	ttTagSkipVerification = 0x07
	ttTagCertificate      = 0x08
	ttTagUpstreamProtocol = 0x09
	ttTagAntiDPI          = 0x0A
	ttTagClientRandom     = 0x0B
	ttTagName             = 0x0C
	ttTagDNSUpstreams     = 0x0D
	ttTagSubscriptionURL  = 0x0E

	ttMaxVersion = 2
)

// ttEndpoint is one server address of a tt:// deep link.
type ttEndpoint struct {
	Host string
	Port int
	User string
	Name string
	TrustTunnelParams
}

// DecodeTrustTunnel decodes a tt:// deep link's body (after "tt://") into
// one flat map per server address, for a link template: name (the link's
// own, unless name, the #fragment, is set), username, address, port,
// hostname, customSni, password, hasIPv6, skipVerification, certificate
// (PEM), clientRandom, dnsUpstreams, upstreamProtocol, antiDpi, and raw: a
// single-address link of its own when there are several, else "".
func DecodeTrustTunnel(body, name string) ([]map[string]any, error) {
	eps, err := decodeTrustTunnel(body)
	if err != nil {
		return nil, err
	}
	out := make([]map[string]any, 0, len(eps))
	for _, e := range eps {
		if name != "" {
			e.Name = name
		}
		raw := ""
		if len(eps) > 1 {
			// Each expanded address gets its own single-address link so a
			// cache round-trip doesn't resurrect addresses a filter dropped.
			raw = e.encode()
		}
		ups := make([]any, len(e.DNSUpstreams))
		for i, u := range e.DNSUpstreams {
			ups[i] = u
		}
		out = append(out, map[string]any{
			"name": e.Name, "username": e.User, "address": e.Host, "port": e.Port,
			"hostname": e.Hostname, "customSni": e.CustomSNI, "password": e.Password,
			"hasIPv6": e.HasIPv6, "skipVerification": e.SkipVerify, "certificate": e.CertificatePEM,
			"clientRandom": e.ClientRandom, "dnsUpstreams": ups,
			"upstreamProtocol": e.UpstreamProtocol, "antiDpi": e.AntiDPI, "raw": raw,
		})
	}
	return out, nil
}

// decodeTrustTunnel decodes a tt://?<base64url TLV> deep link's body (the
// legacy tt://<payload> form without '?' is accepted too). A link may list
// several server addresses; one endpoint is returned per address.
func decodeTrustTunnel(body string) ([]ttEndpoint, error) {
	body = strings.TrimPrefix(body, "?")
	payload, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil {
		// Padded or standard-alphabet payloads show up in the wild.
		if payload, err = Base64DecodeLoose(body); err != nil {
			return nil, fmt.Errorf("tt base64: %w", err)
		}
	}

	tt := &TrustTunnelParams{HasIPv6: true, UpstreamProtocol: "http2"}
	var (
		name, username, subURL string
		addresses              []string
	)
	for len(payload) > 0 {
		tag, n, err := readVarint(payload)
		if err != nil {
			return nil, fmt.Errorf("tt tag: %w", err)
		}
		payload = payload[n:]
		length, n, err := readVarint(payload)
		if err != nil {
			return nil, fmt.Errorf("tt length (tag 0x%02x): %w", tag, err)
		}
		payload = payload[n:]
		if length > uint64(len(payload)) {
			return nil, fmt.Errorf("tt value for tag 0x%02x truncated", tag)
		}
		val := payload[:length]
		payload = payload[length:]

		switch tag {
		case ttTagVersion:
			v, _, err := readVarint(val)
			if err != nil {
				return nil, fmt.Errorf("tt version: %w", err)
			}
			if v > ttMaxVersion {
				return nil, fmt.Errorf("tt link version %d unsupported (max %d)", v, ttMaxVersion)
			}
		case ttTagHostname:
			tt.Hostname = string(val)
		case ttTagAddresses:
			addresses = append(addresses, string(val))
		case ttTagCustomSNI:
			tt.CustomSNI = string(val)
		case ttTagHasIPv6:
			if tt.HasIPv6, err = ttBool(val); err != nil {
				return nil, fmt.Errorf("tt has_ipv6: %w", err)
			}
		case ttTagUsername:
			username = string(val)
		case ttTagPassword:
			tt.Password = string(val)
		case ttTagSkipVerification:
			if tt.SkipVerify, err = ttBool(val); err != nil {
				return nil, fmt.Errorf("tt skip_verification: %w", err)
			}
		case ttTagCertificate:
			if tt.CertificatePEM, err = derChainToPEM(val); err != nil {
				return nil, fmt.Errorf("tt certificate: %w", err)
			}
		case ttTagUpstreamProtocol:
			v, _, err := readVarint(val)
			if err != nil {
				return nil, fmt.Errorf("tt upstream_protocol: %w", err)
			}
			switch v {
			case 1:
				tt.UpstreamProtocol = "http2"
			case 2:
				tt.UpstreamProtocol = "http3"
			default:
				return nil, fmt.Errorf("tt upstream_protocol %d unknown", v)
			}
		case ttTagAntiDPI:
			if tt.AntiDPI, err = ttBool(val); err != nil {
				return nil, fmt.Errorf("tt anti_dpi: %w", err)
			}
		case ttTagClientRandom:
			tt.ClientRandom = string(val)
		case ttTagName:
			name = string(val)
		case ttTagDNSUpstreams:
			ups, err := ttStringList(val)
			if err != nil {
				return nil, fmt.Errorf("tt dns_upstreams: %w", err)
			}
			tt.DNSUpstreams = ups
		case ttTagSubscriptionURL:
			subURL = string(val)
		default:
			// Spec: parsers MUST ignore unknown tags.
		}
	}

	if tt.Hostname == "" && len(addresses) == 0 && username == "" && subURL != "" {
		return nil, fmt.Errorf("subscription-only tt link not supported (subscription_url %q)", subURL)
	}
	switch {
	case tt.Hostname == "":
		return nil, fmt.Errorf("tt link missing hostname")
	case len(addresses) == 0:
		return nil, fmt.Errorf("tt link missing addresses")
	case username == "":
		return nil, fmt.Errorf("tt link missing username")
	case tt.Password == "":
		return nil, fmt.Errorf("tt link missing password")
	}

	out := make([]ttEndpoint, 0, len(addresses))
	for _, addr := range addresses {
		host, port, err := splitTTAddress(addr)
		if err != nil {
			return nil, err
		}
		out = append(out, ttEndpoint{Host: host, Port: port, User: username, Name: name, TrustTunnelParams: *tt})
	}
	return out, nil
}

// encode renders e as a single-address tt://? deep link.
func (e ttEndpoint) encode() string {
	tt := &e.TrustTunnelParams
	var b []byte
	str := func(tag uint64, v string) {
		b = appendVarint(b, tag)
		b = appendVarint(b, uint64(len(v)))
		b = append(b, v...)
	}
	num := func(tag, v uint64) {
		enc := appendVarint(nil, v)
		b = appendVarint(b, tag)
		b = appendVarint(b, uint64(len(enc)))
		b = append(b, enc...)
	}
	boolean := func(tag uint64, v bool) {
		var c byte
		if v {
			c = 1
		}
		b = append(appendVarint(appendVarint(b, tag), 1), c)
	}

	num(ttTagVersion, ttMaxVersion)
	str(ttTagHostname, tt.Hostname)
	str(ttTagAddresses, net.JoinHostPort(e.Host, strconv.Itoa(e.Port)))
	if tt.CustomSNI != "" {
		str(ttTagCustomSNI, tt.CustomSNI)
	}
	if !tt.HasIPv6 {
		boolean(ttTagHasIPv6, false)
	}
	str(ttTagUsername, e.User)
	str(ttTagPassword, tt.Password)
	if tt.SkipVerify {
		boolean(ttTagSkipVerification, true)
	}
	if tt.CertificatePEM != "" {
		var der []byte
		rest := []byte(tt.CertificatePEM)
		for {
			var blk *pem.Block
			if blk, rest = pem.Decode(rest); blk == nil {
				break
			}
			der = append(der, blk.Bytes...)
		}
		str(ttTagCertificate, string(der))
	}
	if tt.UpstreamProtocol == "http3" {
		num(ttTagUpstreamProtocol, 2)
	} else {
		num(ttTagUpstreamProtocol, 1)
	}
	if tt.AntiDPI {
		boolean(ttTagAntiDPI, true)
	}
	if tt.ClientRandom != "" {
		str(ttTagClientRandom, tt.ClientRandom)
	}
	if e.Name != "" {
		str(ttTagName, e.Name)
	}
	if len(tt.DNSUpstreams) > 0 {
		var list []byte
		for _, u := range tt.DNSUpstreams {
			list = appendVarint(list, uint64(len(u)))
			list = append(list, u...)
		}
		str(ttTagDNSUpstreams, string(list))
	}
	return "tt://?" + base64.RawURLEncoding.EncodeToString(b)
}

// appendVarint appends v as a minimal-length QUIC variable-length integer.
func appendVarint(b []byte, v uint64) []byte {
	switch {
	case v < 1<<6:
		return append(b, byte(v))
	case v < 1<<14:
		return append(b, byte(v>>8)|0x40, byte(v))
	case v < 1<<30:
		return append(b, byte(v>>24)|0x80, byte(v>>16), byte(v>>8), byte(v))
	default:
		return append(b, byte(v>>56)|0xc0, byte(v>>48), byte(v>>40), byte(v>>32),
			byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
	}
}

// readVarint decodes a QUIC variable-length integer (RFC 9000 §16): the top two
// bits of the first byte select a 1/2/4/8-byte big-endian encoding.
func readVarint(b []byte) (uint64, int, error) {
	if len(b) == 0 {
		return 0, 0, fmt.Errorf("unexpected end of data")
	}
	n := 1 << (b[0] >> 6)
	if len(b) < n {
		return 0, 0, fmt.Errorf("varint needs %d bytes, have %d", n, len(b))
	}
	v := uint64(b[0] & 0x3f)
	for i := 1; i < n; i++ {
		v = v<<8 | uint64(b[i])
	}
	return v, n, nil
}

func ttBool(b []byte) (bool, error) {
	if len(b) != 1 || b[0] > 1 {
		return false, fmt.Errorf("invalid bool %x", b)
	}
	return b[0] == 1, nil
}

func ttStringList(b []byte) ([]string, error) {
	var out []string
	for len(b) > 0 {
		l, n, err := readVarint(b)
		if err != nil {
			return nil, err
		}
		b = b[n:]
		if l > uint64(len(b)) {
			return nil, fmt.Errorf("string truncated")
		}
		out = append(out, string(b[:l]))
		b = b[l:]
	}
	return out, nil
}

// derChainToPEM converts a concatenation of DER certificates into a PEM chain by
// walking the outer ASN.1 SEQUENCE header of each certificate.
func derChainToPEM(b []byte) (string, error) {
	var sb strings.Builder
	for len(b) > 0 {
		n, err := derElementLen(b)
		if err != nil {
			return "", err
		}
		if err := pem.Encode(&sb, &pem.Block{Type: "CERTIFICATE", Bytes: b[:n]}); err != nil {
			return "", err
		}
		b = b[n:]
	}
	return sb.String(), nil
}

// derElementLen returns the total encoded length (header + content) of the DER
// element at the start of b.
func derElementLen(b []byte) (int, error) {
	if len(b) < 2 || b[0] != 0x30 {
		return 0, fmt.Errorf("not a DER sequence")
	}
	l := int(b[1])
	hdr := 2
	if l&0x80 != 0 {
		nb := l & 0x7f
		if nb == 0 || nb > 4 || len(b) < 2+nb {
			return 0, fmt.Errorf("bad DER length")
		}
		l = 0
		for _, c := range b[2 : 2+nb] {
			l = l<<8 | int(c)
		}
		hdr += nb
	}
	if hdr+l > len(b) {
		return 0, fmt.Errorf("DER element truncated")
	}
	return hdr + l, nil
}

// splitTTAddress parses an addresses entry: host:port, [v6]:port, or a bare IP
// (which defaults to port 443).
func splitTTAddress(addr string) (string, int, error) {
	if ip := net.ParseIP(strings.Trim(addr, "[]")); ip != nil {
		return ip.String(), 443, nil
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return "", 0, fmt.Errorf("tt address %q: %w", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return "", 0, fmt.Errorf("tt address %q: bad port", addr)
	}
	return host, port, nil
}
