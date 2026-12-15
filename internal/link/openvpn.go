package link

import (
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// OpenVPNParams holds an openvpn:// link's fields beyond the endpoint.
type OpenVPNParams struct {
	// Proto is udp or tcp.
	Proto string
	// Profile is the sanitized client profile: crypto and timing options
	// and inline keys only.
	Profile  string
	Password string
}

// openvpnDefaultPort is OpenVPN's registered port.
const openvpnDefaultPort = 1194

// openvpnAllowed are the profile directives kept: they only tune the
// tunnel's crypto, timing and framing. Anything else (scripts, plugins,
// files, management, routes, a dev or a remote kudzu sets itself) is
// dropped, since a profile can arrive in an untrusted subscription and
// OpenVPN directives can run commands and read files.
var openvpnAllowed = map[string]bool{
	"cipher": true, "data-ciphers": true, "data-ciphers-fallback": true, "ncp-ciphers": true, "ncp-disable": true,
	"auth": true, "remote-cert-tls": true, "verify-x509-name": true, "ns-cert-type": true,
	"remote-cert-eku": true, "remote-cert-ku": true,
	"tls-client": true, "tls-version-min": true, "tls-version-max": true, "tls-cipher": true,
	"tls-ciphersuites": true, "tls-groups": true, "tls-cert-profile": true, "key-direction": true,
	"compress": true, "comp-lzo": true, "allow-compression": true,
	"reneg-sec": true, "reneg-bytes": true, "reneg-pkts": true, "hand-window": true, "tls-timeout": true,
	"ping": true, "ping-restart": true, "keepalive": true,
	"tun-mtu": true, "tun-mtu-extra": true, "link-mtu": true, "mssfix": true, "fragment": true,
	"sndbuf": true, "rcvbuf": true, "persist-key": true, "resolv-retry": true, "float": true,
	"mute-replay-warnings": true, "replay-window": true, "explicit-exit-notify": true,
	"connect-retry": true, "connect-retry-max": true, "server-poll-timeout": true,
	"topology": true, "tun-ipv6": true, "push-peer-info": true, "mute": true, "pull": true,
}

// openvpnBlocks are the inline blocks kept: keys and certificates.
var openvpnBlocks = map[string]bool{
	"ca": true, "cert": true, "key": true, "extra-certs": true, "pkcs12": true,
	"tls-auth": true, "tls-crypt": true, "tls-crypt-v2": true,
}

// openvpnRemote is a profile's remote line.
type openvpnRemote struct {
	host  string
	port  int
	proto string
}

// sanitizedProfile is what SanitizeOpenVPN keeps of a profile, and what it
// read from the directives it dropped.
type sanitizedProfile struct {
	text           string
	remotes        []openvpnRemote
	user, password string // an inline <auth-user-pass>
}

// SanitizeOpenVPN reduces a client profile to the directives and blocks
// kudzu allows, collecting its remotes and inline credentials.
func SanitizeOpenVPN(profile string) (sanitizedProfile, error) {
	var (
		out     sanitizedProfile
		keep    []string
		dropped []string
		block   string // the open block's tag
		inBlock []string
		proto   = "udp"
		port    = openvpnDefaultPort
	)
	type pending struct {
		host  string
		port  string
		proto string
	}
	var remotes []pending
	for i, line := range strings.Split(strings.ReplaceAll(profile, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if strings.ContainsFunc(line, func(r rune) bool { return r < 0x20 && r != '\t' || r == 0x7f }) {
			return out, fmt.Errorf("profile line %d: control characters", i+1)
		}
		if block != "" {
			if strings.EqualFold(line, "</"+block+">") {
				switch {
				case block == "auth-user-pass":
					if len(inBlock) >= 1 {
						out.user = inBlock[0]
					}
					if len(inBlock) >= 2 {
						out.password = inBlock[1]
					}
				case openvpnBlocks[block]:
					keep = append(keep, "<"+block+">")
					keep = append(keep, inBlock...)
					keep = append(keep, "</"+block+">")
				default:
					dropped = append(dropped, "<"+block+">")
				}
				block, inBlock = "", nil
				continue
			}
			if strings.HasPrefix(line, "<") {
				return out, fmt.Errorf("profile line %d: %q inside <%s>", i+1, line, block)
			}
			if line != "" {
				inBlock = append(inBlock, line)
			}
			continue
		}
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if strings.HasPrefix(line, "<") {
			if !strings.HasSuffix(line, ">") || strings.HasPrefix(line, "</") {
				return out, fmt.Errorf("profile line %d: %q", i+1, line)
			}
			block = strings.ToLower(strings.Trim(line, "<>"))
			continue
		}
		f := strings.Fields(line)
		name := strings.ToLower(strings.TrimPrefix(f[0], "--"))
		switch name {
		case "remote":
			if len(f) < 2 {
				return out, fmt.Errorf("profile line %d: remote without a host", i+1)
			}
			r := pending{host: f[1]}
			if len(f) > 2 {
				r.port = f[2]
			}
			if len(f) > 3 {
				r.proto = f[3]
			}
			remotes = append(remotes, r)
		case "proto":
			if len(f) > 1 {
				proto = openvpnProto(f[1])
			}
		case "port", "rport":
			if len(f) > 1 {
				if p, err := strconv.Atoi(f[1]); err == nil && p > 0 && p < 65536 {
					port = p
				}
			}
		default:
			if openvpnAllowed[name] {
				keep = append(keep, strings.Join(f, " "))
			} else {
				dropped = append(dropped, name)
			}
		}
	}
	if block != "" {
		return out, fmt.Errorf("profile: <%s> not closed", block)
	}
	if len(dropped) > 0 {
		slog.Debug("openvpn profile: dropped directives kudzu does not allow", "directives", strings.Join(dropped, " "))
	}
	for _, r := range remotes {
		rr := openvpnRemote{host: r.host, port: port, proto: proto}
		if r.port != "" {
			p, err := strconv.Atoi(r.port)
			if err != nil || p <= 0 || p > 65535 {
				return out, fmt.Errorf("profile: remote %s port %q", r.host, r.port)
			}
			rr.port = p
		}
		if r.proto != "" {
			rr.proto = openvpnProto(r.proto)
		}
		out.remotes = append(out.remotes, rr)
	}
	if len(keep) > 0 {
		out.text = strings.Join(keep, "\n") + "\n"
	}
	return out, nil
}

// openvpnProto reduces OpenVPN's proto spellings (udp4, tcp-client, ...) to
// udp or tcp.
func openvpnProto(p string) string {
	if strings.HasPrefix(strings.ToLower(p), "tcp") {
		return "tcp"
	}
	return "udp"
}

// parseOpenVPN decodes openvpn://[user:pass@][host:port]?proto=&profile=
// (profile: a base64url client profile). Without a host every remote of
// the profile becomes a link of its own.
func parseOpenVPN(raw string) ([]*ProxyLink, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("parse url: %w", err)
	}
	q := u.Query()
	enc := q.Get("profile")
	if enc == "" {
		return nil, errors.New("openvpn link without a profile")
	}
	prof, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(enc, "="))
	if err != nil {
		if prof, err = base64DecodeLoose(enc); err != nil {
			return nil, fmt.Errorf("openvpn profile base64: %w", err)
		}
	}
	sp, err := SanitizeOpenVPN(string(prof))
	if err != nil {
		return nil, err
	}
	user, password := sp.user, sp.password
	if u.User != nil {
		user = u.User.Username()
		password, _ = u.User.Password()
	}
	// Credentials go into an inline <auth-user-pass> block, one per line:
	// one that could close the block early is refused.
	for _, v := range []string{user, password} {
		if strings.HasPrefix(strings.TrimSpace(v), "<") || strings.ContainsAny(v, "\r\n") {
			return nil, errors.New("openvpn credentials must not start with '<' or span lines")
		}
	}
	remotes := sp.remotes
	if h := u.Hostname(); h != "" {
		port := openvpnDefaultPort
		if u.Port() != "" {
			if port, err = strconv.Atoi(u.Port()); err != nil {
				return nil, fmt.Errorf("openvpn port %q", u.Port())
			}
		}
		proto := "udp"
		if len(remotes) > 0 {
			proto = remotes[0].proto
		}
		remotes = []openvpnRemote{{host: h, port: port, proto: proto}}
	}
	if p := q.Get("proto"); p != "" {
		if p != "udp" && p != "tcp" {
			return nil, fmt.Errorf("openvpn proto %q: want udp or tcp", p)
		}
		for i := range remotes {
			remotes[i].proto = p
		}
	}
	if len(remotes) == 0 {
		return nil, errors.New("openvpn link names no server, and its profile no remote")
	}
	var out []*ProxyLink
	for _, r := range remotes {
		out = append(out, &ProxyLink{
			Protocol: "openvpn",
			User:     user,
			Host:     r.host,
			Port:     r.port,
			OpenVPN:  &OpenVPNParams{Proto: r.proto, Profile: sp.text, Password: password},
		})
	}
	return out, nil
}

// EncodeOpenVPN writes l as an openvpn:// link naming its one server.
func EncodeOpenVPN(l *ProxyLink) string {
	u := url.URL{Scheme: "openvpn", Host: net.JoinHostPort(l.Host, strconv.Itoa(l.Port)), Path: "/"}
	if l.User != "" {
		if l.OpenVPN.Password != "" {
			u.User = url.UserPassword(l.User, l.OpenVPN.Password)
		} else {
			u.User = url.User(l.User)
		}
	}
	q := url.Values{}
	q.Set("proto", l.OpenVPN.Proto)
	q.Set("profile", base64.RawURLEncoding.EncodeToString([]byte(l.OpenVPN.Profile)))
	u.RawQuery = q.Encode()
	s := u.String()
	if l.Name != "" {
		s += "#" + url.PathEscape(l.Name)
	}
	return s
}

// OpenVPNFromProfile turns a client profile into openvpn:// links, one per
// remote, with user and password (when set) in place of any inline
// credentials.
func OpenVPNFromProfile(profile, user, password, name string) ([]string, error) {
	u := url.URL{Scheme: "openvpn", Path: "/"}
	if user != "" {
		u.User = url.UserPassword(user, password)
	}
	u.RawQuery = url.Values{"profile": {base64.RawURLEncoding.EncodeToString([]byte(profile))}}.Encode()
	links, err := parseOpenVPN(u.String())
	if err != nil {
		return nil, err
	}
	var out []string
	for _, l := range links {
		l.Name = name
		out = append(out, EncodeOpenVPN(l))
	}
	return out, nil
}
