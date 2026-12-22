package cores

import (
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"kudzu/internal/config"
)

func tlv(parts ...[]byte) []byte {
	var b []byte
	for _, p := range parts {
		b = append(b, p...)
	}
	return b
}
func vi(v int) []byte {
	if v < 64 {
		return []byte{byte(v)}
	}
	return []byte{byte(v>>8) | 0x40, byte(v)}
}
func s(tag int, v string) []byte { return append(append(vi(tag), vi(len(v))...), v...) }
func n(tag, v int) []byte        { return s(tag, string(vi(v))) }
func tt(b []byte) string         { return "tt://?" + base64.RawURLEncoding.EncodeToString(b) }
func vm(m map[string]any) string {
	j, _ := json.Marshal(m)
	return "vmess://" + base64.StdEncoding.EncodeToString(j)
}
func ov(p string) string { return base64.RawURLEncoding.EncodeToString([]byte(p)) }

// corpusLinks covers every default scheme's forms and refusals. The golden
// testdata/links.json was checked against the Go parsers the links templates
// replaced: the same links, settings and filter fields, except that a link
// no core can place (no port) is now refused while parsing, a vmess link
// without a #fragment keeps its ps name, and an oc:// path is a path field.
func corpusLinks() []string {
	base := tlv(n(0, 1), s(1, "vpn.example.com"), s(2, "1.2.3.4:8443"), s(5, "alice"), s(6, "s3cret"))
	prof := ov("remote a.example 1194\nremote b.example 443 tcp\ncipher AES-256-GCM\n")
	return []string{
		"vless://uuid-1@a.example.com:443?security=reality&sni=x.com&pbk=KEY&sid=ab&fp=chrome&flow=xtls-rprx-vision&type=tcp#Alpha",
		"vless://11111111-2222-3333-4444-555555555555@w.example.com:443?security=tls&sni=cdn.example.com&alpn=h2,http/1.1&type=ws&path=/ws&host=front.example.com#ws",
		"vless://11111111-2222-3333-4444-555555555555@x.example.com:443?security=tls&type=xhttp&path=/x&mode=stream-one#xhttp",
		"vless://u@p.example.com:8080#plain",
		"vless://u@p.example.com:8080?security=none#none",
		"vless://u@[2001:db8::1]:443?security=tls#v6",
		"vless://u@h",
		"trojan://pw@b.example.com:8443?security=tls#Beta",
		"trojan://secret@t.example.com:443?security=tls&sni=t.example.com&type=grpc&path=svc#trojan",
		"trojan://pw@b.example.com:8443",
		"ss://YWVzLTI1Ni1nY206c2VjcmV0@c.example.com:8388#Gamma",
		"ss://YWVzLTI1Ni1nY206c2VjcmV0@c.example.com:8388/?plugin=x#Plug",
		"ss://" + base64.StdEncoding.EncodeToString([]byte("chacha20-ietf-poly1305:pw@d.example.com:443")) + "#Legacy",
		"ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-128-gcm:p@ss@e.example.com:8389")),
		"ss://bm9jb2xvbg@c.example.com:1",
		vm(map[string]any{"v": "2", "ps": "vm", "add": "v.example.com", "port": "443", "id": "id-1", "aid": "0", "net": "ws", "path": "/vm", "host": "v.example.com", "tls": "tls", "sni": "v.example.com", "alpn": "h2", "fp": "chrome"}) + "#vmfrag",
		vm(map[string]any{"ps": "num", "add": "v2.example.com", "port": 8443, "id": "id-2", "aid": 2, "net": "tcp"}) + "#numfrag",
		vm(map[string]any{"ps": "named by ps", "add": "v4.example.com", "port": 443, "id": "id-4"}),
		vm(map[string]any{"ps": "bad", "add": "v3.example.com", "port": "x", "id": "id-3"}),
		"vmess://!!!",
		tt(base),
		tt(append(base, s(12, "Office")...)),
		tt(append(base, s(12, "Embedded")...)) + "#Frag%20Name",
		tt(tlv(base, s(3, "cdn.example.net"), s(4, "\x00"), s(7, "\x01"), n(9, 2), s(10, "\x01"), s(11, "abcd/ffff"), s(13, string(vi(7))+"8.8.8.8"+string(vi(13))+"tls://1.1.1.1"), s(0x3f, "future"))),
		tt(tlv(base, s(2, "5.6.7.8"), s(2, "[2001:db8::1]:443"), s(2, "edge.example.com:9443"))) + "#Multi",
		"tt://" + base64.RawURLEncoding.EncodeToString(base),
		"tt://?" + base64.URLEncoding.EncodeToString(append(base, 0x3f, 0x00)),
		tt(tlv(n(0, 3), s(1, "h"))),
		"tt://?!!!",
		"openvpn://?profile=" + prof + "#Two",
		"openvpn://alice:pw@vpn.example:1195?proto=tcp&profile=" + prof,
		"openvpn://vpn.example?profile=" + ov("<auth-user-pass>\nu\np\n</auth-user-pass>\ncipher x\n"),
		"openvpn://vpn.example",
		"openvpn://?profile=" + ov("cipher x\n"),
		"openvpn://vpn.example?proto=sctp&profile=" + prof,
		"openvpn://%3C%2Fauth-user-pass%3E:x@vpn.example?profile=" + prof,
		"oc://bob:pw@vpn.example/staff?group=eng&address=203.0.113.9&protocol=gp&servercert=sha256:ab#Office",
		"openconnect://vpn.example:8443",
		"openconnect:///x",
		"openconnect://h?protocol=ipsec",
		"oc://h:0",
		"socks://x@y:1",
		"",
		"noscheme",
	}
}

// Every corpus link parses (or is refused) as testdata/links.json holds it.
func TestLinksCorpus(t *testing.T) {
	c, err := Load(config.CoresConfig{})
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	for _, raw := range corpusLinks() {
		e := map[string]any{"raw": raw}
		links, err := c.ParseLink(raw)
		if err != nil {
			e["err"] = err.Error()
			out = append(out, e)
			continue
		}
		var ls []map[string]any
		for _, l := range links {
			f := map[string]string{}
			for _, k := range []string{"network", "security", "sni", "alpn", "flow", "path"} {
				f[k] = l.Field(k)
			}
			p, err := c.Place(l.Outbound)
			if err != nil {
				t.Fatalf("%s: parsed but does not place: %v", raw, err)
			}
			v := p.View("x")
			ls = append(ls, map[string]any{"protocol": l.Protocol, "user": l.User, "host": l.Host, "port": l.Port, "name": l.Name, "raw": l.Raw, "fields": f,
				"type": v.Type, "settings": v.Settings, "security": v.Security.Type, "secSettings": v.Security.Settings})
		}
		e["links"] = ls
		out = append(out, e)
	}
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "links.json", b)
}

// Each expanded link's raw parses back to that one link.
func TestExpandedRawRoundTrips(t *testing.T) {
	c, err := Load(config.CoresConfig{})
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range corpusLinks() {
		links, err := c.ParseLink(raw)
		if err != nil || len(links) < 2 {
			continue
		}
		for _, l := range links {
			back := parseOne(t, c, l.Raw)
			if back.Key() != l.Key() || back.Name != l.Name {
				t.Errorf("%s: %s parses back to %s %q", raw, l.Key(), back.Key(), back.Name)
			}
		}
	}
}

// A scheme two cores declare parses only once cores.prefer picks the core
// hosting its outbound type.
func TestLinkSchemeAmbiguity(t *testing.T) {
	m := defaultManifest(t, "xray.yaml")
	m = strings.ReplaceAll(m, "{name: xray}", "{name: xray2}")
	m = strings.Replace(m, "core: xray\n", "core: xray2\n", 1)
	p := writeFile(t, m)
	const raw = "trojan://pw@t.example:443"
	c, err := Load(config.CoresConfig{Files: []string{p}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.ParseLink(raw); err == nil || !strings.Contains(err.Error(), "cores.prefer") {
		t.Fatalf("an ambiguous scheme must not parse: %v", err)
	}
	c, err = Load(config.CoresConfig{Files: []string{p}, Prefer: map[string]string{"trojan": "xray2"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.ParseLink(raw); err != nil {
		t.Fatal(err)
	}
}

func TestRefusesBadLinkSpecs(t *testing.T) {
	base := defaultManifest(t, "openconnect.yaml")
	for name, edit := range map[string]func(string) string{
		"unknown outbound type": func(m string) string {
			return strings.Replace(m, "outboundType: openconnect", "outboundType: anyconnect", 1)
		},
		"undefined template": func(m string) string {
			return strings.Replace(m, "template: link/openconnect", "template: link/nope", 1)
		},
		"no example": func(m string) string {
			return strings.Replace(m, "      example: \"openconnect://alice:secret@vpn.example/staff?group=eng#Example\"\n", "", 1)
		},
		"example of another scheme": func(m string) string {
			return strings.Replace(m, "example: \"openconnect://", "example: \"vpn://", 1)
		},
		"example the template refuses": func(m string) string {
			return strings.Replace(m, "example: \"openconnect://alice:secret@vpn.example/staff", "example: \"openconnect:///staff", 1)
		},
		"bad alias": func(m string) string {
			return strings.Replace(m, "aliases: [oc]", "aliases: [OC]", 1)
		},
		"template printing an unknown key": func(m string) string {
			return strings.Replace(m, "user: {{toJson $u.User}}\n    settings:", "user: {{toJson $u.User}}\n    extra: 1\n    settings:", 1)
		},
	} {
		t.Run(name, func(t *testing.T) {
			m := edit(base)
			if m == base {
				t.Fatal("edit did not apply")
			}
			if _, err := Load(config.CoresConfig{Files: []string{writeFile(t, m)}}); err == nil {
				t.Fatal("loaded")
			}
		})
	}
}

// docs/cores/mieru.yaml loads (its example link included), parses a share
// link's first port binding and renders the client's JSON config.
func TestMieruDocCore(t *testing.T) {
	c, err := Load(config.CoresConfig{Files: []string{filepath.Join("..", "..", "docs", "cores", "mieru.yaml")}})
	if err != nil {
		t.Fatal(err)
	}
	l := parseOne(t, c, "mierus://alice:s%22cret@mita.example?handshake-mode=HANDSHAKE_NO_WAIT&mtu=1400&multiplexing=MULTIPLEXING_HIGH&port=9998-9999&port=6489&profile=default&protocol=UDP&protocol=TCP#Mita")
	if l.Protocol != "mierus" || l.Host != "mita.example" || l.Port != 9998 || l.User != "alice" || l.Name != "Mita" {
		t.Fatalf("link = %+v", l)
	}
	p, doc := renderOne(t, c, l, testIngress)
	if p.Entry.Name != "mieru" {
		t.Fatalf("placed on %s", p.Entry.Name)
	}
	golden(t, "mieru.json", doc)
	r := render(t, p.Relayed(40123), testIngress)
	if !strings.Contains(string(r), `"ipAddress": "127.0.0.1"`) || !strings.Contains(string(r), `"port": 40123`) {
		t.Fatalf("relayed: %s", r)
	}
	for _, bad := range []string{
		"mierus://alice:pw@mita.example?profile=default",
		"mierus://alice:pw@mita.example?profile=default&port=1&port=2&protocol=TCP",
		"mierus://alice:pw@mita.example?profile=default&port=1&protocol=SCTP",
		"mierus://alice@mita.example?profile=default&port=1&protocol=TCP",
	} {
		if _, err := c.ParseLink(bad); err == nil {
			t.Errorf("%s parsed", bad)
		}
	}
}
