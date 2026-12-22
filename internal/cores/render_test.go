package cores

import (
	"encoding/base64"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"kudzu/internal/cores/schema"

	"kudzu/internal/config"
	"kudzu/internal/link"
)

// parseOne parses raw with c, which must give one link.
func parseOne(t *testing.T, c *Catalog, raw string) *link.ProxyLink {
	t.Helper()
	ls, err := c.ParseLink(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(ls) != 1 {
		t.Fatalf("%s: %d links", raw, len(ls))
	}
	return ls[0]
}

// renderOne renders a unit hosting only l's outbound (tag proxy-0) and returns
// the rendered document.
func renderOne(t *testing.T, c *Catalog, l *link.ProxyLink, ingress IngressView) (*Placed, []byte) {
	t.Helper()
	p, err := c.Place(l.Outbound)
	if err != nil {
		t.Fatal(err)
	}
	return p, render(t, p, ingress)
}

func render(t *testing.T, p *Placed, ingress IngressView) []byte {
	t.Helper()
	u := &Unit{Address: "127.0.0.1", Outbound: p.View("proxy-0"), Ingress: ingress,
		Route: RouteView{InboundTags: []string{ingress.Tag}, OutboundTag: "proxy-0"}}
	r, err := p.Entry.Render(u)
	if err != nil {
		t.Fatal(err)
	}
	return r.Document
}

var testIngress = IngressView{Tag: "kudzu", Port: 40001, User: "kudzu", Password: "pw"}

var update = flag.Bool("update", false, "rewrite the golden files in testdata")

// golden compares got with testdata/name, or rewrites it under -update. The
// goldens were taken when these templates were verified byte-for-byte
// against the Go renderers they replaced (xray.BuildTest, trusttunnel's
// RenderConfig).
func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	p := filepath.Join("testdata", name)
	if *update {
		os.MkdirAll("testdata", 0o755)
		if err := os.WriteFile(p, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if strings.HasSuffix(name, ".json") {
		if !jsonEqual(t, got, want) {
			t.Fatalf("%s:\nrendered %s\ngolden   %s", name, got, want)
		}
		return
	}
	if string(got) != string(want) {
		t.Fatalf("%s:\nrendered\n%s\ngolden\n%s", name, got, want)
	}
}

// The default xray CoreConfig renders every native link's outbound as the
// golden file holds it.
func TestXrayOutbounds(t *testing.T) {
	c, err := Load(config.CoresConfig{})
	if err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string]string{
		"reality":   "vless://11111111-2222-3333-4444-555555555555@r.example.com:443?security=reality&sni=www.apple.com&fp=chrome&pbk=PUBKEY&sid=ab12&flow=xtls-rprx-vision&type=tcp#reality",
		"ws":        "vless://11111111-2222-3333-4444-555555555555@w.example.com:443?security=tls&sni=cdn.example.com&alpn=h2,http/1.1&type=ws&path=/ws&host=front.example.com#ws",
		"xhttp":     "vless://11111111-2222-3333-4444-555555555555@x.example.com:443?security=tls&type=xhttp&path=/x&mode=stream-one#xhttp",
		"splithttp": "vless://11111111-2222-3333-4444-555555555555@s.example.com:443?security=tls&type=splithttp&path=/s#splithttp",
		"plain":     "vless://11111111-2222-3333-4444-555555555555@p.example.com:8080#plain",
		"trojan":    "trojan://secret@t.example.com:443?security=tls&sni=t.example.com&type=grpc&path=svc#trojan",
		"ss":        "ss://YWVzLTI1Ni1nY206cGFzcw@1.2.3.4:8388#ss",
		"vmess":     "vmess://" + vmessBody(t),
	} {
		t.Run(name, func(t *testing.T) {
			_, doc := renderOne(t, c, parseOne(t, c, raw), testIngress)
			var got struct{ Outbounds []json.RawMessage }
			if err := json.Unmarshal(doc, &got); err != nil {
				t.Fatal(err)
			}
			if len(got.Outbounds) != 2 {
				t.Fatalf("outbounds = %s", doc)
			}
			golden(t, "xray-"+name+".json", got.Outbounds[1])
		})
	}
}

// The trusttunnel CoreConfig renders the endpoint and its SOCKS listener (the
// ingress) as the golden file holds them.
func TestTrustTunnelDocument(t *testing.T) {
	c, err := Load(config.CoresConfig{})
	if err != nil {
		t.Fatal(err)
	}
	l := &link.ProxyLink{Protocol: "tt", User: "alice", Host: "1.2.3.4", Port: 443, Outbound: &link.Outbound{Type: "tt", Settings: map[string]any{
		"address": "1.2.3.4", "port": 443, "username": "alice",
		"hostname": "vpn.example.com", "customSni": "front.example.com", "password": `p"w`, "hasIPv6": true,
		"certificate": schema.ExampleCertPEM, "upstreamProtocol": "http3", "skipVerification": false,
		"clientRandom": "ab/ff", "dnsUpstreams": []any{"tls://1.1.1.1"}, "antiDpi": true,
	}}}
	_, doc := renderOne(t, c, l, testIngress)
	golden(t, "trusttunnel.toml", doc)
	for _, line := range []string{`killswitch_enabled = true`, `address = "127.0.0.1:40001"`, `username = "kudzu"`, `password = "pw"`, `password = "p\"w"`} {
		if !strings.Contains(string(doc), line) {
			t.Errorf("rendered document lacks %q:\n%s", line, doc)
		}
	}
}

func TestPlaceRefusesInvalidLinks(t *testing.T) {
	c, err := Load(config.CoresConfig{})
	if err != nil {
		t.Fatal(err)
	}
	for _, ob := range []*link.Outbound{
		{Type: "bogus", Settings: map[string]any{"address": "h", "port": 1}},
		{Type: "vless", Settings: map[string]any{"address": "h", "port": 1}},                         // no id
		{Type: "vless", Settings: map[string]any{"address": "h", "port": 0, "id": "u"}},              // no port
		{Type: "shadowsocks", Settings: map[string]any{"address": "h", "port": 1, "password": "pw"}}, // no method
	} {
		if _, err := c.Place(ob); err == nil {
			t.Errorf("%+v placed", ob)
		}
	}
	for _, raw := range []string{
		"bogus://h:1",
		"vless://h:1",
		"vless://u@h",
		"ss://cHc@h:1", // "pw": no method
	} {
		if _, err := c.ParseLink(raw); err == nil {
			t.Errorf("%s parsed", raw)
		}
	}
}

func vmessBody(t *testing.T) string {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"v": "2", "ps": "vm", "add": "v.example.com", "port": "443", "id": "11111111-2222-3333-4444-555555555555",
		"aid": "0", "net": "ws", "path": "/vm", "host": "v.example.com", "tls": "tls", "sni": "v.example.com"})
	return b64(b)
}

func jsonEqual(t *testing.T, a, b []byte) bool {
	t.Helper()
	var x, y any
	if err := json.Unmarshal(a, &x); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &y); err != nil {
		t.Fatal(err)
	}
	return reflect.DeepEqual(x, y)
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// A relayed hop dials the relay port and keeps the server's name for TLS and
// the transport host.
func TestRelayedKeepsServerName(t *testing.T) {
	c, err := Load(config.CoresConfig{})
	if err != nil {
		t.Fatal(err)
	}
	l := parseOne(t, c, "vless://11111111-2222-3333-4444-555555555555@w.example.com:443?security=tls&type=ws&path=/ws#ws")
	p, err := c.Place(l.Outbound)
	if err != nil {
		t.Fatal(err)
	}
	r := p.Relayed(40123)
	if h, port := r.Server(); h != "127.0.0.1" || port != 40123 {
		t.Fatalf("relayed server = %s:%d", h, port)
	}
	if h, port := p.Server(); h != "w.example.com" || port != 443 {
		t.Fatalf("original mutated: %s:%d", h, port)
	}
	doc := string(render(t, r, testIngress))
	for _, want := range []string{`"address":"127.0.0.1"`, `"port":40123`, `"serverName":"w.example.com"`, `"Host":"w.example.com"`} {
		if !strings.Contains(strings.ReplaceAll(doc, " ", ""), want) {
			t.Errorf("relayed document lacks %s:\n%s", want, doc)
		}
	}
}
