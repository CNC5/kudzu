package link

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

// tlv is a test-only deep-link payload builder.
type tlv []byte

func (t tlv) str(tag uint64, v string) tlv {
	t = appendVarint(t, tag)
	t = appendVarint(t, uint64(len(v)))
	return append(t, v...)
}

func (t tlv) num(tag, v uint64) tlv {
	enc := appendVarint(nil, v)
	return t.str(tag, string(enc))
}

func (t tlv) boolean(tag uint64, v bool) tlv {
	if v {
		return t.str(tag, "\x01")
	}
	return t.str(tag, "\x00")
}

func (t tlv) link() string { return "tt://?" + base64.RawURLEncoding.EncodeToString(t) }

func baseTLV() tlv {
	return tlv(nil).
		num(ttTagVersion, 1).
		str(ttTagHostname, "vpn.example.com").
		str(ttTagAddresses, "1.2.3.4:8443").
		str(ttTagUsername, "alice").
		str(ttTagPassword, "s3cret")
}

func TestVarintRoundTrip(t *testing.T) {
	for _, v := range []uint64{0, 63, 64, 16383, 16384, 1<<30 - 1, 1 << 30, 1<<62 - 1} {
		enc := appendVarint(nil, v)
		got, n, err := readVarint(enc)
		if err != nil || got != v || n != len(enc) {
			t.Errorf("varint %d: got %d (n=%d, len=%d, err=%v)", v, got, n, len(enc), err)
		}
	}
	// Non-minimal encodings are legal and must decode too.
	if got, n, _ := readVarint([]byte{0x40, 0x05}); got != 5 || n != 2 {
		t.Errorf("2-byte varint 5: got %d n=%d", got, n)
	}
	if _, _, err := readVarint([]byte{0x80, 0x00}); err == nil {
		t.Error("truncated 4-byte varint: expected error")
	}
}

func TestParseTrustTunnel(t *testing.T) {
	l, err := ParseLink(baseTLV().str(ttTagName, "Office").link())
	if err != nil {
		t.Fatal(err)
	}
	if l.Protocol != "tt" || l.Host != "1.2.3.4" || l.Port != 8443 || l.User != "alice" || l.Name != "Office" {
		t.Errorf("unexpected link: %+v", l)
	}
	if l.TT.Password != "s3cret" || l.TT.Hostname != "vpn.example.com" || l.TT.UpstreamProtocol != "http2" || !l.TT.HasIPv6 {
		t.Errorf("unexpected tt params: %+v", l.TT)
	}
	if l.Params.Security != "tls" || l.Params.SNI != "vpn.example.com" || l.Params.ALPN != "h2" {
		t.Errorf("unexpected generic params: %+v", l.Params)
	}
}

func TestParseTrustTunnelOptions(t *testing.T) {
	cert := testCertDER(t)
	raw := baseTLV().
		num(ttTagVersion, 2). // last occurrence wins
		str(ttTagCustomSNI, "cdn.example.net").
		boolean(ttTagHasIPv6, false).
		boolean(ttTagSkipVerification, true).
		str(ttTagCertificate, string(cert)+string(cert)).
		num(ttTagUpstreamProtocol, 2).
		boolean(ttTagAntiDPI, true).
		str(ttTagClientRandom, "abcd/ffff").
		str(ttTagDNSUpstreams, string(appendVarint(nil, 7))+"8.8.8.8"+string(appendVarint(nil, 13))+"tls://1.1.1.1").
		str(0x3f, "future field"). // unknown tag: ignored
		link()

	l, err := ParseLink(raw)
	if err != nil {
		t.Fatal(err)
	}
	tt := l.TT
	if tt.CustomSNI != "cdn.example.net" || tt.HasIPv6 || !tt.SkipVerify || !tt.AntiDPI ||
		tt.UpstreamProtocol != "http3" || tt.ClientRandom != "abcd/ffff" {
		t.Errorf("unexpected tt params: %+v", tt)
	}
	if strings.Join(tt.DNSUpstreams, ",") != "8.8.8.8,tls://1.1.1.1" {
		t.Errorf("dns upstreams: %q", tt.DNSUpstreams)
	}
	if n := strings.Count(tt.CertificatePEM, "BEGIN CERTIFICATE"); n != 2 {
		t.Errorf("expected 2 PEM certs, got %d", n)
	}
	blk, _ := pem.Decode([]byte(tt.CertificatePEM))
	if blk == nil || string(blk.Bytes) != string(cert) {
		t.Error("PEM does not round-trip to the original DER")
	}
	if l.Params.SNI != "cdn.example.net" || l.Params.ALPN != "h3" {
		t.Errorf("generic params: %+v", l.Params)
	}
}

func TestParseTrustTunnelForms(t *testing.T) {
	payload := []byte(baseTLV())
	cases := []struct {
		name string
		raw  string
	}{
		{"legacy no '?'", "tt://" + base64.RawURLEncoding.EncodeToString(payload)},
		{"padded", "tt://?" + base64.URLEncoding.EncodeToString(append(payload, 0x3f, 0x00))},
		{"fragment", baseTLV().link() + "#Frag%20Name"},
	}
	for _, c := range cases {
		l, err := ParseLink(c.raw)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if l.Host != "1.2.3.4" || l.User != "alice" {
			t.Errorf("%s: unexpected link %+v", c.name, l)
		}
	}
	l, _ := ParseLink(baseTLV().str(ttTagName, "Embedded").link() + "#Frag%20Name")
	if l.Name != "Frag Name" {
		t.Errorf("fragment should override embedded name, got %q", l.Name)
	}
}

func TestParseTrustTunnelMultiAddress(t *testing.T) {
	raw := baseTLV().
		str(ttTagAddresses, "5.6.7.8").
		str(ttTagAddresses, "[2001:db8::1]:443").
		str(ttTagAddresses, "edge.example.com:9443").
		link()
	links := ParseLinks([]string{raw})
	want := []struct {
		host string
		port int
	}{{"1.2.3.4", 8443}, {"5.6.7.8", 443}, {"2001:db8::1", 443}, {"edge.example.com", 9443}}
	if len(links) != len(want) {
		t.Fatalf("got %d links, want %d", len(links), len(want))
	}
	for i, w := range want {
		if links[i].Host != w.host || links[i].Port != w.port {
			t.Errorf("link %d: got %s:%d want %s:%d", i, links[i].Host, links[i].Port, w.host, w.port)
		}
		// Each expanded link's Raw must round-trip to exactly that address.
		again, err := parseAll(links[i].Raw)
		if err != nil || len(again) != 1 || again[0].Key() != links[i].Key() {
			t.Errorf("link %d: Raw does not round-trip (err=%v)", i, err)
		}
	}
	if first, _ := ParseLink(raw); first.Host != "1.2.3.4" {
		t.Errorf("ParseLink should return the first address, got %s", first.Host)
	}
}

func TestParseTrustTunnelErrors(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{"missing hostname", tlv(nil).str(ttTagAddresses, "1.2.3.4:443").str(ttTagUsername, "u").str(ttTagPassword, "p").link()},
		{"missing addresses", tlv(nil).str(ttTagHostname, "h").str(ttTagUsername, "u").str(ttTagPassword, "p").link()},
		{"missing username", tlv(nil).str(ttTagHostname, "h").str(ttTagAddresses, "1.2.3.4:443").str(ttTagPassword, "p").link()},
		{"missing password", tlv(nil).str(ttTagHostname, "h").str(ttTagAddresses, "1.2.3.4:443").str(ttTagUsername, "u").link()},
		{"subscription only", tlv(nil).num(ttTagVersion, 2).str(ttTagSubscriptionURL, "https://example.com/sub").link()},
		{"future version", baseTLV().num(ttTagVersion, 3).link()},
		{"bad upstream", baseTLV().num(ttTagUpstreamProtocol, 9).link()},
		{"bad bool", baseTLV().str(ttTagSkipVerification, "\x02").link()},
		{"truncated value", "tt://?" + base64.RawURLEncoding.EncodeToString([]byte{0x01, 0x10, 'a'})},
		{"bad base64", "tt://?!!!"},
		{"bad port", baseTLV().str(ttTagAddresses, "host:99999").link()},
	}
	for _, c := range cases {
		if _, err := ParseLink(c.raw); err == nil {
			t.Errorf("%s: expected error", c.name)
		}
	}
}

func TestEncodeTrustTunnelRoundTrip(t *testing.T) {
	cert := testCertDER(t)
	orig, err := ParseLink(baseTLV().
		str(ttTagCustomSNI, "sni.example").
		str(ttTagCertificate, string(cert)).
		num(ttTagUpstreamProtocol, 2).
		str(ttTagName, "Named").
		str(ttTagDNSUpstreams, string(appendVarint(nil, 7))+"8.8.8.8").
		link())
	if err != nil {
		t.Fatal(err)
	}
	again, err := ParseLink(EncodeTrustTunnel(orig))
	if err != nil {
		t.Fatal(err)
	}
	if again.Key() != orig.Key() || again.Name != orig.Name {
		t.Errorf("identity mismatch: %+v vs %+v", again, orig)
	}
	a, b := *again.TT, *orig.TT
	if a.CertificatePEM != b.CertificatePEM || a.CustomSNI != b.CustomSNI || a.UpstreamProtocol != b.UpstreamProtocol ||
		strings.Join(a.DNSUpstreams, ",") != strings.Join(b.DNSUpstreams, ",") {
		t.Errorf("tt params mismatch:\n got %+v\nwant %+v", a, b)
	}
}

func testCertDER(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test"},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}
