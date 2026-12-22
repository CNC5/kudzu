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

// decodeTT decodes a tt:// link's endpoints.
func decodeTT(raw string) ([]ttEndpoint, error) {
	return decodeTrustTunnel(strings.TrimPrefix(raw, "tt://"))
}

func TestDecodeTrustTunnel(t *testing.T) {
	eps, err := decodeTT(baseTLV().str(ttTagName, "Office").link())
	if err != nil {
		t.Fatal(err)
	}
	e := eps[0]
	if len(eps) != 1 || e.Host != "1.2.3.4" || e.Port != 8443 || e.User != "alice" || e.Name != "Office" {
		t.Errorf("unexpected endpoint: %+v", e)
	}
	if e.Password != "s3cret" || e.Hostname != "vpn.example.com" || e.UpstreamProtocol != "http2" || !e.HasIPv6 {
		t.Errorf("unexpected tt params: %+v", e.TrustTunnelParams)
	}
}

func TestDecodeTrustTunnelOptions(t *testing.T) {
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

	eps, err := decodeTT(raw)
	if err != nil {
		t.Fatal(err)
	}
	tt := eps[0].TrustTunnelParams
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
}

func TestDecodeTrustTunnelForms(t *testing.T) {
	payload := []byte(baseTLV())
	for name, body := range map[string]string{
		"legacy no '?'": base64.RawURLEncoding.EncodeToString(payload),
		"padded":        "?" + base64.URLEncoding.EncodeToString(append(payload, 0x3f, 0x00)),
	} {
		eps, err := decodeTrustTunnel(body)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if eps[0].Host != "1.2.3.4" || eps[0].User != "alice" {
			t.Errorf("%s: unexpected endpoint %+v", name, eps[0])
		}
	}
	m, err := DecodeTrustTunnel(strings.TrimPrefix(baseTLV().str(ttTagName, "Embedded").link(), "tt://"), "Frag Name")
	if err != nil || m[0]["name"] != "Frag Name" {
		t.Errorf("the fragment's name should override the embedded one: %v %v", m, err)
	}
}

func TestDecodeTrustTunnelMultiAddress(t *testing.T) {
	raw := baseTLV().
		str(ttTagAddresses, "5.6.7.8").
		str(ttTagAddresses, "[2001:db8::1]:443").
		str(ttTagAddresses, "edge.example.com:9443").
		link()
	ms, err := DecodeTrustTunnel(strings.TrimPrefix(raw, "tt://"), "")
	if err != nil {
		t.Fatal(err)
	}
	want := []struct {
		host string
		port int
	}{{"1.2.3.4", 8443}, {"5.6.7.8", 443}, {"2001:db8::1", 443}, {"edge.example.com", 9443}}
	if len(ms) != len(want) {
		t.Fatalf("got %d endpoints, want %d", len(ms), len(want))
	}
	for i, w := range want {
		if ms[i]["address"] != w.host || ms[i]["port"] != w.port {
			t.Errorf("endpoint %d: got %v:%v want %s:%d", i, ms[i]["address"], ms[i]["port"], w.host, w.port)
		}
		// Each expanded endpoint's raw link must hold exactly that address.
		again, err := decodeTT(ms[i]["raw"].(string))
		if err != nil || len(again) != 1 || again[0].Host != w.host || again[0].Port != w.port {
			t.Errorf("endpoint %d: raw does not round-trip (err=%v)", i, err)
		}
	}
	if one, _ := DecodeTrustTunnel(strings.TrimPrefix(baseTLV().link(), "tt://"), ""); one[0]["raw"] != "" {
		t.Error("a single-address link keeps its own raw")
	}
}

func TestDecodeTrustTunnelErrors(t *testing.T) {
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
		if _, err := decodeTT(c.raw); err == nil {
			t.Errorf("%s: expected error", c.name)
		}
	}
}

func TestEncodeTrustTunnelRoundTrip(t *testing.T) {
	cert := testCertDER(t)
	eps, err := decodeTT(baseTLV().
		str(ttTagCustomSNI, "sni.example").
		str(ttTagCertificate, string(cert)).
		num(ttTagUpstreamProtocol, 2).
		str(ttTagName, "Named").
		str(ttTagDNSUpstreams, string(appendVarint(nil, 7))+"8.8.8.8").
		link())
	if err != nil {
		t.Fatal(err)
	}
	orig := eps[0]
	again, err := decodeTT(orig.encode())
	if err != nil {
		t.Fatal(err)
	}
	a, b := again[0], orig
	if a.Host != b.Host || a.Port != b.Port || a.User != b.User || a.Name != b.Name {
		t.Errorf("identity mismatch: %+v vs %+v", a, b)
	}
	if a.CertificatePEM != b.CertificatePEM || a.CustomSNI != b.CustomSNI || a.UpstreamProtocol != b.UpstreamProtocol ||
		strings.Join(a.DNSUpstreams, ",") != strings.Join(b.DNSUpstreams, ",") {
		t.Errorf("tt params mismatch:\n got %+v\nwant %+v", a.TrustTunnelParams, b.TrustTunnelParams)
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
