package link

import "testing"

func TestParseURI(t *testing.T) {
	u, ok := ParseURI(" vless://id:pw@[2001:db8::1]:443/p?type=ws&port=1&port=2#My%20Name ")
	if !ok || u.Scheme != "vless" || u.User != "id" || u.Password != "pw" || u.Host != "2001:db8::1" || u.Port != 443 || !u.HasPort ||
		u.Path != "/p" || u.Q["type"] != "ws" || len(u.Query["port"]) != 2 || u.Name != "My Name" ||
		u.Body != "id:pw@[2001:db8::1]:443/p?type=ws&port=1&port=2" || u.Raw != "vless://id:pw@[2001:db8::1]:443/p?type=ws&port=1&port=2#My%20Name" {
		t.Fatalf("uri = %+v", u)
	}
	// Not a URL: the body is still there for a template to decode.
	u, ok = ParseURI("vmess://a b%zz#n")
	if !ok || u.Body != "a b%zz" || u.Host != "" || u.Name != "n" {
		t.Fatalf("uri = %+v", u)
	}
	if _, ok := ParseURI("no scheme"); ok {
		t.Fatal("a link without a scheme must not parse")
	}
}

func TestKey(t *testing.T) {
	a := &ProxyLink{Protocol: "trojan", User: "pw", Host: "b.example.com", Port: 8443, Name: "One"}
	b := &ProxyLink{Protocol: "trojan", User: "pw", Host: "b.example.com", Port: 8443, Name: "Two"}
	c := &ProxyLink{Protocol: "trojan", User: "other", Host: "b.example.com", Port: 8443}
	if a.Key() != b.Key() {
		t.Errorf("same endpoint+creds should share a key: %q vs %q", a.Key(), b.Key())
	}
	if a.Key() == c.Key() {
		t.Error("different credentials should not share a key")
	}
}

func TestField(t *testing.T) {
	l := &ProxyLink{Outbound: &Outbound{
		Settings:         map[string]any{"network": "ws", "path": "/x"},
		Security:         "tls",
		SecuritySettings: map[string]any{"serverName": "s.example", "alpn": []any{"h2", "http/1.1"}},
	}, Fields: map[string]string{"flow": "own"}}
	for k, want := range map[string]string{"network": "ws", "path": "/x", "security": "tls", "sni": "s.example", "alpn": "h2,http/1.1", "flow": "own"} {
		if got := l.Field(k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
}
