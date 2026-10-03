package link

import "testing"

func TestParseLinkSchemes(t *testing.T) {
	cases := []struct {
		raw                      string
		protocol, host, user, nm string
		port                     int
	}{
		{"vless://uuid-1@a.example.com:443?security=reality&sni=x.com&pbk=KEY#Alpha", "vless", "a.example.com", "uuid-1", "Alpha", 443},
		{"trojan://pw@b.example.com:8443?security=tls#Beta", "trojan", "b.example.com", "pw", "Beta", 8443},
		{"ss://YWVzLTI1Ni1nY206c2VjcmV0@c.example.com:8388#Gamma", "ss", "c.example.com", "secret", "Gamma", 8388},
	}
	for _, c := range cases {
		l, err := ParseLink(c.raw)
		if err != nil {
			t.Errorf("%s: %v", c.raw, err)
			continue
		}
		if l.Protocol != c.protocol || l.Host != c.host || l.User != c.user || l.Name != c.nm || l.Port != c.port || l.Raw != c.raw {
			t.Errorf("%s: unexpected %+v", c.raw, l)
		}
	}
	if _, err := ParseLink("socks://x@y:1"); err == nil {
		t.Error("unsupported scheme: expected error")
	}
}

func TestKey(t *testing.T) {
	a, _ := ParseLink("trojan://pw@b.example.com:8443#One")
	b, _ := ParseLink("trojan://pw@b.example.com:8443?security=tls#Two")
	c, _ := ParseLink("trojan://other@b.example.com:8443")
	if a.Key() != b.Key() {
		t.Errorf("same endpoint+creds should share a key: %q vs %q", a.Key(), b.Key())
	}
	if a.Key() == c.Key() {
		t.Error("different credentials should not share a key")
	}
}
