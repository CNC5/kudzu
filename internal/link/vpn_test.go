package link

import (
	"encoding/base64"
	"strings"
	"testing"
)

func ovpn(profile string) string { return base64.RawURLEncoding.EncodeToString([]byte(profile)) }

func TestSanitizeOpenVPN(t *testing.T) {
	sp, err := SanitizeOpenVPN(strings.Join([]string{
		"# a comment", "client", "dev tun", "proto tcp", "port 443",
		"remote a.example", "remote b.example 1195 udp",
		"cipher AES-256-GCM", "up /bin/sh", "plugin /lib/evil.so", "script-security 3", "management 0.0.0.0 1",
		"ca /etc/ca.crt", "<ca>", "-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----", "</ca>",
		"<connection>", "remote c.example", "</connection>",
		"<auth-user-pass>", "u", "p", "</auth-user-pass>",
		"tls-auth ta.key 1", "key-direction 1",
	}, "\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := "cipher AES-256-GCM\n<ca>\n-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n</ca>\nkey-direction 1\n"
	if sp.text != want {
		t.Errorf("text = %q", sp.text)
	}
	if len(sp.remotes) != 2 || sp.remotes[0] != (openvpnRemote{"a.example", 443, "tcp"}) || sp.remotes[1] != (openvpnRemote{"b.example", 1195, "udp"}) {
		t.Errorf("remotes = %+v", sp.remotes)
	}
	if sp.user != "u" || sp.password != "p" {
		t.Errorf("credentials = %q %q", sp.user, sp.password)
	}
	for _, bad := range []string{"<ca>\n<key>\n</ca>", "<ca>\nx", "cipher \x01"} {
		if _, err := SanitizeOpenVPN(bad); err == nil {
			t.Errorf("%q must be refused", bad)
		}
	}
}

func TestDecodeOpenVPN(t *testing.T) {
	prof := ovpn("remote a.example 1194\nremote b.example 443 tcp\ncipher AES-256-GCM\n")
	ms, err := DecodeOpenVPN("?profile="+prof, "Two")
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) != 2 || ms[0]["address"] != "a.example" || ms[1]["port"] != 443 || ms[1]["proto"] != "tcp" {
		t.Fatalf("expanded: %+v", ms)
	}
	// Each expanded server's raw names its one server (and the name), and
	// decodes back to it.
	raw := ms[1]["raw"].(string)
	if !strings.HasSuffix(raw, "#Two") {
		t.Fatalf("raw %q lacks the name", raw)
	}
	back, err := DecodeOpenVPN(strings.TrimSuffix(strings.TrimPrefix(raw, "openvpn://"), "#Two"), "")
	if err != nil || len(back) != 1 || back[0]["address"] != "b.example" || back[0]["port"] != 443 || back[0]["proto"] != "tcp" || back[0]["profile"] != "cipher AES-256-GCM\n" || back[0]["raw"] != "" {
		t.Fatalf("round trip: %+v %v", back, err)
	}

	ms, err = DecodeOpenVPN("alice:pw@vpn.example:1195?proto=tcp&profile="+prof, "")
	if err != nil {
		t.Fatal(err)
	}
	if m := ms[0]; len(ms) != 1 || m["address"] != "vpn.example" || m["port"] != 1195 || m["proto"] != "tcp" || m["username"] != "alice" || m["password"] != "pw" {
		t.Fatalf("server = %+v", ms)
	}
	for _, bad := range []string{
		"vpn.example",
		"?profile=" + ovpn("cipher x\n"),
		"vpn.example?proto=sctp&profile=" + prof,
		"%3C%2Fauth-user-pass%3E:x@vpn.example?profile=" + prof,
	} {
		if _, err := DecodeOpenVPN(bad, ""); err == nil {
			t.Errorf("%s must be refused", bad)
		}
	}
}

func TestOpenVPNFromProfile(t *testing.T) {
	links, err := OpenVPNFromProfile("remote a.example\nremote b.example 443 tcp\n", "u", "p", "Office")
	if err != nil || len(links) != 2 || !strings.HasPrefix(links[0], "openvpn://u:p@a.example:1194/") || !strings.HasSuffix(links[1], "#Office") {
		t.Fatalf("links = %q, %v", links, err)
	}
}
