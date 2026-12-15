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

func TestOpenVPNLinks(t *testing.T) {
	prof := ovpn("remote a.example 1194\nremote b.example 443 tcp\ncipher AES-256-GCM\n")
	links := ParseLinks([]string{"openvpn://?profile=" + prof + "#Two"})
	if len(links) != 2 || links[0].Host != "a.example" || links[1].Port != 443 || links[1].OpenVPN.Proto != "tcp" || links[1].Name != "Two" {
		t.Fatalf("expanded: %+v", links)
	}
	// Each expanded link's Raw names its one server, and parses back to it.
	back, err := ParseLink(links[1].Raw)
	if err != nil || back.Host != "b.example" || back.Port != 443 || back.OpenVPN.Proto != "tcp" || back.Name != "Two" || back.OpenVPN.Profile != "cipher AES-256-GCM\n" {
		t.Fatalf("round trip: %+v %v", back, err)
	}

	l, err := ParseLink("openvpn://alice:pw@vpn.example:1195?proto=tcp&profile=" + prof)
	if err != nil {
		t.Fatal(err)
	}
	ob, err := l.Outbound()
	if err != nil {
		t.Fatal(err)
	}
	s := ob.Settings
	if ob.Type != "openvpn" || s["address"] != "vpn.example" || s["port"] != 1195 || s["proto"] != "tcp" || s["username"] != "alice" || s["password"] != "pw" || ob.Security != "" {
		t.Fatalf("outbound = %+v", ob)
	}
	for _, bad := range []string{
		"openvpn://vpn.example",
		"openvpn://?profile=" + ovpn("cipher x\n"),
		"openvpn://vpn.example?proto=sctp&profile=" + prof,
		"openvpn://%3C%2Fauth-user-pass%3E:x@vpn.example?profile=" + prof,
	} {
		if _, err := ParseLink(bad); err == nil {
			t.Errorf("%s must be refused", bad)
		}
	}
}

func TestOpenConnectLinks(t *testing.T) {
	l, err := ParseLink("oc://bob:pw@vpn.example/staff?group=eng&address=203.0.113.9&protocol=gp#Office")
	if err != nil {
		t.Fatal(err)
	}
	if l.Protocol != "openconnect" || l.Host != "203.0.113.9" || l.Port != 443 || l.Name != "Office" {
		t.Fatalf("link = %+v", l)
	}
	ob, err := l.Outbound()
	if err != nil {
		t.Fatal(err)
	}
	s := ob.Settings
	if s["hostname"] != "vpn.example" || s["path"] != "staff" || s["protocol"] != "gp" || s["group"] != "eng" || s["password"] != "pw" {
		t.Fatalf("settings = %+v", s)
	}
	if l, _ := ParseLink("openconnect://vpn.example:8443"); l == nil || l.OpenConnect.Protocol != "anyconnect" || l.Port != 8443 {
		t.Fatalf("defaults: %+v", l)
	}
	for _, bad := range []string{"openconnect:///x", "openconnect://h?protocol=ipsec", "oc://h:0"} {
		if _, err := ParseLink(bad); err == nil {
			t.Errorf("%s must be refused", bad)
		}
	}
}
