package cores

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kudzu/internal/config"
	"kudzu/internal/link"
)

// sysManifest is a system tunnel core: the host's "vpnc-fake", whose
// version the probe reads, launched with extra args and a password on stdin.
const sysManifest = `apiVersion: kudzu/v1alpha1
kind: Core
metadata: {name: vpn}
spec:
  source:
    system:
      names: [vpnc-fake]
      version: {args: [--version], regex: 'vpnc-fake v([0-9.]+)'}
  boot:
    args: [--config, "{{.Paths.ConfigPath}}"]
    config: {file: vpn.conf, format: text}
    tunnel: netns
    readyTimeout: 45s
---
apiVersion: kudzu/v1alpha1
kind: CoreConfig
metadata: {name: vpn}
spec:
  core: vpn
  coreVersions: ">=2.0"
  outboundTypes:
    vless:
      settingsSchema:
        type: object
        required: [address, port]
        properties:
          address: {type: string, minLength: 1, x-kudzu-role: dialAddress}
          port: {type: integer, minimum: 1, maximum: 65535, x-kudzu-role: dialPort}
          id: {type: string, x-kudzu-secret: true}
          flow: {type: string, format: text}
      template: out
  launch: {args: args, stdin: stdin}
  templates: |
    {{- define "document" -}}
    {{.Fragments.Outbounds}}
    script={{.Hook}}
    {{- end}}
    {{- define "out" -}}server={{.Outbound.DialAddress}}{{- end}}
    {{- define "args" -}}
    https://{{joinHostPort .Outbound.DialAddress .Outbound.DialPort}}/
    {{.Paths.Kudzu}}
    {{- end}}
    {{- define "stdin" -}}{{.Outbound.Settings.id}}{{- end}}
`

// fakeVPN puts an executable printing version v on a PATH of its own.
func fakeVPN(t *testing.T, v string) string {
	dir := t.TempDir()
	p := filepath.Join(dir, "vpnc-fake")
	if err := os.WriteFile(p, []byte("#!/bin/sh\necho 'vpnc-fake v"+v+" (built today)'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	return p
}

func TestSystemTunnelCore(t *testing.T) {
	c, err := Load(config.CoresConfig{Inline: []byte(sysManifest)})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(c.Describe(), "vpn system") {
		t.Fatalf("describe = %s", c.Describe())
	}
	e, _ := c.Entry("vpn")

	want := fakeVPN(t, "2.1")
	got, err := c.Binary(t.TempDir(), "vpn")
	if err != nil || got != want {
		t.Fatalf("binary = %q, %v", got, err)
	}

	fakeVPN(t, "1.9")
	if _, err := SystemBinary(e); err == nil || !strings.Contains(err.Error(), ">=2.0") {
		t.Fatalf("an old version must be refused: %v", err)
	}
	t.Setenv("PATH", t.TempDir())
	if _, err := SystemBinary(e); err == nil || !strings.Contains(err.Error(), "not installed") {
		t.Fatalf("a missing binary: %v", err)
	}

	p, err := e.place("vless", map[string]any{"address": "vpn.example", "port": 8443, "id": "secret"}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.Render(&Unit{
		Paths:    Paths{ConfigPath: "/u/vpn.conf", ConfigDir: "/u", Kudzu: "/bin/kudzu"},
		Outbound: p.View("out"),
		Hook:     "/bin/kudzu _tunhook /u/hook.sock",
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(r.Document); got != "server=vpn.example\nscript=/bin/kudzu _tunhook /u/hook.sock\n" {
		t.Fatalf("document = %q", got)
	}
	if got := strings.Join(r.Args, " "); got != "--config /u/vpn.conf https://vpn.example:8443/ /bin/kudzu" {
		t.Fatalf("args = %q", got)
	}
	if string(r.Stdin) != "secret" {
		t.Fatalf("stdin = %q", r.Stdin)
	}
}

func TestTunnelCorePairing(t *testing.T) {
	withIngress := strings.Replace(sysManifest, "  launch: {args: args, stdin: stdin}\n", "  launch: {args: args, stdin: stdin}\n  ingress: {template: out}\n  routing: {template: out}\n", 1)
	if _, err := Load(config.CoresConfig{Inline: []byte(withIngress)}); err == nil || !strings.Contains(err.Error(), "tunnel core") {
		t.Fatalf("a tunnel core's CoreConfig must not render an ingress: %v", err)
	}
	notTunnel := strings.Replace(sysManifest, "    tunnel: netns\n", "", 1)
	if _, err := Load(config.CoresConfig{Inline: []byte(notTunnel)}); err == nil || !strings.Contains(err.Error(), "required") {
		t.Fatalf("a core with its own ingress must render one: %v", err)
	}
	withURL := strings.Replace(sysManifest, "  source:\n", "  source:\n    url: https://example.com/x\n", 1)
	if _, err := Load(config.CoresConfig{Inline: []byte(withURL)}); err == nil || !strings.Contains(err.Error(), "system core has no") {
		t.Fatalf("a system source takes no url: %v", err)
	}
	badTunnel := strings.Replace(sysManifest, "tunnel: netns", "tunnel: tap", 1)
	if _, err := Load(config.CoresConfig{Inline: []byte(badTunnel)}); err == nil {
		t.Fatal("an unknown tunnel mode must be refused")
	}
}

// renderVPN places a link on its default core and renders it relayed or not.
func renderVPN(t *testing.T, raw string, relay uint16) (*Rendered, string) {
	t.Helper()
	c, err := Load(config.CoresConfig{})
	if err != nil {
		t.Fatal(err)
	}
	l, err := link.ParseLink(raw)
	if err != nil {
		t.Fatal(err)
	}
	ob, err := l.Outbound()
	if err != nil {
		t.Fatal(err)
	}
	p, err := c.Place(ob)
	if err != nil {
		t.Fatal(err)
	}
	if relay != 0 {
		p = p.Relayed(relay)
	}
	r, err := p.Entry.Render(&Unit{
		Paths:    Paths{ConfigPath: "/u/c", ConfigDir: "/u", Kudzu: "/bin/kudzu"},
		Outbound: p.View("proxy"),
		Hook:     "/bin/kudzu _tunhook /u/hook.sock",
	})
	if err != nil {
		t.Fatal(err)
	}
	return r, string(r.Document)
}

func TestOpenVPNDocument(t *testing.T) {
	prof := "client\nremote ignored.example 1194\ncipher AES-256-GCM\nup /bin/evil\n<ca>\nPEM\n</ca>\n"
	raw := "openvpn://alice:s3cret@vpn.example:443?proto=tcp&profile=" + base64.RawURLEncoding.EncodeToString([]byte(prof)) + "#v"
	r, doc := renderVPN(t, raw, 0)
	for _, want := range []string{"cipher AES-256-GCM\n<ca>\nPEM\n</ca>\n", "remote vpn.example 443\nproto tcp-client\n", "route-noexec\n", "up \"/bin/kudzu _tunhook /u/hook.sock\"\n", "<auth-user-pass>\nalice\ns3cret\n</auth-user-pass>\n"} {
		if !strings.Contains(doc, want) {
			t.Errorf("document lacks %q:\n%s", want, doc)
		}
	}
	if strings.Contains(doc, "evil") || strings.Contains(doc, "ignored.example") {
		t.Errorf("profile directives leaked:\n%s", doc)
	}
	if got := strings.Join(r.Args, " "); got != "--config /u/c" {
		t.Errorf("args = %q", got)
	}
	_, doc = renderVPN(t, raw, 4100)
	if !strings.Contains(doc, "remote 127.0.0.1 4100\n") {
		t.Errorf("relayed document:\n%s", doc)
	}
}

func TestOpenConnectDocument(t *testing.T) {
	raw := "openconnect://bob:pw@vpn.example:8443/staff?group=eng&servercert=sha256:abcd#oc"
	r, doc := renderVPN(t, raw, 0)
	if want := "protocol=anyconnect\nnon-inter\nscript=/bin/kudzu _tunhook /u/hook.sock\nuser=bob\npasswd-on-stdin\nauthgroup=eng\nservercert=sha256:abcd\n"; doc != want {
		t.Errorf("document = %q", doc)
	}
	if got := strings.Join(r.Args, " "); got != "--config=/u/c https://vpn.example:8443/staff" {
		t.Errorf("args = %q", got)
	}
	if string(r.Stdin) != "pw\n" {
		t.Errorf("stdin = %q", r.Stdin)
	}
	// Relayed, the URL keeps the server's name and resolves it to the relay.
	r, doc = renderVPN(t, raw, 4200)
	if !strings.Contains(doc, "resolve=vpn.example:127.0.0.1\n") || r.Args[1] != "https://vpn.example:4200/staff" {
		t.Errorf("relayed: %q %q", doc, r.Args)
	}
}
