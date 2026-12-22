package coreunit

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"kudzu/internal/config"
	"kudzu/internal/cores"
	"kudzu/internal/link"
	"kudzu/internal/router"
)

// fakeManifest is a core whose binary is this test binary (see TestMain): a
// socks5 ingress that sends every connection to the outbound's server,
// whatever was asked, so the test sees the rendered outbound in action.
const fakeManifest = `apiVersion: kudzu/v1
kind: Core
metadata: {name: fake}
spec:
  version: v1.0.0
  platforms:
    linux/amd64: {arch: amd64, sha256: "0000000000000000000000000000000000000000000000000000000000000000"}
    linux/arm64: {arch: arm64, sha256: "0000000000000000000000000000000000000000000000000000000000000000"}
  source:
    url: "https://example.invalid/fake-{{.Version}}"
    archive: {format: raw}
  boot:
    args: [fake-core, "{{.Paths.ConfigPath}}"]
    config: {file: fake.json, format: json}
    stop: {signal: SIGINT, timeout: 2s}
---
apiVersion: kudzu/v1
kind: CoreConfig
metadata: {name: fake}
spec:
  core: fake
  coreVersions: ">=1.0"
  outboundTypes:
    vless:
      description: Anything.
      settingsSchema:
        type: object
        required: [address, port]
        properties:
          address: {type: string, minLength: 1, x-kudzu-role: dialAddress}
          port: {type: integer, minimum: 1, maximum: 65535, x-kudzu-role: dialPort}
          id: {type: string, x-kudzu-secret: true}
      template: out
  routing: {template: route}
  ingress: {template: in}
  templates: |
    {{- define "document" -}}
    {"ingress": [{{.Fragments.Ingress}}], "upstreams": [{{.Fragments.Outbounds}}]}
    {{- end}}
    {{- define "out" -}}
    {"server": {{quote (joinHostPort .Outbound.DialAddress .Outbound.DialPort)}}}
    {{- end}}
    {{- define "route" -}}{{- end}}
    {{- define "in" -}}
    {"listen": {{quote (joinHostPort $.Address .Ingress.Port)}}, "user": {{quote .Ingress.User}}, "pass": {{quote .Ingress.Password}}}
    {{- end}}
`

func TestMain(m *testing.M) {
	if len(os.Args) == 3 && os.Args[1] == "fake-core" {
		fakeCore(os.Args[2])
		return
	}
	os.Exit(m.Run())
}

func fakeCore(path string) {
	var doc struct {
		Ingress   []struct{ Listen, User, Pass string }
		Upstreams []struct{ Server string }
	}
	b, _ := os.ReadFile(path)
	if err := json.Unmarshal(b, &doc); err != nil || len(doc.Ingress) != 1 || len(doc.Upstreams) != 1 {
		fmt.Fprintln(os.Stderr, "bad config", err, string(b))
		os.Exit(2)
	}
	cfg := struct{ Listen, User, Pass, Server string }{doc.Ingress[0].Listen, doc.Ingress[0].User, doc.Ingress[0].Pass, doc.Upstreams[0].Server}
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		os.Exit(2)
	}
	fmt.Println("fake core serving", cfg.Listen)
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			br := bufio.NewReader(c)
			var h [2]byte
			io.ReadFull(br, h[:])
			io.ReadFull(br, make([]byte, h[1]))
			c.Write([]byte{5, 2})
			var v [2]byte
			io.ReadFull(br, v[:])
			u := make([]byte, v[1])
			io.ReadFull(br, u)
			io.ReadFull(br, v[:1])
			p := make([]byte, v[0])
			io.ReadFull(br, p)
			if string(u) != cfg.User || string(p) != cfg.Pass {
				c.Write([]byte{1, 1})
				return
			}
			c.Write([]byte{1, 0})
			// Request: ver cmd rsv atyp=domain len name port.
			var req [5]byte
			io.ReadFull(br, req[:])
			io.ReadFull(br, make([]byte, int(req[4])+2))
			up, err := net.Dial("tcp", cfg.Server)
			if err != nil {
				c.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
				return
			}
			defer up.Close()
			c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
			go io.Copy(up, br)
			io.Copy(c, up)
		}()
	}
}

func echo(t *testing.T) uint16 {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	return uint16(ln.Addr().(*net.TCPAddr).Port)
}

func TestUnitServesThroughRouter(t *testing.T) {
	self, _ := os.Executable()
	mf := filepath.Join(t.TempDir(), "fake.yaml")
	os.WriteFile(mf, []byte(fakeManifest), 0o600)
	cat, err := cores.Load(config.CoresConfig{Files: []string{mf}, Prefer: map[string]string{"vless": "fake"}, Binaries: map[string]string{"fake": self}})
	if err != nil {
		t.Fatal(err)
	}
	port := echo(t)
	p, err := cat.Place(&link.Outbound{Type: "vless", Settings: map[string]any{"address": "127.0.0.1", "port": int(port), "id": "u"}})
	if err != nil {
		t.Fatal(err)
	}
	if p.Entry.Name != "fake" {
		t.Fatalf("placed on %s", p.Entry.Name)
	}
	rt := t.TempDir()
	u, err := Start(context.Background(), Spec{Name: "hop-0", Placed: p, Binary: self, RuntimeDir: rt, Key: []byte("k")})
	if err != nil {
		t.Fatal(err)
	}
	defer u.Stop()

	r := router.New(0)
	defer r.Close()
	if err := r.Flip("main/exit", u.Target()); err != nil {
		t.Fatal(err)
	}
	c, err := r.Dial(context.Background(), router.User, "main/exit", router.Addr{Host: "example.com", Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	c.Write([]byte("through the core"))
	got := make([]byte, 16)
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "through the core" {
		t.Fatalf("%q %v", got, err)
	}

	// The config dir is private and goes with the unit.
	ents, _ := os.ReadDir(rt)
	if len(ents) != 1 {
		t.Fatalf("runtime dir = %v", ents)
	}
	st, _ := os.Stat(filepath.Join(rt, ents[0].Name(), "fake.json"))
	if st == nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("config file mode = %v", st)
	}
	u.Stop()
	select {
	case <-u.Done():
	default:
		t.Fatal("process still running after Stop")
	}
	if ents, _ := os.ReadDir(rt); len(ents) != 0 {
		t.Fatalf("config dir left behind: %v", ents)
	}
}

// A core that exits before serving fails Start instead of hanging.
func TestStartFailsWhenCoreExits(t *testing.T) {
	mf := filepath.Join(t.TempDir(), "fake.yaml")
	os.WriteFile(mf, []byte(fakeManifest), 0o600)
	cat, err := cores.Load(config.CoresConfig{Files: []string{mf}, Prefer: map[string]string{"vless": "fake"}, Binaries: map[string]string{"fake": "/bin/false"}})
	if err != nil {
		t.Fatal(err)
	}
	p, _ := cat.Place(&link.Outbound{Type: "vless", Settings: map[string]any{"address": "127.0.0.1", "port": 1, "id": "u"}})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := Start(ctx, Spec{Name: "hop-0", Placed: p, Binary: "/bin/false", RuntimeDir: t.TempDir(), Key: []byte("k")}); err == nil {
		t.Fatal("started")
	}
}
