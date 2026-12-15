package cores

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kudzu/internal/config"
)

func TestDefaultsLoad(t *testing.T) {
	c, err := Load(config.CoresConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(c.Names(), ","); got != "openconnect,openvpn,trusttunnel,xray" {
		t.Fatalf("cores = %s", got)
	}
	if got := strings.Join(c.OutboundTypes(), ","); got != "openconnect,openvpn,shadowsocks,trojan,tt,vless,vmess" {
		t.Fatalf("outbound types = %s", got)
	}
	for typ, want := range map[string]string{"vless": "xray", "tt": "trusttunnel"} {
		e, err := c.Outbound(typ)
		if err != nil {
			t.Fatal(err)
		}
		if e.Name != want {
			t.Fatalf("%s placed on %s", typ, e.Name)
		}
	}
	if _, err := c.Outbound("hysteria"); err == nil {
		t.Fatal("an undeclared type must not place")
	}
	if c.Manifest("xray") == "" {
		t.Fatal("no manifest recorded for xray")
	}
}

// A file naming a default Core replaces it and its CoreConfig.
func TestFileReplacesDefault(t *testing.T) {
	m := strings.Replace(defaultManifest(t, "trusttunnel.yaml"), "kind: CoreConfig\nmetadata: {name: trusttunnel}", "kind: CoreConfig\nmetadata: {name: tt2}", 1)
	m = strings.Replace(m, "version: v1.1.7", "version: v1.2.0", 1)
	p := writeFile(t, m)
	c, err := Load(config.CoresConfig{Files: []string{p}})
	if err != nil {
		t.Fatal(err)
	}
	e, _ := c.Entry("trusttunnel")
	if e.Spec.Version != "v1.2.0" {
		t.Fatalf("version = %s", e.Spec.Version)
	}
}

func TestPreferAndAmbiguity(t *testing.T) {
	// A second core declaring vless makes the type ambiguous until
	// cores.prefer names one.
	m := defaultManifest(t, "xray.yaml")
	m = strings.ReplaceAll(m, "{name: xray}", "{name: xray2}")
	m = strings.Replace(m, "core: xray\n", "core: xray2\n", 1)
	p := writeFile(t, m)

	c, err := Load(config.CoresConfig{Files: []string{p}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Outbound("vless"); err == nil {
		t.Fatal("two declarers must be ambiguous")
	}
	c, err = Load(config.CoresConfig{Files: []string{p}, Prefer: map[string]string{"vless": "xray2"}})
	if err != nil {
		t.Fatal(err)
	}
	e, err := c.Outbound("vless")
	if err != nil || e.Name != "xray2" {
		t.Fatalf("prefer: %v, %v", e, err)
	}
	if _, err := Load(config.CoresConfig{Prefer: map[string]string{"vless": "trusttunnel"}}); err == nil {
		t.Fatal("preferring a core that does not declare the type must fail")
	}
}

func TestRefusesBadManifests(t *testing.T) {
	base := defaultManifest(t, "trusttunnel.yaml")
	for name, edit := range map[string]func(string) string{
		"unknown boot key": func(m string) string {
			return strings.Replace(m, "    args: [-c, \"{{.Paths.ConfigPath}}\"]\n", "    mode: updown\n    args: [-c]\n", 1)
		},
		"unknown schema keyword": func(m string) string {
			return strings.Replace(m, "username: {type: string}", "username: {type: string, pattern: x}", 1)
		},
		"unknown role": func(m string) string {
			return strings.Replace(m, "x-kudzu-role: dialAddress", "x-kudzu-role: dialHost", 1)
		},
		"unbounded dial port": func(m string) string {
			return strings.Replace(m, "port: {type: integer, minimum: 1, maximum: 65535, x-kudzu-role: dialPort}", "port: {type: integer, x-kudzu-role: dialPort}", 1)
		},
		"no ingress": func(m string) string {
			return strings.Replace(m, "  ingress: {template: ingress/socks}\n", "", 1)
		},
		"undefined template": func(m string) string {
			return strings.Replace(m, "template: outbound/tt", "template: outbound/nope", 1)
		},
		"broken template": func(m string) string {
			return strings.Replace(m, "anti_dpi = {{toJson $s.antiDpi}}", "anti_dpi = {{toJson $s.antiDpi.x.y}}", 1)
		},
		"version outside coreVersions": func(m string) string {
			return strings.Replace(m, `coreVersions: ">=1.1"`, `coreVersions: ">=2.0"`, 1)
		},
		"foreign apiVersion": func(m string) string {
			return strings.Replace(m, "apiVersion: kudzu/v1alpha1", "apiVersion: v1alpha1", 1)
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

func TestOperatorBinary(t *testing.T) {
	bin := writeFile(t, "#!/bin/true\n")
	c, err := Load(config.CoresConfig{Binaries: map[string]string{"xray": bin}})
	if err != nil {
		t.Fatal(err)
	}
	if p, err := c.Binary(t.TempDir(), "xray"); err != nil || p != bin {
		t.Fatalf("binary = %q, %v", p, err)
	}
	if _, err := Load(config.CoresConfig{Binaries: map[string]string{"nope": bin}}); err == nil {
		t.Fatal("a binary for an unknown core must fail")
	}
}

func defaultManifest(t *testing.T, name string) string {
	t.Helper()
	b, err := defaultsFS.ReadFile("defaults/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func writeFile(t *testing.T, s string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// Core/CoreConfig documents inline in the config load last, replacing a
// default of the same name.
func TestInlineReplacesDefault(t *testing.T) {
	m := strings.Replace(defaultManifest(t, "trusttunnel.yaml"), "version: v1.1.7", "version: v1.3.0", 1)
	c, err := Load(config.CoresConfig{Inline: []byte(m)})
	if err != nil {
		t.Fatal(err)
	}
	if e, _ := c.Entry("trusttunnel"); e.Spec.Version != "v1.3.0" {
		t.Fatalf("version = %s", e.Spec.Version)
	}
	if _, err := Load(config.CoresConfig{Inline: []byte("apiVersion: kudzu/v1alpha1\nkind: Core\nmetadata: {name: x}\nspec: {bogus: 1}\n")}); err == nil || !strings.Contains(err.Error(), "inline") {
		t.Fatalf("bad inline core: %v", err)
	}
}
