package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kudzu/internal/bundle"
	"kudzu/internal/config"
	"kudzu/internal/cores"
)

// A core built into a bundle installs from it with its server gone.
func TestBundleRoundTrip(t *testing.T) {
	asset := []byte("#!/bin/sh\necho fake core\n")
	sum := sha256.Sum256(asset)
	hits := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.URL.Path == "/fake-v1.0.0" {
			w.Write(asset)
			return
		}
		http.NotFound(w, r)
	}))
	// Core source URLs are https; the download path uses the default client.
	prev := http.DefaultClient.Transport
	http.DefaultClient.Transport = srv.Client().Transport
	t.Cleanup(func() { http.DefaultClient.Transport = prev })
	plat := cores.Platform()
	arch := plat[strings.Index(plat, "/")+1:]
	manifest := fmt.Sprintf(`apiVersion: kudzu/v1alpha1
kind: Core
metadata: {name: fake}
spec:
  version: v1.0.0
  platforms:
    %s: {arch: %s, sha256: %q}
  source:
    url: "%s/fake-{{.Version}}"
    archive: {format: raw}
  boot:
    args: ["{{.Paths.ConfigPath}}"]
    config: {file: fake.json, format: json}
---
apiVersion: kudzu/v1alpha1
kind: CoreConfig
metadata: {name: fake}
spec:
  core: fake
  coreVersions: ">=1.0"
  outboundTypes:
    fake:
      description: Fake.
      settingsSchema:
        type: object
        properties:
          address: {type: string, x-kudzu-role: dialAddress}
          port: {type: integer, minimum: 1, maximum: 65535, x-kudzu-role: dialPort}
      template: out
  routing: {template: route}
  ingress: {template: in}
  templates: |
    {{- define "document" -}}
    {"in": [{{.Fragments.Ingress}}], "out": [{{.Fragments.Outbounds}}]}
    {{- end}}
    {{- define "out" -}}{"a": 1}{{- end}}
    {{- define "route" -}}{{- end}}
    {{- define "in" -}}{"u": {{quote .Ingress.User}}}{{- end}}
`, plat, arch, hex.EncodeToString(sum[:]), srv.URL)
	dir := t.TempDir()
	mf := filepath.Join(dir, "fake.yaml")
	os.WriteFile(mf, []byte(manifest), 0o600)
	zip := filepath.Join(dir, "bundle.zip")
	if err := bundleBuildCmd([]string{"--core-file", mf, "--core", "fake", "--platform", plat, "--zip", zip}); err != nil {
		t.Fatal(err)
	}
	srv.Close()
	if hits != 1 {
		t.Fatalf("%d requests, want the one asset", hits)
	}

	b, err := bundle.Open(zip)
	if err != nil || b == nil {
		t.Fatalf("open: %v", err)
	}
	defer b.Close()
	m := b.Manifest()
	if len(m.Cores) != 1 || m.Cores[0].Name != "fake" || m.Cores[0].SHA256 != hex.EncodeToString(sum[:]) || !strings.Contains(m.Cores[0].Manifest, "kind: CoreConfig") {
		t.Fatalf("manifest cores = %+v", m.Cores)
	}

	bundle.Use(b)
	t.Cleanup(func() { bundle.Use(nil) })
	cat, err := cores.Load(config.CoresConfig{Files: []string{mf}})
	if err != nil {
		t.Fatal(err)
	}
	e, _ := cat.Entry("fake")
	bin, err := cores.EnsureBinary(t.TempDir(), "fake", e.Spec)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(bin)
	if err != nil || string(got) != string(asset) {
		t.Fatalf("installed %q, %v", got, err)
	}
}
