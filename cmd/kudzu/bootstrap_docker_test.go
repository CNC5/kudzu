package main

import (
	"encoding/json"
	"kudzu/internal/config"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const bootstrapDockerConfig = `apiVersion: kudzu/v1
kind: NodeConfig
metadata:
  name: test
spec:
  subscriptions:
    - url: https://example.com/sub
  listeners:
    - type: http
      listen: "127.0.0.1:8080"
    - type: socks
      listen: "127.0.0.1:1080"
`

func writeBootstrapConfig(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func runtimeSocks(t *testing.T, root string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(root, runtimeConfPath))
	if err != nil {
		t.Fatal(err)
	}
	var conf struct {
		Socks5Addr string `json:"socks5_addr"`
	}
	if err := json.Unmarshal(data, &conf); err != nil {
		t.Fatal(err)
	}
	return conf.Socks5Addr
}

func TestBootstrapDockerRefusesLoopbackSocks(t *testing.T) {
	root := t.TempDir()
	err := runBootstrapDocker(root, writeBootstrapConfig(t, bootstrapDockerConfig))
	if err == nil || !strings.Contains(err.Error(), "socks listener containers can reach") {
		t.Fatalf("want a refusal for a loopback-only socks listener, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, runtimeConfPath)); !os.IsNotExist(err) {
		t.Fatalf("runtime.json written despite the refusal: %v", err)
	}
}

func TestBootstrapDockerUnspecifiedSocks(t *testing.T) {
	root := t.TempDir()
	cfg := bootstrapDockerConfig + `    - name: lan
      type: socks
      listen: "0.0.0.0:1081"
`
	if err := runBootstrapDocker(root, writeBootstrapConfig(t, cfg)); err != nil {
		t.Fatal(err)
	}
	if got := runtimeSocks(t, root); got != dockerBridgeGW+":1081" {
		t.Fatalf("socks5_addr = %q, want %s:1081", got, dockerBridgeGW)
	}
}

func TestBootstrapDockerSkeleton(t *testing.T) {
	root := t.TempDir()
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := writeSkeletonConfig(p, p); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(p)
	if err != nil {
		t.Fatalf("skeleton does not load: %v", err)
	}
	if containerSocksListener(cfg) == nil {
		t.Fatal("skeleton has no container-reachable socks listener")
	}
	if err := runBootstrapDocker(root, p); err != nil {
		t.Fatal(err)
	}
	if got := runtimeSocks(t, root); got != dockerBridgeGW+":1080" {
		t.Fatalf("socks5_addr = %q, want %s:1080", got, dockerBridgeGW)
	}
}
