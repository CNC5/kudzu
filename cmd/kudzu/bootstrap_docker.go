package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"kudzu/internal/config"
	"net"
	"os"
	"path/filepath"
	"strings"
)

const (
	daemonJSONPath  = "/etc/docker/daemon.json"
	runtimeConfPath = "/etc/kudzu/runtime.json"
	runtimeBinPath  = "/usr/local/bin/kudzu"
	dockerBridgeGW  = "172.17.0.1"
)

func bootstrapDockerCmd(args []string) {
	fs := flag.NewFlagSet("bootstrap docker", flag.ExitOnError)
	root       := fs.String("root", "", "host root prefix (for installer container use: --root /host)")
	configPath := fs.String("config", "config.yaml", "path to kudzu config file")
	fs.Parse(args)

	if err := runBootstrapDocker(*root, *configPath); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	fmt.Println("Done. Next steps:")
	fmt.Println("")
	fmt.Println("  1. Copy kudzu to", runtimeBinPath)
	fmt.Println("     sudo cp kudzu", runtimeBinPath)
	fmt.Println("")
	fmt.Println("  2. Restart Docker to pick up the new runtime:")
	fmt.Println("     sudo systemctl restart docker")
	fmt.Println("")
	fmt.Println("  3. Use the runtime for any container:")
	fmt.Println("     docker run --runtime=kudzu <image>")
}

// runBootstrapDocker writes Docker daemon config and the kudzu runtime conf.
// root is prepended to all write paths. When root is non-empty, ~/.docker/config.json
// is skipped (no meaningful host-user home to prefix in a container context).
func runBootstrapDocker(root, kudzuConfigPath string) error {
	cfg, err := config.Load(kudzuConfigPath)
	if err != nil {
		return fmt.Errorf("failed to load kudzu config %q: %w", kudzuConfigPath, err)
	}

	httpL := cfg.FirstListener(config.ListenerHTTP)
	if httpL == nil {
		return fmt.Errorf("docker integration needs an http listener enabled in %q", kudzuConfigPath)
	}
	// Containers reach kudzu over the bridge, never over its loopback.
	socksL := containerSocksListener(cfg)
	if socksL == nil {
		return fmt.Errorf("docker integration needs a socks listener containers can reach in %q: add one on %s:1080 (or 0.0.0.0:1080); a loopback one is unreachable from containers", kudzuConfigPath, dockerBridgeGW)
	}
	httpAddr, socksAddr := httpL.Listen, socksL.Listen
	httpHost, httpPort, err := net.SplitHostPort(httpAddr)
	if err != nil {
		return fmt.Errorf("invalid http listen address %q: %w", httpAddr, err)
	}
	socks5Host, socks5Port, err := net.SplitHostPort(socksAddr)
	if err != nil {
		return fmt.Errorf("invalid socks listen address %q: %w", socksAddr, err)
	}

	// Resolve addresses for two audiences:
	//   daemonHTTP  — used by the Docker daemon itself (runs on host → loopback is fine)
	//   containerHTTP / containerSocks5 — used by containers (must reach host via bridge GW)
	daemonHTTP      := net.JoinHostPort(hostAddr(httpHost), httpPort)
	containerHTTP   := net.JoinHostPort(containerAddr(httpHost), httpPort)
	containerSocks5 := net.JoinHostPort(containerAddr(socks5Host), socks5Port)

	if err := writeDaemonJSON(root+daemonJSONPath, daemonHTTP, containerHTTP); err != nil {
		return err
	}

	if root == "" {
		if err := cleanupDockerConfigJSON(containerHTTP); err != nil {
			return err
		}
	} else {
		fmt.Println("skipped ~/.docker/config.json (not applicable with --root)")
	}

	// The sidecar (the kudzu binary, run as an OCI hook on the host) resolves
	// its xray through this config's core catalog. Record the config's path
	// as the host sees it.
	hostConfig, err := filepath.Abs(kudzuConfigPath)
	if err != nil {
		return fmt.Errorf("resolve config path %q: %w", kudzuConfigPath, err)
	}
	if root != "" {
		if rel, ok := strings.CutPrefix(hostConfig, filepath.Clean(root)); ok && strings.HasPrefix(rel, "/") {
			hostConfig = rel
		} else {
			hostConfig = systemdConfigDest
		}
	}

	if err := writeRuntimeConf(root+runtimeConfPath, containerSocks5, hostConfig); err != nil {
		return err
	}
	return nil
}

// containerSocksListener returns the first enabled socks listener that is
// not bound to loopback, or nil.
func containerSocksListener(cfg *config.Config) *config.ListenerConfig {
	for i := range cfg.Listeners {
		l := &cfg.Listeners[i]
		if !l.IsEnabled() || l.Type != config.ListenerSOCKS {
			continue
		}
		host, _, err := net.SplitHostPort(l.Listen)
		if err != nil || isLoopbackHost(host) {
			continue
		}
		return l
	}
	return nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// hostAddr maps a listen bind address to the address the Docker daemon (a host
// process) should use to reach kudzu.
// 0.0.0.0 → 127.0.0.1 (loopback is fine for host processes)
// anything else → unchanged
func hostAddr(host string) string {
	if ip := net.ParseIP(host); ip != nil && ip.IsUnspecified() {
		return "127.0.0.1"
	}
	return host
}

// containerAddr maps a listen bind address to one reachable from inside Docker
// containers via the default bridge gateway.
// 0.0.0.0 or 127.x → dockerBridgeGW
// anything else → unchanged
func containerAddr(host string) string {
	ip := net.ParseIP(host)
	if ip != nil && (ip.IsUnspecified() || ip.IsLoopback()) {
		return dockerBridgeGW
	}
	return host
}

// writeDaemonJSON merges kudzu runtime and proxy settings into the given path.
// daemonHTTP is used for the daemon's own pulls; it's a host-reachable address.
// containerHTTP is written to the proxies block that is forwarded to containers.
func writeDaemonJSON(path, daemonHTTP, containerHTTP string) error {
	m, err := readJSONFile(path)
	if err != nil {
		return fmt.Errorf("reading %s: %w", path, err)
	}

	// Register kudzu runtime.
	runtimes, _ := m["runtimes"].(map[string]any)
	if runtimes == nil {
		runtimes = make(map[string]any)
	}
	runtimes["kudzu"] = map[string]any{"path": runtimeBinPath, "runtimeArgs": []string{"runtime"}}
	m["runtimes"] = runtimes

	// Daemon-level proxy (for docker pull) — Docker daemon is a host process,
	// so daemonHTTP uses 127.0.0.1 rather than the bridge gateway.
	m["proxies"] = map[string]any{
		"http-proxy":  "http://" + daemonHTTP,
		"https-proxy": "http://" + daemonHTTP,
		"no-proxy":    "localhost,127.0.0.1,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16",
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("creating %s: %w", filepath.Dir(path), err)
	}
	if err := writeJSONFile(path, m); err != nil {
		return fmt.Errorf("writing %s: %w", path, err)
	}
	fmt.Println("updated", path)
	return nil
}

// cleanupDockerConfigJSON removes the container-level proxy injection that
// earlier kudzu versions wrote to ~/.docker/config.json. Docker injects those
// settings as HTTP_PROXY env vars into every container the CLI creates —
// regardless of runtime — pointing at httpAddr (the bridge gateway). kudzu now
// proxies transparently through the runtime TUN, so this injection is obsolete:
// for kudzu-runtime containers it is stripped anyway, and for containers run
// without the kudzu runtime it points at an address they can't reach and breaks
// plain "docker run". Only the entry matching our injected address is removed.
func cleanupDockerConfigJSON(httpAddr string) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return fmt.Errorf("finding home dir: %w", err)
	}
	path := filepath.Join(home, ".docker", "config.json")

	m, err := readJSONFile(path)
	if err != nil {
		return fmt.Errorf("reading %s: %w", path, err)
	}
	proxies, ok := m["proxies"].(map[string]any)
	if !ok {
		return nil
	}
	if def, ok := proxies["default"].(map[string]any); ok {
		if def["httpProxy"] == "http://"+httpAddr || def["httpsProxy"] == "http://"+httpAddr {
			delete(proxies, "default")
		}
	}
	if len(proxies) == 0 {
		delete(m, "proxies")
	} else {
		m["proxies"] = proxies
	}

	if err := writeJSONFile(path, m); err != nil {
		return fmt.Errorf("writing %s: %w", path, err)
	}
	fmt.Println("removed container proxy injection from", path)
	return nil
}

// writeRuntimeConf writes the runtime.json with the SOCKS5 address the sidecar's
// local xray relays proxied traffic to, and the kudzu config whose core catalog
// names the xray the sidecar execs.
func writeRuntimeConf(path, socks5Addr, kudzuConfig string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("creating %s: %w", filepath.Dir(path), err)
	}
	conf := map[string]any{"socks5_addr": socks5Addr, "kudzu_config": kudzuConfig}
	if err := writeJSONFile(path, conf); err != nil {
		return fmt.Errorf("writing %s: %w", path, err)
	}
	fmt.Println("wrote", path)
	return nil
}

// readJSONFile reads a JSON file into a map, returning an empty map if the file
// does not exist.
func readJSONFile(path string) (map[string]any, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return make(map[string]any), nil
	}
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("parsing JSON: %w", err)
	}
	return m, nil
}

// writeJSONFile atomically writes a map as indented JSON.
func writeJSONFile(path string, m map[string]any) error {
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".kudzu.tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
