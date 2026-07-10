package ociruntime

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/xjasonlyu/tun2socks/v2/engine"
)

const (
	tunName         = "kudzu0"
	tunCIDR         = "198.18.0.1/15"
	runtimeConfPath = "/etc/kudzu/runtime.json"
)

type ociState struct {
	OciVersion string `json:"ociVersion"`
	ID         string `json:"id"`
	Status     string `json:"status"`
	Pid        int    `json:"pid"`
	Bundle     string `json:"bundle"`
}

type ociHook struct {
	Path string   `json:"path"`
	Args []string `json:"args,omitempty"`
}

var ociSubcmds = map[string]bool{
	"create": true, "start": true, "kill": true, "delete": true,
	"state": true, "list": true, "run": true, "pause": true,
	"resume": true, "events": true, "exec": true, "ps": true,
	"update": true, "checkpoint": true, "restore": true,
	"features": true, "spec": true,
}

// Run dispatches the runtime subcommand. args is everything after "kudzu runtime".
// Returns an exit code; 0 on success.
func Run(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: kudzu runtime <command> [args...]")
		return 1
	}

	if args[0] == "_hook" {
		if err := cmdHook(); err != nil {
			log.Print(err)
			return 1
		}
		return 0
	}
	if args[0] == "_sidecar" {
		if err := cmdSidecar(args[1:]); err != nil {
			log.Print(err)
			return 1
		}
		return 0
	}

	// Docker/containerd passes global runc flags before the subcommand.
	subcmd := ""
	for _, a := range args {
		if ociSubcmds[a] {
			subcmd = a
			break
		}
	}

	switch subcmd {
	case "create":
		if err := cmdCreate(args); err != nil {
			log.Print(err)
			return 1
		}
	default:
		execRunc(args)
	}
	return 0
}

// cmdCreate intercepts the OCI create command, optionally injects a prestart
// hook into the bundle spec, then delegates to runc.
func cmdCreate(args []string) error {
	bundlePath := ""
	for i, a := range args {
		if (a == "--bundle" || a == "-bundle") && i+1 < len(args) {
			bundlePath = args[i+1]
		}
	}
	if bundlePath == "" {
		execRunc(args)
		return nil
	}

	specPath := bundlePath + "/config.json"
	specData, err := os.ReadFile(specPath)
	if err != nil {
		execRunc(args)
		return nil
	}

	var specMap map[string]json.RawMessage
	if err := json.Unmarshal(specData, &specMap); err != nil {
		execRunc(args)
		return nil
	}

	if !hasKudzuProxy(specMap) {
		execRunc(args)
		return nil
	}

	if err := stripProxyEnv(specMap); err != nil {
		return fmt.Errorf("strip proxy env: %w", err)
	}

	if err := injectHook(specMap); err != nil {
		return fmt.Errorf("inject hook: %w", err)
	}

	newSpec, err := json.Marshal(specMap)
	if err != nil {
		return fmt.Errorf("re-marshal spec: %w", err)
	}
	if err := os.WriteFile(specPath, newSpec, 0o644); err != nil {
		return fmt.Errorf("write spec: %w", err)
	}

	execRunc(args)
	return nil
}

func hasKudzuProxy(specMap map[string]json.RawMessage) bool {
	if specMap["process"] == nil {
		return false
	}
	var proc struct {
		Env []string `json:"env"`
	}
	if err := json.Unmarshal(specMap["process"], &proc); err != nil {
		return false
	}
	for _, e := range proc.Env {
		if e == "KUDZU_PROXY=true" {
			return true
		}
	}
	return false
}

// stripProxyEnv removes *_proxy / *_PROXY environment variables from the OCI
// process spec. When KUDZU_PROXY=true the TUN provides transparent proxying;
// application-level proxy vars would bypass it and break connectivity.
func stripProxyEnv(specMap map[string]json.RawMessage) error {
	if specMap["process"] == nil {
		return nil
	}
	var proc map[string]json.RawMessage
	if err := json.Unmarshal(specMap["process"], &proc); err != nil {
		return err
	}
	if proc["env"] == nil {
		return nil
	}
	var envs []string
	if err := json.Unmarshal(proc["env"], &envs); err != nil {
		return err
	}
	filtered := envs[:0]
	for _, e := range envs {
		key := e
		if i := strings.IndexByte(e, '='); i >= 0 {
			key = e[:i]
		}
		switch strings.ToLower(key) {
		case "http_proxy", "https_proxy", "no_proxy", "all_proxy", "ftp_proxy":
			// drop — TUN handles routing transparently
		default:
			filtered = append(filtered, e)
		}
	}
	var err error
	proc["env"], err = json.Marshal(filtered)
	if err != nil {
		return err
	}
	specMap["process"], err = json.Marshal(proc)
	return err
}

func injectHook(specMap map[string]json.RawMessage) error {
	self, err := os.Executable()
	if err != nil {
		self = "/usr/local/bin/kudzu"
	}

	hook := ociHook{
		Path: self,
		Args: []string{"kudzu", "runtime", "_hook"},
	}
	hookJSON, err := json.Marshal(hook)
	if err != nil {
		return err
	}

	var hooksMap map[string]json.RawMessage
	if specMap["hooks"] != nil {
		json.Unmarshal(specMap["hooks"], &hooksMap)
	}
	if hooksMap == nil {
		hooksMap = make(map[string]json.RawMessage)
	}

	var prestart []json.RawMessage
	if hooksMap["prestart"] != nil {
		json.Unmarshal(hooksMap["prestart"], &prestart)
	}
	prestart = append([]json.RawMessage{json.RawMessage(hookJSON)}, prestart...)
	hooksMap["prestart"], err = json.Marshal(prestart)
	if err != nil {
		return err
	}
	specMap["hooks"], err = json.Marshal(hooksMap)
	return err
}

func cmdHook() error {
	var state ociState
	if err := json.NewDecoder(os.Stdin).Decode(&state); err != nil {
		return fmt.Errorf("decode OCI state: %w", err)
	}
	if state.Pid == 0 {
		return fmt.Errorf("OCI state has no pid")
	}

	socks5Addr, err := readRuntimeConf()
	if err != nil {
		return fmt.Errorf("read runtime conf: %w", err)
	}

	self, err := os.Executable()
	if err != nil {
		return fmt.Errorf("find self: %w", err)
	}

	cmd := exec.Command(self, "runtime", "_sidecar",
		"--pid", strconv.Itoa(state.Pid),
		"--socks5", socks5Addr,
	)
	cmd.Env = append(os.Environ(),
		fmt.Sprintf("_KUDZU_NETNS_PID=%d", state.Pid),
	)
	// Redirect the sidecar's output to a log file instead of inheriting the
	// hook's stderr. The sidecar is long-lived (it runs for the whole container
	// lifetime); if it held runc's hook stderr pipe open, runc would block
	// waiting for EOF on that pipe and `runc create` would hang until the
	// sidecar is killed. Writing to a file also preserves the sidecar's logs,
	// which are otherwise lost once the hook exits.
	if logf, err := os.OpenFile(sidecarLogPath(state.Pid), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640); err == nil {
		cmd.Stdout = logf
		cmd.Stderr = logf
		defer logf.Close()
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start sidecar: %w", err)
	}

	// Block container start until TUN is ready. Failing here aborts container
	// creation — intentional: a KUDZU_PROXY=true container must not start with
	// unproxied network access.
	readyFile := fmt.Sprintf("/tmp/kudzu-sidecar-%d.ready", state.Pid)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(readyFile); err == nil {
			os.Remove(readyFile)
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("sidecar did not become ready within 5s (pid=%d socks5=%s)", state.Pid, socks5Addr)
}

func cmdSidecar(args []string) error {
	var pid int
	var socks5Addr string
	for i := 0; i < len(args)-1; i++ {
		switch args[i] {
		case "--pid":
			pid, _ = strconv.Atoi(args[i+1])
		case "--socks5":
			socks5Addr = args[i+1]
		}
	}
	if pid == 0 || socks5Addr == "" {
		return fmt.Errorf("usage: _sidecar --pid <n> --socks5 <addr>")
	}

	log.SetPrefix(fmt.Sprintf("[kudzu-sidecar pid=%d] ", pid))

	// Probe the container's network namespace. prestart hooks fire during runc
	// create, BEFORE Docker attaches the veth and configures eth0/routes. The
	// absence of a default route means the network isn't configured yet.
	gwIP, origDev, routeErr := discoverDefaultRoute()

	readyFile := fmt.Sprintf("/tmp/kudzu-sidecar-%d.ready", pid)

	if routeErr == nil {
		// Network already configured (hook ran after Docker's network setup).
		// Bring up the engine and routes now so the container starts proxied.
		startEngine(socks5Addr)
		if err := setupTUNRoutes(socks5Addr, gwIP, origDev); err != nil {
			return fmt.Errorf("setup TUN routes: %w", err)
		}
		os.WriteFile(readyFile, []byte{}, 0o600)
	} else {
		// No default route yet: the hook fired during runc create. Creating the
		// kudzu0 TUN now plants a device in the netns while Docker is still
		// trying to attach the veth and configure eth0 — this stalls Docker's
		// network setup and hangs the container until the sidecar is killed.
		// So signal ready (unblocking the hook) and defer engine + TUN + route
		// setup until the default route appears, i.e. until Docker is done.
		log.Printf("no default route yet; deferring TUN setup until network is configured")
		os.WriteFile(readyFile, []byte{}, 0o600)
		go func() {
			deadline := time.Now().Add(30 * time.Second)
			for time.Now().Before(deadline) {
				gwIP, origDev, err := discoverDefaultRoute()
				if err == nil {
					startEngine(socks5Addr)
					if err := setupTUNRoutes(socks5Addr, gwIP, origDev); err != nil {
						log.Printf("setup TUN routes: %v", err)
					} else {
						log.Printf("TUN routes configured after network setup")
					}
					return
				}
				time.Sleep(100 * time.Millisecond)
			}
			log.Printf("timed out waiting for default route; container traffic will be unproxied")
		}()
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if _, err := os.Stat(fmt.Sprintf("/proc/%d", pid)); os.IsNotExist(err) {
					log.Printf("container exited, shutting down")
					cancel()
					return
				}
			}
		}
	}()

	<-ctx.Done()
	if _, err := net.InterfaceByName(tunName); err == nil {
		engine.Stop()
	}
	return nil
}

// startEngine creates the kudzu0 TUN via /dev/net/tun + TUNSETIFF, attaches
// gVisor's netstack, and starts the tun2socks forwarding goroutines. It is a
// no-op if kudzu0 already exists (a prior hook invocation created it). Must be
// called only after Docker has finished configuring the container's netns,
// otherwise the new device stalls Docker's network setup. engine.Start calls
// log.Fatalf on failure.
func startEngine(socks5Addr string) {
	if _, err := net.InterfaceByName(tunName); err == nil {
		log.Printf("%s already exists; skipping engine start", tunName)
		return
	}
	engine.Insert(&engine.Key{
		Device:     "tun://" + tunName,
		Proxy:      "socks5://" + socks5Addr,
		MTU:        1500,
		LogLevel:   "warn",
		UDPTimeout: 30 * time.Second,
	})
	engine.Start()
	log.Printf("tun2socks engine started on %s (socks5=%s)", tunName, socks5Addr)
}

// discoverDefaultRoute reads /proc/net/route (which reflects the current
// network namespace after setns) and returns the default gateway IP and
// the egress interface name.
func discoverDefaultRoute() (gwIP, ifName string, err error) {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return "", "", err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Scan() // discard header line
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 8 {
			continue
		}
		// fields[1] = Destination, fields[2] = Gateway, fields[7] = Mask (all little-endian hex)
		if fields[1] != "00000000" || fields[7] != "00000000" {
			continue
		}
		ifName = fields[0]
		gw, e := strconv.ParseUint(fields[2], 16, 32)
		if e != nil {
			return "", "", fmt.Errorf("parse gateway hex %q: %w", fields[2], e)
		}
		gwIP = fmt.Sprintf("%d.%d.%d.%d",
			byte(gw), byte(gw>>8), byte(gw>>16), byte(gw>>24))
		return gwIP, ifName, nil
	}
	return "", "", fmt.Errorf("no default route in /proc/net/route")
}

// setupTUNRoutes brings kudzu0 up, assigns its address, adds a bypass host
// route for the SOCKS5 proxy so it stays reachable via the original interface,
// and replaces the default route to send all other traffic through the TUN.
func setupTUNRoutes(socks5Addr, gwIP, origDev string) error {
	socks5Host, _, err := net.SplitHostPort(socks5Addr)
	if err != nil {
		return fmt.Errorf("parse socks5 addr %q: %w", socks5Addr, err)
	}

	for _, args := range [][]string{
		{"link", "set", tunName, "up"},
		{"addr", "add", tunCIDR, "dev", tunName},
	} {
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			// "File exists" is fine — the first sidecar invocation already
			// configured the interface; just proceed to route setup.
			if !strings.Contains(string(out), "File exists") {
				return fmt.Errorf("ip %v: %w\n%s", args, err, out)
			}
		}
	}

	// Add a host route for the SOCKS5 server so it stays reachable after the
	// default route moves to the TUN. When socks5Host == gwIP (the typical
	// Docker bridge setup), "via <gw>" would be rejected by the kernel (nexthop
	// equals destination), so use an on-link route instead.
	if origDev != "" {
		var bypassArgs []string
		if socks5Host == gwIP || gwIP == "" {
			bypassArgs = []string{"route", "add", socks5Host + "/32", "dev", origDev}
		} else {
			bypassArgs = []string{"route", "add", socks5Host + "/32", "via", gwIP, "dev", origDev}
		}
		if out, err := exec.Command("ip", bypassArgs...).CombinedOutput(); err != nil {
			// Non-fatal: the existing subnet route may already cover this host.
			log.Printf("socks5 bypass route (non-fatal): %v: %s", err, out)
		}
	}

	// Atomically replace the default route to point through the TUN.
	// "replace" issues a single netlink RTM_NEWROUTE with NLM_F_REPLACE so
	// there is no window where no default route exists.
	if out, err := exec.Command("ip", "route", "replace", "default", "dev", tunName).CombinedOutput(); err != nil {
		return fmt.Errorf("ip route replace default: %w\n%s", err, out)
	}
	return nil
}

// sidecarLogPath is where a container's sidecar writes its logs. Kept per-pid
// so concurrent containers don't interleave, and so the file can be inspected
// after the fact (the sidecar's stderr is otherwise lost once the hook exits).
func sidecarLogPath(pid int) string {
	return fmt.Sprintf("/var/log/kudzu-sidecar-%d.log", pid)
}

func readRuntimeConf() (string, error) {
	data, err := os.ReadFile(runtimeConfPath)
	if err != nil {
		return "", err
	}
	var conf struct {
		Socks5Addr string `json:"socks5_addr"`
	}
	if err := json.Unmarshal(data, &conf); err != nil {
		return "", err
	}
	if conf.Socks5Addr == "" {
		return "", fmt.Errorf("socks5_addr not set in %s", runtimeConfPath)
	}
	return conf.Socks5Addr, nil
}

func execRunc(args []string) {
	runc, err := findRunc()
	if err != nil {
		fmt.Fprintf(os.Stderr, "kudzu runtime: cannot find runc: %v\n", err)
		os.Exit(1)
	}
	if err := syscall.Exec(runc, append([]string{runc}, args...), os.Environ()); err != nil {
		fmt.Fprintf(os.Stderr, "kudzu runtime: exec runc: %v\n", err)
		os.Exit(1)
	}
}

func findRunc() (string, error) {
	if r := os.Getenv("KUDZU_RUNTIME_RUNC"); r != "" {
		return r, nil
	}
	for _, p := range []string{"/usr/sbin/runc", "/usr/bin/runc", "/usr/local/sbin/runc", "/usr/local/bin/runc"} {
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
	}
	return exec.LookPath("runc")
}
