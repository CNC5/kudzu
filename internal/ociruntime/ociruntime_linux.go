package ociruntime

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"kudzu/internal/config"
	"kudzu/internal/cores"
	"kudzu/internal/netutil"
	"kudzu/internal/xray"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/xjasonlyu/tun2socks/v2/engine"
)

const (
	tunName         = "kudzu0"
	tunCIDR         = "198.18.0.1/15"
	runtimeConfPath = "/etc/kudzu/runtime.json"

	// Policy-routing knobs used to divert the sidecar xray's own egress around
	// the container's TUN default route. The sidecar xray marks its outbound
	// sockets with kudzuFwmark; a matching ip rule sends marked traffic to
	// kudzuRouteTable, whose default is the container's original gateway. All
	// three are netns-local, so the same constants are reused for every container.
	kudzuFwmark     = 0x1d
	kudzuRouteTable = 129
	kudzuRulePrio   = 100

	// sidecarConfDir holds per-pid sidecar and xray config (tmpfs, per-boot).
	sidecarConfDir = "/run/kudzu"
	// localSocksPort is where each container's sidecar xray listens on loopback
	// inside its own netns; tun2socks forwards to it. netns isolation lets every
	// container reuse the same port.
	localSocksPort = 10800

	xrayReadyTimeout = 3 * time.Second
	xrayMaxRestarts  = 3
)

// sidecarConf is the per-container control file the hook writes and the sidecar
// reads. It carries everything the sidecar needs that is only available at hook
// time (the container's routing policy from OCI annotations) plus the host proxy
// address and xray binary path from runtime.json.
type sidecarConf struct {
	HostSocksAddr string              `json:"host_socks_addr"`
	XrayBinary    string              `json:"xray_binary"`
	Routing       xray.SidecarRouting `json:"routing"`
}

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

// cmdCreate intercepts the OCI create command, strips proxy env vars and
// injects a prestart hook into the bundle spec, then delegates to runc. Any
// container launched with --runtime=kudzu is transparently proxied; there is
// no opt-in env var — selecting the runtime is the opt-in.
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

// stripProxyEnv removes *_proxy / *_PROXY environment variables from the OCI
// process spec. The TUN provides transparent proxying, so application-level
// proxy vars (e.g. the HTTP_PROXY that Docker injects from ~/.docker/config.json)
// would point at an address the container can't reach and break connectivity.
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

	// The sidecar takes over the netns's default route, which must never be
	// the host's. A container joining a netns another kudzu container already
	// proxies (--network container:X) shares that sidecar instead of starting
	// a second one that would fight it over the TUN and the fwmark rule.
	ns, err := netnsID(state.Pid)
	if err != nil {
		return fmt.Errorf("container netns: %w", err)
	}
	if self, err := netnsID(os.Getpid()); err != nil {
		return fmt.Errorf("host netns: %w", err)
	} else if ns == self {
		return fmt.Errorf("kudzu runtime cannot proxy a container sharing the host network namespace (pid=%d)", state.Pid)
	}
	if owner := netnsOwner(sidecarConfDir, state.Pid, ns); owner != 0 {
		log.Printf("container pid=%d joins the netns of kudzu container pid=%d; sharing its sidecar", state.Pid, owner)
		return nil
	}

	socks5Addr, xrayBinary, err := readRuntimeConf()
	if err != nil {
		return fmt.Errorf("read runtime conf: %w", err)
	}

	// The per-container split-routing policy comes from OCI annotations (Docker
	// labels). Read it now — the sidecar only receives OCI state, not the bundle
	// spec — and persist it, together with the host proxy address and xray binary,
	// to a per-pid control file the sidecar loads.
	routing, err := readContainerRouting(state.Bundle)
	if err != nil {
		return fmt.Errorf("read container routing: %w", err)
	}
	confPath, err := writeSidecarConf(state.Pid, sidecarConf{
		HostSocksAddr: socks5Addr,
		XrayBinary:    xrayBinary,
		Routing:       routing,
	})
	if err != nil {
		return fmt.Errorf("write sidecar conf: %w", err)
	}

	self, err := os.Executable()
	if err != nil {
		return fmt.Errorf("find self: %w", err)
	}

	cmd := exec.Command(self, "runtime", "_sidecar",
		"--pid", strconv.Itoa(state.Pid),
		"--conf", confPath,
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
	// creation — intentional: a kudzu-runtime container must not start with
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
	var confPath string
	for i := 0; i < len(args)-1; i++ {
		switch args[i] {
		case "--pid":
			pid, _ = strconv.Atoi(args[i+1])
		case "--conf":
			confPath = args[i+1]
		}
	}
	if pid == 0 || confPath == "" {
		return fmt.Errorf("usage: _sidecar --pid <n> --conf <path>")
	}

	log.SetPrefix(fmt.Sprintf("[kudzu-sidecar pid=%d] ", pid))

	// Always clean up per-pid state on return, including the fail-closed paths
	// below that abort before the container ever starts.
	defer cleanupSidecar(pid, confPath)

	conf, err := readSidecarConf(confPath)
	if err != nil {
		return fmt.Errorf("read sidecar conf: %w", err)
	}
	// Another sidecar owns this netns; never touch its TUN or routes.
	if _, err := net.InterfaceByName(tunName); err == nil {
		return fmt.Errorf("%s already exists in the container netns", tunName)
	}

	// Fail-closed: bring up the local split-routing xray and confirm it accepts
	// connections BEFORE installing any routes. If it never comes up we return
	// without signaling ready, so the hook aborts container creation rather than
	// letting the container start with an unproxied path.
	xrayCmd, err := startLocalXray(pid, conf)
	if err != nil {
		return fmt.Errorf("start local xray: %w", err)
	}
	if err := netutil.WaitPort(localSocksPort, xrayReadyTimeout); err != nil {
		killProc(xrayCmd)
		return fmt.Errorf("local xray not ready: %w", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	localAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(localSocksPort))
	readyFile := fmt.Sprintf("/tmp/kudzu-sidecar-%d.ready", pid)
	// routed is set once this sidecar has installed its routes; only then
	// does it own the TUN and the rules it tears down on exit.
	var routed atomic.Bool

	// Probe the container's network namespace. prestart hooks fire during runc
	// create, BEFORE Docker attaches the veth and configures eth0/routes. The
	// absence of a default route means the network isn't configured yet.
	gwIP, origDev, routeErr := discoverDefaultRoute()
	if routeErr == nil {
		// Network already configured (hook ran after Docker's network setup).
		// Bring up the engine and routes now so the container starts proxied.
		startEngine(localAddr)
		routed.Store(true)
		if err := setupTUNRoutes(conf.HostSocksAddr, gwIP, origDev); err != nil {
			engine.Stop()
			teardownTUNRoutes()
			killProc(xrayCmd)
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
					startEngine(localAddr)
					routed.Store(true)
					if err := setupTUNRoutes(conf.HostSocksAddr, gwIP, origDev); err != nil {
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

	// Supervise the local xray: if it dies while the container lives, restart it
	// a bounded number of times, then fail closed (cancel → engine stops → the
	// container's default route points at a dead TUN and traffic is dropped).
	go superviseXray(ctx, cancel, xrayCmd, pid, conf)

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
	if routed.Load() {
		engine.Stop()
		teardownTUNRoutes()
	}
	return nil
}

// superviseXray waits on the local xray child and restarts it if it exits while
// the container is still running. After xrayMaxRestarts it cancels the sidecar
// (fail-closed). On ctx cancellation it terminates the child.
func superviseXray(ctx context.Context, cancel context.CancelFunc, cmd *exec.Cmd, pid int, conf sidecarConf) {
	restarts := 0
	for {
		waitCh := make(chan error, 1)
		go func(c *exec.Cmd) { waitCh <- c.Wait() }(cmd)

		select {
		case <-ctx.Done():
			if cmd.Process != nil {
				cmd.Process.Signal(syscall.SIGTERM)
				select {
				case <-waitCh:
				case <-time.After(3 * time.Second):
					cmd.Process.Kill()
					<-waitCh
				}
			}
			return
		case err := <-waitCh:
			if ctx.Err() != nil {
				return
			}
			restarts++
			if restarts > xrayMaxRestarts {
				log.Printf("local xray exited %d times (%v); failing closed", restarts, err)
				cancel()
				return
			}
			log.Printf("local xray exited (%v); restarting (%d/%d)", err, restarts, xrayMaxRestarts)
			nc, startErr := startLocalXray(pid, conf)
			if startErr != nil {
				log.Printf("local xray restart failed: %v; failing closed", startErr)
				cancel()
				return
			}
			cmd = nc
		}
	}
}

// startEngine creates the kudzu0 TUN via /dev/net/tun + TUNSETIFF, attaches
// gVisor's netstack, and starts the tun2socks forwarding goroutines. Must be
// called only after Docker has finished configuring the container's netns,
// otherwise the new device stalls Docker's network setup. engine.Start calls
// log.Fatalf on failure.
func startEngine(socks5Addr string) {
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

// setupTUNRoutes brings kudzu0 up, installs the fwmark bypass table + policy rule
// that lets the sidecar xray's own (marked) egress escape the TUN, adds a host
// bypass route for the host SOCKS5 proxy, and replaces the default route to send
// all other traffic through the TUN. hostSocksAddr is the host proxy the sidecar
// xray relays to. gwIP/origDev are the container's original default route.
func setupTUNRoutes(hostSocksAddr, gwIP, origDev string) error {
	socks5Host, _, err := net.SplitHostPort(hostSocksAddr)
	if err != nil {
		return fmt.Errorf("parse host socks addr %q: %w", hostSocksAddr, err)
	}

	for _, args := range [][]string{
		{"link", "set", tunName, "up"},
		{"addr", "add", tunCIDR, "dev", tunName},
	} {
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			// "File exists" is fine: the address is already there; just
			// proceed to route setup.
			if !strings.Contains(string(out), "File exists") {
				return fmt.Errorf("ip %v: %w\n%s", args, err, out)
			}
		}
	}

	// Bypass table + policy rule: the sidecar xray marks its outbound sockets
	// with kudzuFwmark; without this, its own egress would hit the kudzu0 default
	// route below and loop back into tun2socks. Install these BEFORE swapping the
	// default so there is never a window where marked traffic has no escape.
	onLink := gwIP == "" || gwIP == "0.0.0.0"
	var tableDefault []string
	if onLink {
		tableDefault = []string{"route", "replace", "default", "dev", origDev, "table", strconv.Itoa(kudzuRouteTable)}
	} else {
		tableDefault = []string{"route", "replace", "default", "via", gwIP, "dev", origDev, "table", strconv.Itoa(kudzuRouteTable)}
	}
	if out, err := exec.Command("ip", tableDefault...).CombinedOutput(); err != nil {
		return fmt.Errorf("ip %v: %w\n%s", tableDefault, err, out)
	}
	// "replace" the rule via del-then-add so a re-run doesn't stack duplicates.
	exec.Command("ip", "rule", "del", "fwmark", fmt.Sprintf("0x%x", kudzuFwmark), "table", strconv.Itoa(kudzuRouteTable)).Run()
	ruleArgs := []string{"rule", "add", "fwmark", fmt.Sprintf("0x%x", kudzuFwmark), "table", strconv.Itoa(kudzuRouteTable), "priority", strconv.Itoa(kudzuRulePrio)}
	if out, err := exec.Command("ip", ruleArgs...).CombinedOutput(); err != nil {
		return fmt.Errorf("ip %v: %w\n%s", ruleArgs, err, out)
	}

	// Add a host route for the SOCKS5 server so it stays reachable after the
	// default route moves to the TUN. When socks5Host == gwIP (the typical
	// Docker bridge setup), "via <gw>" would be rejected by the kernel (nexthop
	// equals destination), so use an on-link route instead.
	if origDev != "" {
		var bypassArgs []string
		if socks5Host == gwIP || onLink {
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

// teardownTUNRoutes removes the fwmark policy rule and flushes the bypass table.
// Best-effort: the netns is normally destroyed with the container, so this only
// matters if the sidecar outlives a container restart in the same netns.
func teardownTUNRoutes() {
	exec.Command("ip", "rule", "del", "fwmark", fmt.Sprintf("0x%x", kudzuFwmark), "table", strconv.Itoa(kudzuRouteTable)).Run()
	exec.Command("ip", "route", "flush", "table", strconv.Itoa(kudzuRouteTable)).Run()
}

// nsID identifies a network namespace (the nsfs inode of /proc/<pid>/ns/net).
type nsID struct{ dev, ino uint64 }

func netnsID(pid int) (nsID, error) {
	fi, err := os.Stat(fmt.Sprintf("/proc/%d/ns/net", pid))
	if err != nil {
		return nsID{}, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return nsID{}, fmt.Errorf("no stat for /proc/%d/ns/net", pid)
	}
	return nsID{dev: uint64(st.Dev), ino: st.Ino}, nil
}

// netnsOwner returns the pid of another kudzu container in netns ns, or 0. A
// container's sidecar conf (dir/sidecar-<pid>.json) exists for as long as its
// sidecar runs, and the sidecar runs for as long as the container pid lives,
// so a live pid with a conf in the same netns means that netns is proxied.
func netnsOwner(dir string, pid int, ns nsID) int {
	matches, _ := filepath.Glob(filepath.Join(dir, "sidecar-*.json"))
	for _, m := range matches {
		p, err := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(filepath.Base(m), "sidecar-"), ".json"))
		if err != nil || p == pid {
			continue
		}
		if id, err := netnsID(p); err == nil && id == ns {
			return p
		}
	}
	return 0
}

// sidecarLogPath is where a container's sidecar writes its logs. Kept per-pid
// so concurrent containers don't interleave, and so the file can be inspected
// after the fact (the sidecar's stderr is otherwise lost once the hook exits).
func sidecarLogPath(pid int) string {
	return fmt.Sprintf("/var/log/kudzu-sidecar-%d.log", pid)
}

func sidecarConfPath(pid int) string {
	return filepath.Join(sidecarConfDir, fmt.Sprintf("sidecar-%d.json", pid))
}

func xrayConfPath(pid int) string {
	return filepath.Join(sidecarConfDir, fmt.Sprintf("xray-%d.json", pid))
}

// readContainerRouting extracts the per-container split-routing policy from the
// OCI annotations in the bundle spec (Docker surfaces container labels there).
// A container with no kudzu.route.* annotations yields a zero-value policy, which
// BuildSidecar treats as proxy-everything — the original all-through behavior.
func readContainerRouting(bundle string) (xray.SidecarRouting, error) {
	var r xray.SidecarRouting
	if bundle == "" {
		return r, nil
	}
	data, err := os.ReadFile(filepath.Join(bundle, "config.json"))
	if err != nil {
		// Missing/unreadable spec: proceed with the proxy-everything default
		// rather than aborting; the sidecar still enforces proxying.
		return r, nil
	}
	var spec struct {
		Annotations map[string]string `json:"annotations"`
	}
	if err := json.Unmarshal(data, &spec); err != nil {
		return r, fmt.Errorf("parse bundle spec: %w", err)
	}
	a := spec.Annotations
	r.Default = a["kudzu.route.default"]
	r.ProxyDomains = splitList(a["kudzu.route.proxy.domains"])
	r.DirectDomains = splitList(a["kudzu.route.direct.domains"])
	r.ProxyCIDRs = splitList(a["kudzu.route.proxy.cidrs"])
	r.DirectCIDRs = splitList(a["kudzu.route.direct.cidrs"])
	return r, nil
}

// splitList splits a comma-separated annotation value into trimmed, non-empty
// entries.
func splitList(s string) []string {
	if s == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(s, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func writeSidecarConf(pid int, conf sidecarConf) (string, error) {
	if err := os.MkdirAll(sidecarConfDir, 0o755); err != nil {
		return "", err
	}
	data, err := json.Marshal(conf)
	if err != nil {
		return "", err
	}
	path := sidecarConfPath(pid)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return "", err
	}
	return path, nil
}

func readSidecarConf(path string) (sidecarConf, error) {
	var conf sidecarConf
	data, err := os.ReadFile(path)
	if err != nil {
		return conf, err
	}
	if err := json.Unmarshal(data, &conf); err != nil {
		return conf, err
	}
	if conf.HostSocksAddr == "" || conf.XrayBinary == "" {
		return conf, fmt.Errorf("sidecar conf missing host_socks_addr or xray_binary")
	}
	return conf, nil
}

// startLocalXray generates the split-routing config for this container and starts
// a dedicated xray-core inside the container netns. The child inherits the netns
// (the sidecar already setns'd into it) and binds 127.0.0.1:localSocksPort there.
// It runs in its own session so it can be signalled as a group on shutdown.
func startLocalXray(pid int, conf sidecarConf) (*exec.Cmd, error) {
	cfg, err := xray.BuildSidecar(localSocksPort, conf.HostSocksAddr, kudzuFwmark, conf.Routing, "")
	if err != nil {
		return nil, fmt.Errorf("build sidecar xray config: %w", err)
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(sidecarConfDir, 0o755); err != nil {
		return nil, err
	}
	cfgPath := xrayConfPath(pid)
	if err := os.WriteFile(cfgPath, data, 0o600); err != nil {
		return nil, err
	}

	cmd := exec.Command(conf.XrayBinary, "run", "-c", cfgPath)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	log.Printf("local xray started (pid=%d cfg=%s socks=127.0.0.1:%d)", cmd.Process.Pid, cfgPath, localSocksPort)
	return cmd, nil
}

// killProc terminates a process (SIGTERM, then SIGKILL) and reaps it. Only used
// on the early-failure path before the supervisor goroutine takes over waiting.
func killProc(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	cmd.Process.Signal(syscall.SIGTERM)
	done := make(chan struct{})
	go func() { cmd.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		cmd.Process.Kill()
		<-done
	}
}

// cleanupSidecar removes the per-pid control and xray config files on shutdown.
func cleanupSidecar(pid int, confPath string) {
	os.Remove(confPath)
	os.Remove(xrayConfPath(pid))
}

func readRuntimeConf() (socks5Addr, xrayBinary string, err error) {
	data, err := os.ReadFile(runtimeConfPath)
	if err != nil {
		return "", "", err
	}
	var conf struct {
		Socks5Addr  string `json:"socks5_addr"`
		KudzuConfig string `json:"kudzu_config"`
	}
	if err := json.Unmarshal(data, &conf); err != nil {
		return "", "", err
	}
	if conf.Socks5Addr == "" {
		return "", "", fmt.Errorf("socks5_addr not set in %s", runtimeConfPath)
	}
	if conf.KudzuConfig == "" {
		return "", "", fmt.Errorf("kudzu_config not set in %s", runtimeConfPath)
	}
	xrayBinary, err = sidecarXray(conf.KudzuConfig)
	if err != nil {
		return "", "", err
	}
	return conf.Socks5Addr, xrayBinary, nil
}

// sidecarXray resolves the xray the sidecar runs through the daemon's core
// catalog, so it is the same verified (or operator-provided) executable. A
// relative dataDir is the daemon's, which runs from the config's directory.
func sidecarXray(configPath string) (string, error) {
	cfg, err := config.Load(configPath)
	if err != nil {
		return "", fmt.Errorf("load %s: %w", configPath, err)
	}
	cat, err := cores.Load(cfg.Cores)
	if err != nil {
		return "", fmt.Errorf("cores: %w", err)
	}
	dataDir := cfg.DataDir
	if !filepath.IsAbs(dataDir) {
		dataDir = filepath.Join(filepath.Dir(configPath), dataDir)
	}
	return cat.Binary(dataDir, "xray")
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
