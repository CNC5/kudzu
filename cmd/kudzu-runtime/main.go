package main

// CGO constructor: runs before Go's runtime initializes (before any OS threads
// are created), so setns affects all subsequent goroutine scheduling threads.
// When _KUDZU_NETNS_PID is set, we enter that process's network namespace.
// This is the same trick used by nvidia-container-runtime and containernetworking plugins.

/*
#define _GNU_SOURCE
#include <sched.h>
#include <stdlib.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdio.h>

__attribute__((constructor)) static void enter_netns_if_requested(void) {
    const char *pid_str = getenv("_KUDZU_NETNS_PID");
    if (!pid_str) return;

    char path[64];
    snprintf(path, sizeof(path), "/proc/%s/ns/net", pid_str);

    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;

    setns(fd, CLONE_NEWNET);
    close(fd);

    unsetenv("_KUDZU_NETNS_PID");
}
*/
import "C"

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"time"
	"unsafe"
)

const (
	sidecarPort     = 7892
	runtimeConfPath = "/etc/kudzu/runtime.json"
)

// OCI types — only the fields we read/write; all other spec fields are
// preserved by treating the spec as map[string]json.RawMessage.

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

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: kudzu-runtime <command> [args...]")
		os.Exit(1)
	}

	// Our internal commands are always in os.Args[1] (no global flags prefix).
	if os.Args[1] == "_hook" {
		if err := cmdHook(); err != nil {
			log.Fatal(err)
		}
		return
	}
	if os.Args[1] == "_sidecar" {
		if err := cmdSidecar(os.Args[2:]); err != nil {
			log.Fatal(err)
		}
		return
	}

	// Docker/containerd passes global runc flags (some with values) before the subcommand:
	//   kudzu-runtime --root /path --log /path --log-format json --systemd-cgroup create ...
	// Scan for the first argument that matches a known OCI runtime subcommand.
	ociSubcmds := map[string]bool{
		"create": true, "start": true, "kill": true, "delete": true,
		"state": true, "list": true, "run": true, "pause": true,
		"resume": true, "events": true, "exec": true, "ps": true,
		"update": true, "checkpoint": true, "restore": true,
		"features": true, "spec": true,
	}
	subcmd := ""
	for _, a := range os.Args[1:] {
		if ociSubcmds[a] {
			subcmd = a
			break
		}
	}

	switch subcmd {
	case "create":
		// Pass all original args so global flags (--root, --log, etc.) reach runc.
		if err := cmdCreate(os.Args[1:]); err != nil {
			log.Fatal(err)
		}
	default:
		execRunc(os.Args[1:])
	}
}

// cmdCreate intercepts the OCI create command, optionally injects a prestart
// hook into the bundle spec, then delegates to runc.
// args is the full original os.Args[1:] including global runc flags.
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

// hasKudzuProxy returns true if the spec's process.env contains KUDZU_PROXY=true.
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

// injectHook prepends our prestart hook into the spec's hooks.prestart list.
func injectHook(specMap map[string]json.RawMessage) error {
	self, err := os.Executable()
	if err != nil {
		self = "/usr/local/bin/kudzu-runtime"
	}

	hook := ociHook{
		Path: self,
		Args: []string{"kudzu-runtime", "_hook"},
	}
	hookJSON, err := json.Marshal(hook)
	if err != nil {
		return err
	}

	// Preserve all existing hook types by working at the map level.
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

// cmdHook is called as an OCI prestart hook. It reads the container state from
// stdin, then spawns the sidecar in the container's network namespace.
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

	cmd := exec.Command(self, "_sidecar",
		"--pid", strconv.Itoa(state.Pid),
		"--socks5", socks5Addr,
	)
	cmd.Env = append(os.Environ(),
		fmt.Sprintf("_KUDZU_NETNS_PID=%d", state.Pid),
	)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start sidecar: %w", err)
	}

	// Wait for sidecar to signal readiness before allowing the container to start.
	readyFile := fmt.Sprintf("/tmp/kudzu-sidecar-%d.ready", state.Pid)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(readyFile); err == nil {
			os.Remove(readyFile)
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	// Non-fatal: sidecar may still be starting. Don't block container startup.
	return nil
}

// cmdSidecar runs inside the container's network namespace (the CGO constructor
// already called setns). It sets up iptables REDIRECT rules, listens for TCP
// connections, and bridges them through kudzu's SOCKS5 port on the host.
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

	if err := setupIPTables(); err != nil {
		log.Printf("iptables setup warning: %v", err)
	}

	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", sidecarPort))
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	log.Printf("listening on 127.0.0.1:%d, socks5 via %s", sidecarPort, socks5Addr)

	// Signal hook that we're ready.
	readyFile := fmt.Sprintf("/tmp/kudzu-sidecar-%d.ready", pid)
	os.WriteFile(readyFile, []byte{}, 0o600)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Watch for container exit.
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
			}
			if _, err := os.Stat(fmt.Sprintf("/proc/%d", pid)); os.IsNotExist(err) {
				log.Printf("container exited, shutting down")
				cancel()
				return
			}
		}
	}()

	go func() {
		<-ctx.Done()
		ln.Close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			break
		}
		go bridgeSOCKS5(conn, socks5Addr)
	}

	cleanupIPTables()
	return nil
}

// setupIPTables adds REDIRECT rules in the current (container's) network
// namespace to intercept outgoing TCP and send it to the sidecar port.
func setupIPTables() error {
	portStr := strconv.Itoa(sidecarPort)
	rules := [][]string{
		{"-t", "nat", "-N", "KUDZU_PROXY"},
		{"-t", "nat", "-F", "KUDZU_PROXY"},
		// Skip private ranges — traffic to the host/other containers goes direct.
		{"-t", "nat", "-A", "KUDZU_PROXY", "-d", "127.0.0.0/8", "-j", "RETURN"},
		{"-t", "nat", "-A", "KUDZU_PROXY", "-d", "10.0.0.0/8", "-j", "RETURN"},
		{"-t", "nat", "-A", "KUDZU_PROXY", "-d", "172.16.0.0/12", "-j", "RETURN"},
		{"-t", "nat", "-A", "KUDZU_PROXY", "-d", "192.168.0.0/16", "-j", "RETURN"},
		// Redirect remaining TCP to our local listener.
		{"-t", "nat", "-A", "KUDZU_PROXY", "-p", "tcp", "-j", "REDIRECT", "--to-port", portStr},
		{"-t", "nat", "-A", "OUTPUT", "-p", "tcp", "-j", "KUDZU_PROXY"},
	}
	var firstErr error
	for _, rule := range rules {
		if err := exec.Command("iptables", rule...).Run(); err != nil {
			// -N fails if chain already exists; that's fine.
			if rule[2] != "-N" && firstErr == nil {
				firstErr = fmt.Errorf("iptables %v: %w", rule, err)
			}
		}
	}
	return firstErr
}

func cleanupIPTables() {
	exec.Command("iptables", "-t", "nat", "-D", "OUTPUT", "-p", "tcp", "-j", "KUDZU_PROXY").Run()
	exec.Command("iptables", "-t", "nat", "-F", "KUDZU_PROXY").Run()
	exec.Command("iptables", "-t", "nat", "-X", "KUDZU_PROXY").Run()
}

// bridgeSOCKS5 reads the original destination from a REDIRECT'd connection
// (via SO_ORIGINAL_DST, which works because we're in the same netns as iptables),
// then connects to kudzu's SOCKS5 and bridges the two.
func bridgeSOCKS5(local net.Conn, socks5Addr string) {
	defer local.Close()

	dstIP, dstPort, err := originalDst(local)
	if err != nil {
		log.Printf("SO_ORIGINAL_DST: %v", err)
		return
	}

	remote, err := dialSOCKS5(socks5Addr, dstIP, dstPort)
	if err != nil {
		log.Printf("socks5 dial %s:%d: %v", dstIP, dstPort, err)
		return
	}
	defer remote.Close()

	done := make(chan struct{}, 2)
	go func() { io.Copy(remote, local); done <- struct{}{} }()
	go func() { io.Copy(local, remote); done <- struct{}{} }()
	<-done
}

// originalDst retrieves the pre-REDIRECT destination of a TCP connection using
// getsockopt(SO_ORIGINAL_DST). This requires the socket and iptables rule to
// be in the same network namespace.
func originalDst(conn net.Conn) (net.IP, int, error) {
	tc, ok := conn.(*net.TCPConn)
	if !ok {
		return nil, 0, fmt.Errorf("not a TCPConn")
	}
	rc, err := tc.SyscallConn()
	if err != nil {
		return nil, 0, err
	}

	const soOriginalDst = 80 // linux/netfilter_ipv4.h SO_ORIGINAL_DST
	var ip net.IP
	var port int
	var sysErr error

	rc.Control(func(fd uintptr) {
		var addr [16]byte
		n := uint32(len(addr))
		_, _, errno := syscall.Syscall6(
			syscall.SYS_GETSOCKOPT, fd,
			syscall.SOL_IP, soOriginalDst,
			uintptr(unsafe.Pointer(&addr[0])),
			uintptr(unsafe.Pointer(&n)), 0,
		)
		if errno != 0 {
			sysErr = errno
			return
		}
		port = int(binary.BigEndian.Uint16(addr[2:4]))
		ip = net.IP(addr[4:8]).To4()
	})

	return ip, port, sysErr
}

// dialSOCKS5 opens a SOCKS5 CONNECT tunnel to dstIP:dstPort through socks5Addr.
func dialSOCKS5(socks5Addr string, dstIP net.IP, dstPort int) (net.Conn, error) {
	conn, err := net.DialTimeout("tcp", socks5Addr, 10*time.Second)
	if err != nil {
		return nil, err
	}

	// Greeting: no-auth.
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		conn.Close()
		return nil, err
	}
	greeting := make([]byte, 2)
	if _, err := io.ReadFull(conn, greeting); err != nil {
		conn.Close()
		return nil, err
	}
	if greeting[1] != 0 {
		conn.Close()
		return nil, fmt.Errorf("socks5: server requires auth (method %d)", greeting[1])
	}

	// CONNECT with IPv4 address.
	ip4 := dstIP.To4()
	if ip4 == nil {
		conn.Close()
		return nil, fmt.Errorf("socks5: only IPv4 supported, got %v", dstIP)
	}
	req := []byte{
		5, 1, 0, 1, // ver=5, cmd=CONNECT, rsv=0, atyp=IPv4
		ip4[0], ip4[1], ip4[2], ip4[3],
		byte(dstPort >> 8), byte(dstPort),
	}
	if _, err := conn.Write(req); err != nil {
		conn.Close()
		return nil, err
	}

	// Response: 4-byte header + address (4 bytes for IPv4) + 2-byte port = 10 bytes.
	resp := make([]byte, 10)
	if _, err := io.ReadFull(conn, resp); err != nil {
		conn.Close()
		return nil, err
	}
	if resp[1] != 0 {
		conn.Close()
		return nil, fmt.Errorf("socks5: CONNECT failed with status %d", resp[1])
	}

	return conn, nil
}

// readRuntimeConf reads /etc/kudzu/runtime.json and returns the socks5_addr field.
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

// execRunc replaces the current process with runc, preserving all arguments.
func execRunc(args []string) {
	runc, err := findRunc()
	if err != nil {
		fmt.Fprintf(os.Stderr, "kudzu-runtime: cannot find runc: %v\n", err)
		os.Exit(1)
	}
	if err := syscall.Exec(runc, append([]string{runc}, args...), os.Environ()); err != nil {
		fmt.Fprintf(os.Stderr, "kudzu-runtime: exec runc: %v\n", err)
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
