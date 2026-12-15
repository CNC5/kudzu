//go:build linux

package netns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/unix"

	"kudzu/internal/netutil"
)

// runDir is where `ip netns` keeps its named namespaces.
const runDir = "/run/netns"

// NS is one namespace kudzu created.
type NS struct {
	name string

	mu sync.Mutex
	fd int // the namespace, opened once; -1 when closed
}

// New creates namespace name with its loopback up. It needs CAP_SYS_ADMIN.
func New(ctx context.Context, name string) (*NS, error) {
	if err := netutil.IP(ctx, "netns", "add", name); err != nil {
		return nil, fmt.Errorf("create network namespace %s (kudzu needs CAP_SYS_ADMIN and CAP_NET_ADMIN to run a tunnel core): %w", name, err)
	}
	ns := &NS{name: name, fd: -1}
	fd, err := unix.Open(filepath.Join(runDir, name), unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		ns.Close()
		return nil, fmt.Errorf("open network namespace %s: %w", name, err)
	}
	ns.fd = fd
	if err := netutil.IP(ctx, "-n", name, "link", "set", "lo", "up"); err != nil {
		ns.Close()
		return nil, err
	}
	return ns, nil
}

// Name is the namespace's name.
func (ns *NS) Name() string { return ns.name }

// Adopt moves l's device from the host into the namespace and configures it
// there: its addresses, MTU and a default route through it.
func (ns *NS) Adopt(ctx context.Context, l Link) error {
	if err := l.Validate(); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join("/sys/class/net", l.Dev, "tun_flags")); err != nil {
		return fmt.Errorf("device %s is not a tun device on the host", l.Dev)
	}
	if err := netutil.IP(ctx, "link", "set", "dev", l.Dev, "netns", ns.name); err != nil {
		return err
	}
	in := func(args ...string) error { return netutil.IP(ctx, append([]string{"-n", ns.name}, args...)...) }
	for _, a := range l.Addrs {
		if err := in("addr", "replace", a.String(), "dev", l.Dev); err != nil {
			return err
		}
	}
	if l.MTU != 0 {
		if err := in("link", "set", "dev", l.Dev, "mtu", strconv.Itoa(l.MTU)); err != nil {
			return err
		}
	}
	if err := in("link", "set", "dev", l.Dev, "up"); err != nil {
		return err
	}
	v4, v6 := false, false
	for _, a := range l.Addrs {
		v4 = v4 || a.Addr().Is4()
		v6 = v6 || a.Addr().Is6()
	}
	if v4 {
		if err := in("route", "replace", "default", "dev", l.Dev); err != nil {
			return err
		}
	}
	if v6 {
		if err := in("-6", "route", "replace", "default", "dev", l.Dev); err != nil {
			return err
		}
	}
	return nil
}

// do runs fn on an OS thread switched into the namespace. Sockets fn makes
// stay in the namespace for good.
func (ns *NS) do(fn func() error) error {
	ns.mu.Lock()
	fd := ns.fd
	ns.mu.Unlock()
	if fd < 0 {
		return errors.New("network namespace " + ns.name + " is closed")
	}
	errc := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		self, err := unix.Open("/proc/thread-self/ns/net", unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			runtime.UnlockOSThread()
			errc <- err
			return
		}
		defer unix.Close(self)
		if err := unix.Setns(fd, unix.CLONE_NEWNET); err != nil {
			runtime.UnlockOSThread()
			errc <- fmt.Errorf("enter network namespace %s: %w", ns.name, err)
			return
		}
		err = fn()
		// A thread that cannot switch back is left locked, so the runtime
		// retires it rather than run other goroutines in the namespace.
		if unix.Setns(self, unix.CLONE_NEWNET) == nil {
			runtime.UnlockOSThread()
		}
		errc <- err
	}()
	return <-errc
}

// DialContext dials addr (an IP and port) from inside the namespace.
func (ns *NS) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	var c net.Conn
	err := ns.do(func() error {
		var d net.Dialer
		var err error
		c, err = d.DialContext(ctx, network, addr)
		return err
	})
	return c, err
}

// ListenUDP opens a UDP socket inside the namespace.
func (ns *NS) ListenUDP() (*net.UDPConn, error) {
	var pc *net.UDPConn
	err := ns.do(func() error {
		var err error
		pc, err = net.ListenUDP("udp", nil)
		return err
	})
	return pc, err
}

// Close deletes the namespace (and the device in it).
func (ns *NS) Close() error {
	ns.mu.Lock()
	if ns.fd >= 0 {
		unix.Close(ns.fd)
		ns.fd = -1
	}
	ns.mu.Unlock()
	return netutil.IP(context.Background(), "netns", "del", ns.name)
}

// Sweep deletes every namespace a kudzu that did not stop cleanly left
// behind.
func Sweep(ctx context.Context) []string {
	entries, err := os.ReadDir(runDir)
	if err != nil {
		return nil
	}
	var gone []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), Prefix) && netutil.IP(ctx, "netns", "del", e.Name()) == nil {
			gone = append(gone, e.Name())
		}
	}
	return gone
}
