package daemon

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"

	"kudzu/internal/config"
	"kudzu/internal/seal"
)

// eventRunner is a seal.Runner that logs into a log shared with the fake
// ensureBridge, so tests can assert the cross-component order of side effects.
type eventRunner struct {
	log     *eventLog
	failNft bool
}

type eventLog struct {
	mu     sync.Mutex
	events []string
}

func (l *eventLog) add(e string) {
	l.mu.Lock()
	l.events = append(l.events, e)
	l.mu.Unlock()
}

func (l *eventLog) index(sub string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i, e := range l.events {
		if strings.Contains(e, sub) {
			return i
		}
	}
	return -1
}

func (r *eventRunner) Run(_ context.Context, _ string, name string, args ...string) (string, error) {
	cmd := strings.Join(append([]string{name}, args...), " ")
	r.log.add(cmd)
	switch {
	case r.failNft && name == "nft":
		return "Operation not permitted", errors.New("exit 1")
	case name == "iptables":
		return "", errors.New("no docker")
	}
	return "", nil
}

func (r *eventRunner) WriteFile(path, value string) error {
	r.log.add("write " + path + "=" + value)
	return nil
}

// nopCloser is the fake tun device's closer.
type nopCloser struct{}

func (nopCloser) Close() error { return nil }

// bridgeDaemon is a daemon running listeners (before Defaults) with every
// host side effect faked into log; the host's interfaces are hostIfaces.
func bridgeDaemon(t *testing.T, failNft bool, listeners []config.ListenerConfig, hostIfaces ...string) (*Daemon, *eventLog) {
	t.Helper()
	cfg := &config.Config{Links: []string{"x"}, DataDir: t.TempDir(), Listeners: listeners}
	cfg.Defaults()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	log := &eventLog{}
	d := New(cfg, "", "", nil)
	d.newSeal = func(s seal.Spec, dir string) *seal.Seal {
		return seal.NewWithRunner(s, dir, &eventRunner{log: log, failNft: failNft})
	}
	d.ensureBridge = func(_ context.Context, l config.ListenerConfig) (bool, error) {
		log.add("ensureBridge " + l.Device)
		return true, nil
	}
	d.serveTUN = func(name string, mtu uint32, via string) (io.Closer, error) {
		log.add(fmt.Sprintf("serveTUN %s %d %s", name, mtu, via))
		return nopCloser{}, nil
	}
	d.tunUp = func(_ context.Context, l config.ListenerConfig) error {
		log.add("tunUp " + l.Device + " " + l.Address)
		return nil
	}
	d.ifaceExists = func(name string) bool { return slices.Contains(hostIfaces, name) }
	return d, log
}

func oneBridge() []config.ListenerConfig {
	return []config.ListenerConfig{{Type: config.ListenerBridge, Device: "br-kz", Address: "10.77.0.1/24"}}
}

func TestReconcileBridgeSealsBeforeBridgeExists(t *testing.T) {
	d, log := bridgeDaemon(t, false, oneBridge())
	d.reconcileBridges(context.Background())
	defer d.stopBridges()

	nft := log.index("nft -f -")
	prohibit := log.index("rule add iif br-kz prohibit")
	lookup := log.index("rule add iif br-kz lookup 7100")
	ensure := log.index("ensureBridge br-kz")
	fwd := log.index("write /proc/sys/net/ipv4/conf/br-kz/forwarding=1")
	tun := log.index("serveTUN kzb-br-kz 1500 default/exit")
	up := log.index("tunUp kzb-br-kz ")
	if nft < 0 || prohibit < 0 || lookup < 0 || ensure < 0 || fwd < 0 || tun < 0 || up < 0 {
		t.Fatalf("missing steps: %v", log.events)
	}
	if !(nft < prohibit && prohibit < lookup && lookup < ensure && ensure < fwd && fwd < tun && tun < up) {
		t.Errorf("order must be seal (nft, prohibit, lookup) -> bridge -> forwarding -> tun: %v", log.events)
	}
	if d.bridges["bridge"] == nil || len(d.bridgeStatuses()) != 1 {
		t.Errorf("bridge service should be running")
	}
	if s := d.bridgeStatuses()[0]; s.Device != "br-kz" || s.Tun != "kzb-br-kz" {
		t.Errorf("status %+v", s)
	}
}

func TestReconcileBridgeSealFailureLeavesBridgeUntouched(t *testing.T) {
	d, log := bridgeDaemon(t, true, oneBridge())
	d.reconcileBridges(context.Background())
	if log.index("ensureBridge") >= 0 || log.index("serveTUN") >= 0 {
		t.Errorf("the bridge must not be created or addressed when sealing failed: %v", log.events)
	}
	if len(d.bridges) != 0 || len(d.bridgeStatuses()) != 0 {
		t.Errorf("no bridge service may run unsealed")
	}
}

func TestStopAndRemovalNeverUnseal(t *testing.T) {
	d, log := bridgeDaemon(t, false, oneBridge())
	d.reconcileBridges(context.Background())
	d.stopBridges() // what shutdown does
	if len(d.bridges) != 0 || len(d.bridgeStatuses()) != 0 {
		t.Errorf("service should be stopped")
	}

	// Switch the listener off at runtime: still nothing may be torn down.
	d, log = bridgeDaemon(t, false, oneBridge())
	d.reconcileBridges(context.Background())
	cfg := *d.config()
	cfg.Listeners = []config.ListenerConfig{cfg.Listeners[0]}
	cfg.Listeners[0].Enabled = new(bool)
	d.cfg.Store(&cfg)
	d.reconcileBridges(context.Background())
	if len(d.bridges) != 0 {
		t.Errorf("removed bridge must stop its service")
	}
	for _, teardown := range []string{"rule del", "nft delete", "link delete", "addr flush", "route flush", " down"} {
		if i := log.index(teardown); i >= 0 {
			t.Errorf("stop/removal must leave the seal in force, saw %q: %v", teardown, log.events)
		}
	}
}

func TestReconcileBridgeUnchangedKeyIsNoop(t *testing.T) {
	d, log := bridgeDaemon(t, false, oneBridge())
	d.reconcileBridges(context.Background())
	defer d.stopBridges()
	n := len(log.events)
	d.reconcileBridges(context.Background())
	if len(log.events) != n {
		t.Errorf("an unchanged config must not touch the host again: %v", log.events[n:])
	}
}

func TestBridgeTunNameTakenOnHost(t *testing.T) {
	// Some other interface is called kzb-br-kz: the bridge takes the next name
	// and seals into that one.
	d, log := bridgeDaemon(t, false, oneBridge(), "kzb-br-kz")
	d.reconcileBridges(context.Background())
	defer d.stopBridges()
	if log.index("serveTUN kzb-br-kz-2 ") < 0 {
		t.Fatalf("tun not bumped: %v", log.events)
	}
	if s := d.bridgeStatuses(); len(s) != 1 || s[0].Tun != "kzb-br-kz-2" {
		t.Errorf("status %+v", s)
	}
}

func TestTwoBridges(t *testing.T) {
	d, log := bridgeDaemon(t, false, []config.ListenerConfig{
		{Name: "a", Type: config.ListenerBridge, Device: "br-a", Address: "10.77.0.1/24"},
		{Name: "b", Type: config.ListenerBridge, Device: "br-b", Address: "10.78.0.1/24", DHCP: &config.DHCPConfig{Range: "10.78.0.100-10.78.0.200"}},
	})
	d.reconcileBridges(context.Background())
	defer d.stopBridges()
	for _, want := range []string{"rule add iif br-a lookup 7100", "rule add iif br-b lookup 7102", "serveTUN kzb-br-a ", "serveTUN kzb-br-b "} {
		if log.index(want) < 0 {
			t.Errorf("missing %q: %v", want, log.events)
		}
	}
	s := d.bridgeStatuses()
	if len(s) != 2 || s[0].Name != "a" || s[1].Name != "b" || d.bridges["b"].dhcp == nil || d.bridges["a"].dhcp != nil {
		t.Errorf("status %+v", s)
	}
	// Changing one bridge restarts that one only.
	cfg := *d.config()
	cfg.Listeners = slices.Clone(cfg.Listeners)
	cfg.Listeners[1].MTU = 1400
	d.cfg.Store(&cfg)
	n := len(log.events)
	d.reconcileBridges(context.Background())
	for _, e := range log.events[n:] {
		if strings.Contains(e, "br-a") {
			t.Errorf("bridge a touched: %q", e)
		}
	}
	if log.index("serveTUN kzb-br-b 1400") < 0 {
		t.Errorf("bridge b not restarted: %v", log.events[n:])
	}
}
