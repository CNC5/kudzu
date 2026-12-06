package daemon

import (
	"context"
	"errors"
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

func bridgeDaemon(t *testing.T, failNft bool) (*Daemon, *eventLog) {
	t.Helper()
	cfg := &config.Config{
		Links:     []string{"x"},
		DataDir:   t.TempDir(),
		Listeners: config.ListenersConfig{TUN: &config.TUNConfig{}, Bridge: &config.BridgeConfig{Name: "br-kz", Address: "10.77.0.1/24"}},
	}
	cfg.Defaults()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	log := &eventLog{}
	d := New(cfg, "", "", nil)
	d.newSeal = func(s seal.Spec, dir string) *seal.Seal {
		return seal.NewWithRunner(s, dir, &eventRunner{log: log, failNft: failNft})
	}
	d.ensureBridge = func(context.Context, *config.BridgeConfig) (bool, error) {
		log.add("ensureBridge")
		return true, nil
	}
	return d, log
}

func TestReconcileBridgeSealsBeforeBridgeExists(t *testing.T) {
	d, log := bridgeDaemon(t, false)
	d.reconcileBridge(context.Background())
	defer d.stopBridge()

	nft := log.index("nft -f -")
	prohibit := log.index("rule add iif br-kz prohibit")
	lookup := log.index("rule add iif br-kz lookup 7100")
	ensure := log.index("ensureBridge")
	fwd := log.index("write /proc/sys/net/ipv4/conf/br-kz/forwarding=1")
	if nft < 0 || prohibit < 0 || lookup < 0 || ensure < 0 || fwd < 0 {
		t.Fatalf("missing steps: %v", log.events)
	}
	if !(nft < prohibit && prohibit < lookup && lookup < ensure && ensure < fwd) {
		t.Errorf("order must be seal (nft, prohibit, lookup) -> bridge -> forwarding: %v", log.events)
	}
	if d.bridge == nil || d.bridgeSeal.Load() == nil {
		t.Errorf("bridge service should be running")
	}
}

func TestReconcileBridgeSealFailureLeavesBridgeUntouched(t *testing.T) {
	d, log := bridgeDaemon(t, true)
	d.reconcileBridge(context.Background())
	if log.index("ensureBridge") >= 0 {
		t.Errorf("the bridge must not be created or addressed when sealing failed: %v", log.events)
	}
	if d.bridge != nil || d.bridgeSeal.Load() != nil {
		t.Errorf("no bridge service may run unsealed")
	}
}

func TestStopAndRemovalNeverUnseal(t *testing.T) {
	d, log := bridgeDaemon(t, false)
	d.reconcileBridge(context.Background())
	d.stopBridge() // what shutdown does
	if d.bridge != nil || d.bridgeSeal.Load() != nil {
		t.Errorf("service should be stopped")
	}

	// Remove the block at runtime: still nothing may be torn down.
	d, log = bridgeDaemon(t, false)
	d.reconcileBridge(context.Background())
	cfg := *d.config()
	cfg.Listeners.Bridge = nil
	d.cfg.Store(&cfg)
	d.reconcileBridge(context.Background())
	if d.bridge != nil {
		t.Errorf("removed bridge must stop its service")
	}
	for _, teardown := range []string{"rule del", "nft delete", "link delete", "addr flush", "route flush", " down"} {
		if i := log.index(teardown); i >= 0 {
			t.Errorf("stop/removal must leave the seal in force, saw %q: %v", teardown, log.events)
		}
	}
}

func TestReconcileBridgeUnchangedKeyIsNoop(t *testing.T) {
	d, log := bridgeDaemon(t, false)
	d.reconcileBridge(context.Background())
	defer d.stopBridge()
	n := len(log.events)
	d.reconcileBridge(context.Background())
	if len(log.events) != n {
		t.Errorf("an unchanged config must not touch the host again: %v", log.events[n:])
	}
}
