// Package seal confines a bridge's guests to the tun device. It owns, per bridge:
// an nftables table (topology filtering), two ip rules (route into a dedicated
// table, with a prohibit rule behind it so guests fail closed whenever the tunnel
// is down), the table's default route via the tun device, and DOCKER-USER accepts
// when Docker is present.
//
// The seal outlives kudzu on purpose: nothing here is removed on shutdown, so a
// stopped or crashed daemon leaves guests with no connectivity instead of a leak.
// `kudzu unseal` (see Unseal) removes it explicitly.
package seal

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ErrNoTun means the tun device does not exist (yet). Guests stay sealed.
var ErrNoTun = errors.New("tun device not present")

// Runner abstracts the host side effects so tests can assert exact command
// sequences without root.
type Runner interface {
	// Run executes name with args, feeding stdin if non-empty, and returns the
	// combined output.
	Run(ctx context.Context, stdin, name string, args ...string) (string, error)
	// WriteFile writes a /proc/sys value.
	WriteFile(path, value string) error
}

type execRunner struct{}

func (execRunner) Run(ctx context.Context, stdin, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (execRunner) WriteFile(path, value string) error {
	return os.WriteFile(path, []byte(value), 0o644)
}

// Seal is the seal of one bridge.
type Seal struct {
	spec      Spec
	run       Runner
	statePath string

	mu       sync.Mutex // serializes Install/AttachTunnel/Watch against each other
	attached atomic.Bool
}

// New creates the seal of one bridge. dataDir holds seal-state.json.
func New(spec Spec, dataDir string) *Seal { return newWithRunner(spec, dataDir, execRunner{}) }

// NewWithRunner is New with the host side effects injected, for tests.
func NewWithRunner(spec Spec, dataDir string, r Runner) *Seal { return newWithRunner(spec, dataDir, r) }

func newWithRunner(spec Spec, dataDir string, r Runner) *Seal {
	return &Seal{spec: spec, run: r, statePath: StatePath(dataDir)}
}

// Attached reports whether the bridge currently has its default route via the
// tun device (i.e. guests can reach the network, rather than failing closed).
func (s *Seal) Attached() bool { return s.attached.Load() }

// Install lays down the part of the seal that needs no devices: the nft table
// and the two ip rules. It must run before the bridge is given an address or
// DHCP starts, so a guest never sees an unsealed bridge. It is idempotent: the
// nft table is replaced atomically and rules are only added when missing, never
// deleted and re-added, so there is no moment without the prohibit rule.
func (s *Seal) Install(ctx context.Context) error {
	if runtime.GOOS != "linux" {
		return errors.New("sealing a bridge is only supported on linux")
	}
	script, err := RenderNFT(s.spec)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	// Record first: if we crash half way, `kudzu unseal` still knows what to clean.
	prev, err := upsertEntry(s.statePath, Entry{Bridge: s.spec.Bridge, Tun: s.spec.Tun, Table: s.spec.Table})
	if err != nil {
		return fmt.Errorf("record seal state: %w", err)
	}
	s.warnLeftovers()

	if out, err := s.run.Run(ctx, script, "nft", "-f", "-"); err != nil {
		return fmt.Errorf("nft: %w: %s", err, strings.TrimSpace(out))
	}
	// prohibit sits behind the lookup rule: an empty table falls through to it.
	if err := s.ensureRule(ctx, s.spec.prohibitPrio(), "prohibit"); err != nil {
		return err
	}
	if err := s.ensureRule(ctx, s.spec.lookupPrio(), "lookup "+strconv.Itoa(s.spec.Table)); err != nil {
		return err
	}
	s.ensureDocker(ctx)

	// A previous run (or config) sealed this same bridge differently; now that the
	// new seal is in place, drop what only the old one used.
	if prev != nil {
		s.removeStale(ctx, prev.spec())
	}
	return nil
}

// RecordCreated notes that kudzu created the bridge device, so `kudzu unseal`
// may delete it.
func (s *Seal) RecordCreated() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := upsertEntry(s.statePath, Entry{Bridge: s.spec.Bridge, Tun: s.spec.Tun, Table: s.spec.Table, CreatedBridge: true})
	return err
}

// EnableBridgeForwarding turns on IPv4 forwarding for packets arriving on the
// bridge only, rather than flipping the host-wide ip_forward.
func (s *Seal) EnableBridgeForwarding() error {
	return s.run.WriteFile(confPath(s.spec.Bridge, "forwarding"), "1")
}

// AttachTunnel (re)points the bridge's routing table at the tun device. It must
// run after every TUN recreation: the kernel drops the device's routes and
// per-interface sysctls with it. Until it succeeds the prohibit rule keeps
// guests failing closed.
func (s *Seal) AttachTunnel(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.attachLocked(ctx)
}

func (s *Seal) attachLocked(ctx context.Context) error {
	t := s.spec.Tun
	if _, err := s.run.Run(ctx, "", "ip", "link", "show", "dev", t); err != nil {
		s.attached.Store(false)
		return ErrNoTun
	}
	// Forwarding from the tun (replies) and loose reverse-path filtering: replies
	// come from internet addresses the main table routes elsewhere. The route goes
	// last so guests only get connectivity once everything else is in place.
	for _, kv := range [][2]string{{"forwarding", "1"}, {"rp_filter", "2"}} {
		if err := s.run.WriteFile(confPath(t, kv[0]), kv[1]); err != nil {
			s.attached.Store(false)
			return fmt.Errorf("set %s on %s: %w", kv[0], t, err)
		}
	}
	if out, err := s.run.Run(ctx, "", "ip", "-4", "route", "replace", "default", "dev", t, "table", strconv.Itoa(s.spec.Table)); err != nil {
		s.attached.Store(false)
		return fmt.Errorf("ip route replace: %w: %s", err, strings.TrimSpace(out))
	}
	s.ensureDocker(ctx)
	s.attached.Store(true)
	return nil
}

// Watch re-attaches the tunnel whenever its default route is missing. The daemon
// attaches right after configuring the TUN, but xray can also die or fail to
// start with nobody told; this loop closes that gap. It returns when ctx ends and
// leaves the seal in place.
func (s *Seal) Watch(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	var last string
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		err := s.reconcile(ctx)
		msg := ""
		if err != nil {
			msg = err.Error()
		}
		if msg == last {
			continue
		}
		switch {
		case err == nil:
			slog.Info("bridge sealed into tunnel", "bridge", s.spec.Bridge, "tun", s.spec.Tun)
		case errors.Is(err, ErrNoTun):
			slog.Warn("tun device absent; guests stay sealed with no connectivity until it returns", "bridge", s.spec.Bridge, "tun", s.spec.Tun)
		default:
			slog.Warn("attaching bridge to tun failed; guests stay sealed", "bridge", s.spec.Bridge, "err", err)
		}
		last = msg
	}
}

func (s *Seal) reconcile(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	// A route in the table means the device is the one we attached to: routes and
	// per-interface settings vanish together with a recreated device.
	out, err := s.run.Run(ctx, "", "ip", "-4", "route", "show", "table", strconv.Itoa(s.spec.Table), "default")
	if err == nil && routeVia(out, s.spec.Tun) {
		s.attached.Store(true)
		return nil
	}
	return s.attachLocked(ctx)
}

func (s *Seal) ensureRule(ctx context.Context, prio int, action string) error {
	out, err := s.run.Run(ctx, "", "ip", "-4", "rule", "show")
	if err != nil {
		return fmt.Errorf("ip rule show: %w: %s", err, strings.TrimSpace(out))
	}
	n := countRules(out, prio, s.spec.Bridge, action)
	if n == 0 {
		if out, err := s.run.Run(ctx, "", "ip", ruleArgs("add", prio, s.spec.Bridge, action)...); err != nil {
			return fmt.Errorf("ip rule add: %w: %s", err, strings.TrimSpace(out))
		}
		return nil
	}
	// Collapse duplicates left by older runs, always keeping one.
	for ; n > 1; n-- {
		if _, err := s.run.Run(ctx, "", "ip", ruleArgs("del", prio, s.spec.Bridge, action)...); err != nil {
			break
		}
	}
	return nil
}

// ensureDocker inserts the DOCKER-USER accepts if Docker's chain exists. Docker's
// FORWARD policy is DROP and a separate nft table cannot override it. Best effort:
// without Docker or iptables there is nothing to do.
func (s *Seal) ensureDocker(ctx context.Context) {
	if _, err := s.run.Run(ctx, "", "iptables", "-w", "-S", "DOCKER-USER"); err != nil {
		return
	}
	for _, r := range dockerRules(s.spec) {
		if _, err := s.run.Run(ctx, "", "iptables", append([]string{"-w", "-C", "DOCKER-USER"}, r...)...); err == nil {
			continue
		}
		if out, err := s.run.Run(ctx, "", "iptables", append([]string{"-w", "-I", "DOCKER-USER", "1"}, r...)...); err != nil {
			slog.Warn("could not add DOCKER-USER accept; Docker's FORWARD drop may block the bridge", "rule", strings.Join(r, " "), "err", err, "out", strings.TrimSpace(out))
		}
	}
}

// removeRouting deletes the ip rules, the table's routes and the DOCKER-USER
// accepts of one spec. Best effort: whatever is already gone is fine.
func (s *Seal) removeRouting(ctx context.Context) {
	for _, r := range dockerRules(s.spec) {
		for i := 0; i < 4; i++ {
			if _, err := s.run.Run(ctx, "", "iptables", append([]string{"-w", "-D", "DOCKER-USER"}, r...)...); err != nil {
				break
			}
		}
	}
	for _, rule := range []struct {
		prio   int
		action string
	}{
		{s.spec.lookupPrio(), "lookup " + strconv.Itoa(s.spec.Table)},
		{s.spec.prohibitPrio(), "prohibit"},
	} {
		for i := 0; i < 8; i++ {
			if _, err := s.run.Run(ctx, "", "ip", ruleArgs("del", rule.prio, s.spec.Bridge, rule.action)...); err != nil {
				break
			}
		}
	}
	_, _ = s.run.Run(ctx, "", "ip", "-4", "route", "flush", "table", strconv.Itoa(s.spec.Table))
}

// removeStale cleans up what the previous seal of the same bridge used that the
// current one does not.
func (s *Seal) removeStale(ctx context.Context, old Spec) {
	switch {
	case old.Table != s.spec.Table:
		slog.Info("removing routing of the previous seal", "bridge", old.Bridge, "table", old.Table)
		newWithRunner(old, "", s.run).removeRouting(ctx)
	case old.Tun != s.spec.Tun:
		for _, r := range dockerRules(old) {
			_, _ = s.run.Run(ctx, "", "iptables", append([]string{"-w", "-D", "DOCKER-USER"}, r...)...)
		}
	}
}

// warnLeftovers points at seals from earlier runs that this config no longer
// manages. They stay in force; only `kudzu unseal` removes them.
func (s *Seal) warnLeftovers() {
	st, err := loadState(s.statePath)
	if err != nil {
		return
	}
	for _, e := range st.Entries {
		if e.Bridge != s.spec.Bridge {
			slog.Warn("a bridge sealed earlier is no longer in the config and stays sealed; run `kudzu unseal` to remove it",
				"bridge", e.Bridge, "table", e.Table)
		}
	}
}

func confPath(dev, key string) string { return "/proc/sys/net/ipv4/conf/" + dev + "/" + key }
