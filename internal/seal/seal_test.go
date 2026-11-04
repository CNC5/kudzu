package seal

import (
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
)

// fakeRunner records every command (and /proc/sys write) in order and answers via
// a scripted handler, so tests can assert exact sequences without root.
type fakeRunner struct {
	mu      sync.Mutex
	calls   []string
	stdins  map[string]string
	handler func(cmd string) (string, error)
}

func (f *fakeRunner) Run(_ context.Context, stdin, name string, args ...string) (string, error) {
	cmd := strings.Join(append([]string{name}, args...), " ")
	f.mu.Lock()
	f.calls = append(f.calls, cmd)
	if stdin != "" {
		if f.stdins == nil {
			f.stdins = map[string]string{}
		}
		f.stdins[cmd] = stdin
	}
	h := f.handler
	f.mu.Unlock()
	if h != nil {
		return h(cmd)
	}
	return "", nil
}

func (f *fakeRunner) WriteFile(path, value string) error {
	f.mu.Lock()
	f.calls = append(f.calls, "write "+path+"="+value)
	f.mu.Unlock()
	return nil
}

// index returns the position of the first call containing sub, or -1.
func (f *fakeRunner) index(sub string) int {
	for i, c := range f.calls {
		if strings.Contains(c, sub) {
			return i
		}
	}
	return -1
}

func (f *fakeRunner) count(sub string) int {
	n := 0
	for _, c := range f.calls {
		if strings.Contains(c, sub) {
			n++
		}
	}
	return n
}

func testSpec() Spec {
	_, subnet, _ := net.ParseCIDR("10.77.0.1/24")
	return Spec{Bridge: "br-kz", Subnet: subnet, Tun: "tun0", Table: 7100}
}

func TestRenderNFT(t *testing.T) {
	got, err := RenderNFT(testSpec())
	if err != nil {
		t.Fatal(err)
	}
	want := `table inet kudzu_seal_br_kz
delete table inet kudzu_seal_br_kz
table inet kudzu_seal_br_kz {
	chain forward {
		type filter hook forward priority -10; policy accept;
		iifname "br-kz" oifname "br-kz" accept
		iifname "br-kz" meta nfproto ipv6 drop
		iifname "br-kz" ip saddr != 10.77.0.0/24 drop
		iifname "br-kz" oifname != "tun0" drop
		oifname "br-kz" iifname != "tun0" drop
		iifname "br-kz" oifname "tun0" tcp flags syn tcp option maxseg size set rt mtu
	}
	chain input {
		type filter hook input priority -10; policy accept;
		iifname "br-kz" udp dport 67 accept
		iifname "br-kz" drop
	}
}
`
	if got != want {
		t.Errorf("nft script mismatch:\n--- got\n%s\n--- want\n%s", got, want)
	}
}

func TestRenderNFTRejectsInjection(t *testing.T) {
	for _, bad := range []string{`br"; flush ruleset; "`, "br kz", "", "waytoolongbridgename", "br/x"} {
		s := testSpec()
		s.Bridge = bad
		if _, err := RenderNFT(s); err == nil {
			t.Errorf("bridge name %q must be rejected", bad)
		}
		s = testSpec()
		s.Tun = bad
		if _, err := RenderNFT(s); err == nil {
			t.Errorf("tun name %q must be rejected", bad)
		}
	}
	s := testSpec()
	s.Subnet = nil
	if _, err := RenderNFT(s); err == nil {
		t.Errorf("missing subnet must be rejected")
	}
}

func TestCountRules(t *testing.T) {
	out := `0:	from all lookup local
7100:	from all iif br-kz lookup 7100
7101:	from all iif br-kz prohibit
7101:	from all iif br-kz [detached] prohibit
7101:	from all iif other0 prohibit
32766:	from all lookup main
32767:	from all lookup default
`
	if n := countRules(out, 7100, "br-kz", "lookup 7100"); n != 1 {
		t.Errorf("lookup count = %d, want 1", n)
	}
	if n := countRules(out, 7101, "br-kz", "prohibit"); n != 2 {
		t.Errorf("prohibit count (incl. detached) = %d, want 2", n)
	}
	if n := countRules(out, 7101, "br-kz", "lookup 7100"); n != 0 {
		t.Errorf("wrong priority must not match, got %d", n)
	}
	if n := countRules(out, 7100, "br-k", "lookup 7100"); n != 0 {
		t.Errorf("bridge name must match whole words, got %d", n)
	}
}

func TestRouteVia(t *testing.T) {
	if !routeVia("default dev tun0 scope link \n", "tun0") {
		t.Errorf("route via tun0 not detected")
	}
	if routeVia("default dev tun1 scope link\n", "tun0") || routeVia("", "tun0") || routeVia("10.0.0.0/8 dev tun0\n", "tun0") {
		t.Errorf("false positive")
	}
}

func rulesOut(prohibit, lookup int) string {
	var b strings.Builder
	for i := 0; i < lookup; i++ {
		b.WriteString("7100:\tfrom all iif br-kz lookup 7100\n")
	}
	for i := 0; i < prohibit; i++ {
		b.WriteString("7101:\tfrom all iif br-kz prohibit\n")
	}
	return b.String()
}

func TestInstallFresh(t *testing.T) {
	dir := t.TempDir()
	f := &fakeRunner{handler: func(cmd string) (string, error) {
		if strings.HasPrefix(cmd, "iptables") {
			return "", errors.New("no docker") // no DOCKER-USER chain
		}
		return "", nil // no rules yet
	}}
	s := newWithRunner(testSpec(), dir, f)
	if err := s.Install(context.Background()); err != nil {
		t.Fatal(err)
	}
	nft := f.index("nft -f -")
	prohibit := f.index("ip -4 rule add iif br-kz prohibit priority 7101")
	lookup := f.index("ip -4 rule add iif br-kz lookup 7100 priority 7100")
	if nft < 0 || prohibit < 0 || lookup < 0 {
		t.Fatalf("missing commands: %v", f.calls)
	}
	if !(nft < prohibit && prohibit < lookup) {
		t.Errorf("order must be nft, prohibit, lookup: %v", f.calls)
	}
	if f.count("rule del") != 0 {
		t.Errorf("a fresh install must delete nothing: %v", f.calls)
	}
	if f.count("iptables -w -I") != 0 {
		t.Errorf("no docker chain, nothing to insert: %v", f.calls)
	}
	if !strings.Contains(f.stdins["nft -f -"], "table inet kudzu_seal_br_kz {") {
		t.Errorf("nft script not fed on stdin: %q", f.stdins["nft -f -"])
	}
	st, err := loadState(StatePath(dir))
	if err != nil || len(st.Entries) != 1 || st.Entries[0] != (Entry{Bridge: "br-kz", Tun: "tun0", Table: 7100}) {
		t.Errorf("state = %+v, %v", st, err)
	}
	if fi, err := os.Stat(StatePath(dir)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("state file must be 0600: %v %v", fi, err)
	}
}

func TestInstallIdempotentAndDedup(t *testing.T) {
	f := &fakeRunner{handler: func(cmd string) (string, error) {
		switch {
		case cmd == "ip -4 rule show":
			return rulesOut(2, 1), nil // a duplicated prohibit rule from an old run
		case strings.HasPrefix(cmd, "iptables"):
			return "", errors.New("no docker")
		}
		return "", nil
	}}
	s := newWithRunner(testSpec(), t.TempDir(), f)
	if err := s.Install(context.Background()); err != nil {
		t.Fatal(err)
	}
	if f.count("rule add") != 0 {
		t.Errorf("existing rules must not be re-added: %v", f.calls)
	}
	if got := f.count("ip -4 rule del iif br-kz prohibit priority 7101"); got != 1 {
		t.Errorf("duplicate prohibit must be collapsed by exactly one delete, got %d: %v", got, f.calls)
	}
	if f.count("rule del iif br-kz lookup") != 0 {
		t.Errorf("a single lookup rule must be left alone: %v", f.calls)
	}
}

func TestInstallFailureStopsBeforeRules(t *testing.T) {
	f := &fakeRunner{handler: func(cmd string) (string, error) {
		if strings.HasPrefix(cmd, "nft") {
			return "Error: Operation not permitted", errors.New("exit 1")
		}
		return "", nil
	}}
	s := newWithRunner(testSpec(), t.TempDir(), f)
	err := s.Install(context.Background())
	if err == nil || !strings.Contains(err.Error(), "Operation not permitted") {
		t.Fatalf("nft failure must surface with its output, got %v", err)
	}
	if f.count("rule add") != 0 {
		t.Errorf("no rules may be installed after nft failed: %v", f.calls)
	}
}

func TestInstallDocker(t *testing.T) {
	for _, tc := range []struct {
		name      string
		checkOK   bool
		wantInser int
	}{{"missing", false, 2}, {"present", true, 0}} {
		f := &fakeRunner{handler: func(cmd string) (string, error) {
			if strings.HasPrefix(cmd, "iptables -w -C") && !tc.checkOK {
				return "", errors.New("no such rule")
			}
			return "", nil
		}}
		s := newWithRunner(testSpec(), t.TempDir(), f)
		if err := s.Install(context.Background()); err != nil {
			t.Fatal(err)
		}
		if got := f.count("iptables -w -I DOCKER-USER 1"); got != tc.wantInser {
			t.Errorf("%s: inserts = %d, want %d: %v", tc.name, got, tc.wantInser, f.calls)
		}
		if tc.wantInser > 0 {
			for _, want := range []string{
				"iptables -w -I DOCKER-USER 1 -i br-kz -o tun0 -j ACCEPT",
				"iptables -w -I DOCKER-USER 1 -i tun0 -o br-kz -j ACCEPT",
			} {
				if f.index(want) < 0 {
					t.Errorf("%s: missing %q in %v", tc.name, want, f.calls)
				}
			}
		}
	}
}

func TestInstallSupersedesOldTableAfterAddingNew(t *testing.T) {
	dir := t.TempDir()
	old := testSpec()
	old.Table = 7000
	f := &fakeRunner{handler: func(cmd string) (string, error) {
		if strings.HasPrefix(cmd, "iptables") {
			return "", errors.New("no docker")
		}
		return "", nil
	}}
	if err := newWithRunner(old, dir, f).Install(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.calls = nil

	if err := newWithRunner(testSpec(), dir, f).Install(context.Background()); err != nil {
		t.Fatal(err)
	}
	addNew := f.index("rule add iif br-kz lookup 7100 priority 7100")
	delOld := f.index("rule del iif br-kz lookup 7000 priority 7000")
	if addNew < 0 || delOld < 0 || addNew > delOld {
		t.Errorf("new rules must be added before the old ones are removed: %v", f.calls)
	}
	if f.index("route flush table 7000") < 0 {
		t.Errorf("old table must be flushed: %v", f.calls)
	}
	if f.index("rule del iif br-kz prohibit priority 7001") < 0 {
		t.Errorf("old prohibit must be removed: %v", f.calls)
	}
	st, _ := loadState(StatePath(dir))
	if len(st.Entries) != 1 || st.Entries[0].Table != 7100 {
		t.Errorf("state must now hold the new table only: %+v", st)
	}
}

func TestAttachTunnel(t *testing.T) {
	// device absent -> fail closed, no route installed
	f := &fakeRunner{handler: func(cmd string) (string, error) {
		if strings.HasPrefix(cmd, "ip link show") {
			return "", errors.New("Device does not exist")
		}
		return "", nil
	}}
	s := newWithRunner(testSpec(), t.TempDir(), f)
	if err := s.AttachTunnel(context.Background()); !errors.Is(err, ErrNoTun) {
		t.Fatalf("want ErrNoTun, got %v", err)
	}
	if s.Attached() || f.count("route replace") != 0 {
		t.Errorf("must not attach without a device: %v", f.calls)
	}

	// device present: sysctls first, route last
	f = &fakeRunner{handler: func(cmd string) (string, error) {
		if strings.HasPrefix(cmd, "iptables") {
			return "", errors.New("no docker")
		}
		return "", nil
	}}
	s = newWithRunner(testSpec(), t.TempDir(), f)
	if err := s.AttachTunnel(context.Background()); err != nil {
		t.Fatal(err)
	}
	fwd := f.index("write /proc/sys/net/ipv4/conf/tun0/forwarding=1")
	rp := f.index("write /proc/sys/net/ipv4/conf/tun0/rp_filter=2")
	route := f.index("ip -4 route replace default dev tun0 table 7100")
	if fwd < 0 || rp < 0 || route < 0 || route < fwd || route < rp {
		t.Errorf("sysctls must precede the route: %v", f.calls)
	}
	if !s.Attached() {
		t.Errorf("should be attached")
	}
}

func TestReconcile(t *testing.T) {
	present := true
	f := &fakeRunner{handler: func(cmd string) (string, error) {
		switch {
		case strings.HasPrefix(cmd, "ip -4 route show table 7100"):
			if present {
				return "default dev tun0 scope link\n", nil
			}
			return "", nil
		case strings.HasPrefix(cmd, "iptables"):
			return "", errors.New("no docker")
		}
		return "", nil
	}}
	s := newWithRunner(testSpec(), t.TempDir(), f)
	if err := s.reconcile(context.Background()); err != nil || f.count("route replace") != 0 || !s.Attached() {
		t.Errorf("route present: nothing to do (err=%v calls=%v)", err, f.calls)
	}
	present = false
	if err := s.reconcile(context.Background()); err != nil || f.count("route replace") != 1 {
		t.Errorf("route missing: must re-attach (err=%v calls=%v)", err, f.calls)
	}
}

func TestEnableBridgeForwarding(t *testing.T) {
	f := &fakeRunner{}
	s := newWithRunner(testSpec(), t.TempDir(), f)
	if err := s.EnableBridgeForwarding(); err != nil {
		t.Fatal(err)
	}
	if f.index("write /proc/sys/net/ipv4/conf/br-kz/forwarding=1") < 0 || f.count("ip_forward") != 0 {
		t.Errorf("must set per-interface forwarding only: %v", f.calls)
	}
}

func TestStateCreatedIsSticky(t *testing.T) {
	path := StatePath(t.TempDir())
	e := Entry{Bridge: "br-kz", Tun: "tun0", Table: 7100}
	if _, err := upsertEntry(path, e); err != nil {
		t.Fatal(err)
	}
	e.CreatedBridge = true
	if _, err := upsertEntry(path, e); err != nil {
		t.Fatal(err)
	}
	e.CreatedBridge = false // a restart finds the bridge already there
	prev, err := upsertEntry(path, e)
	if err != nil || prev == nil || !prev.CreatedBridge {
		t.Fatalf("prev = %+v, %v", prev, err)
	}
	st, _ := loadState(path)
	if len(st.Entries) != 1 || !st.Entries[0].CreatedBridge {
		t.Errorf("created flag must survive a restart: %+v", st)
	}
	// a second bridge is a separate entry
	if _, err := upsertEntry(path, Entry{Bridge: "br-two", Tun: "tun0", Table: 7200}); err != nil {
		t.Fatal(err)
	}
	if st, _ := loadState(path); len(st.Entries) != 2 {
		t.Errorf("entries = %+v", st)
	}
}

func TestUnsealClosesBridgeBeforeRemovingSeal(t *testing.T) {
	dir := t.TempDir()
	path := StatePath(dir)
	upsertEntry(path, Entry{Bridge: "br-kz", Tun: "tun0", Table: 7100, CreatedBridge: true})
	upsertEntry(path, Entry{Bridge: "br-old", Tun: "tun0", Table: 7200})

	f := &fakeRunner{}
	if err := unseal(context.Background(), dir, f); err != nil {
		t.Fatal(err)
	}
	flush := f.index("ip addr flush dev br-kz")
	down := f.index("ip link set br-kz down")
	del := f.index("ip link delete br-kz type bridge")
	rules := f.index("rule del iif br-kz")
	nft := f.index("nft delete table inet kudzu_seal_br_kz")
	if flush < 0 || down < 0 || del < 0 || rules < 0 || nft < 0 {
		t.Fatalf("missing teardown steps: %v", f.calls)
	}
	if !(flush < down && down < del && del < rules && rules < nft) {
		t.Errorf("bridge must be closed before its seal is removed: %v", f.calls)
	}
	if f.index("ip link delete br-old") >= 0 {
		t.Errorf("a pre-existing bridge must not be deleted: %v", f.calls)
	}
	if f.index("ip link set br-old down") < 0 {
		t.Errorf("a pre-existing bridge is still closed: %v", f.calls)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("state file should be gone once everything is unsealed: %v", err)
	}
}

func TestUnsealKeepsFailedEntries(t *testing.T) {
	dir := t.TempDir()
	path := StatePath(dir)
	upsertEntry(path, Entry{Bridge: "br-kz", Tun: "tun0", Table: 7100})
	f := &fakeRunner{handler: func(cmd string) (string, error) {
		if strings.HasPrefix(cmd, "ip link set") {
			return "boom", errors.New("exit 2")
		}
		return "", nil
	}}
	if err := unseal(context.Background(), dir, f); err == nil {
		t.Fatalf("a failed teardown must be reported")
	}
	if st, _ := loadState(path); len(st.Entries) != 1 {
		t.Errorf("failed entry must stay recorded so unseal can be retried: %+v", st)
	}
	if f.index("nft delete") >= 0 || f.index("rule del") >= 0 {
		t.Errorf("seal must stay in force when the bridge could not be closed: %v", f.calls)
	}
}

func TestUnsealNothingRecorded(t *testing.T) {
	if err := unseal(context.Background(), t.TempDir(), &fakeRunner{}); err == nil {
		t.Errorf("expected a 'nothing to unseal' error")
	}
}
