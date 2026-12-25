package tui

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"kudzu/internal/config"
	"kudzu/internal/control"
	"kudzu/internal/diag"
	khistory "kudzu/internal/history"
	"kudzu/internal/router"
)

// fakeAPI is a daemon held in memory.
type fakeAPI struct {
	status    control.Status
	pools     []control.PoolStatus
	logs      []control.LogRecord
	doc       control.ConfigDoc
	selected  []string
	failed    []string
	put       string
	history   []khistory.Record
	diagnosed []string
}

func (f *fakeAPI) Status(context.Context) (*control.Status, error) { s := f.status; return &s, nil }
func (f *fakeAPI) Pools(context.Context) ([]control.PoolStatus, error) {
	return f.pools, nil
}
func (f *fakeAPI) Logs(_ context.Context, after uint64) ([]control.LogRecord, error) {
	var out []control.LogRecord
	for _, r := range f.logs {
		if r.Seq > after {
			out = append(out, r)
		}
	}
	return out, nil
}
func (f *fakeAPI) Failover(_ context.Context, chain string, hop int) (control.ActionResult, error) {
	f.failed = append(f.failed, fmt.Sprintf("%s/%d", chain, hop))
	return control.ActionResult{}, nil
}
func (f *fakeAPI) Restart(context.Context, string, int) (control.ActionResult, error) {
	return control.ActionResult{}, nil
}
func (f *fakeAPI) Select(_ context.Context, chain string, hop, index int) (control.ActionResult, error) {
	f.selected = append(f.selected, fmt.Sprintf("%s/%d=%d", chain, hop, index))
	return control.ActionResult{Note: "ok"}, nil
}
func (f *fakeAPI) Refresh(context.Context, string) (control.ActionResult, error) {
	return control.ActionResult{}, nil
}
func (f *fakeAPI) Config(context.Context) (*control.ConfigDoc, error) { d := f.doc; return &d, nil }
func (f *fakeAPI) PutConfig(_ context.Context, content, base string) (control.ActionResult, error) {
	if base != f.doc.Hash {
		return control.ActionResult{}, &control.HTTPError{Code: 409}
	}
	f.put = content
	return control.ActionResult{Note: "written"}, nil
}

func (f *fakeAPI) History(_ context.Context, q control.HistoryQuery) ([]khistory.Record, error) {
	var out []khistory.Record
	for _, r := range f.history {
		switch {
		case q.Kind != "" && r.Kind.String() != q.Kind,
			q.Chain != "" && r.Series.Chain != q.Chain,
			q.Hop != nil && r.Series.Hop != *q.Hop,
			!q.From.IsZero() && r.Time.Before(q.From),
			!q.To.IsZero() && r.Time.After(q.To):
			continue
		}
		out = append(out, r)
	}
	return khistory.Downsample(out, q.Step), nil
}

func (f *fakeAPI) Diagnose(_ context.Context, chain string, hop int) (*control.DiagnoseResult, error) {
	f.diagnosed = append(f.diagnosed, fmt.Sprintf("%s/%d", chain, hop))
	return &control.DiagnoseResult{Chain: chain, Fault: control.Fault{Cause: "unknown", Hop: hop, Confidence: "low", Summary: "nothing found"}}, nil
}

func newFake() *fakeAPI {
	f := &fakeAPI{
		status: control.Status{Name: "node", Uptime: "1m", Chains: []control.ChainStatus{{Name: "main", Up: true, Hops: []control.HopStatus{
			{Pool: "entry", Index: 0, Size: 2, Link: "e1", Core: "xray", Up: true},
			{Pool: "exit", Index: 1, Size: 2, Link: "x2", Core: "xray", Up: true},
		}}}, Listeners: []control.ListenerStatus{
			{Name: "socks", Type: "socks", Addr: "127.0.0.1:1080", Route: "main", Running: true},
			{Name: "fast", Type: "socks", Addr: "127.0.0.1:1081", Route: "main/0", Running: true},
		}},
		pools: []control.PoolStatus{
			{Name: "entry", Links: []control.LinkInfo{{Index: 0, Name: "e1", Type: "vless"}, {Index: 1, Name: "e2", Type: "vless"}}},
			{Name: "exit", Links: []control.LinkInfo{{Index: 0, Name: "x1", Type: "trojan"}, {Index: 1, Name: "x2", Type: "trojan"}}},
		},
		doc: control.ConfigDoc{Path: "/etc/kudzu/config.yaml", Hash: "h0", Content: `apiVersion: kudzu/v1
kind: NodeConfig
metadata:
  name: node
spec:
  # keep me
  logLevel: info
  subscriptions:
    - url: https://a/sub
`},
	}
	return f
}

// drive runs cmd and feeds every message it yields back into m, the way the
// bubbletea runtime would, skipping the pollers' ticks.
func drive(m *Model, cmd tea.Cmd) {
	if cmd == nil {
		return
	}
	switch msg := cmd().(type) {
	case nil, statusTick, logsTick:
	case tea.BatchMsg:
		for _, c := range msg {
			drive(m, c)
		}
	default:
		_, next := m.Update(msg)
		if _, tick := msg.(statusMsg); tick {
			return
		}
		if _, tick := msg.(logsMsg); tick {
			return
		}
		if _, tick := msg.(historyMsg); tick {
			return
		}
		drive(m, next)
	}
}

func keys(m *Model, ks ...string) {
	for _, k := range ks {
		var msg tea.KeyMsg
		switch k {
		case "enter":
			msg = tea.KeyMsg{Type: tea.KeyEnter}
		case "esc":
			msg = tea.KeyMsg{Type: tea.KeyEsc}
		case "tab":
			msg = tea.KeyMsg{Type: tea.KeyTab}
		case "left":
			msg = tea.KeyMsg{Type: tea.KeyLeft}
		case "right":
			msg = tea.KeyMsg{Type: tea.KeyRight}
		case "down":
			msg = tea.KeyMsg{Type: tea.KeyDown}
		case "up":
			msg = tea.KeyMsg{Type: tea.KeyUp}
		default:
			msg = tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(k)}
		}
		_, cmd := m.Update(msg)
		drive(m, cmd)
	}
}

func typeText(m *Model, s string) {
	_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(s)})
	drive(m, cmd)
}

func start(f *fakeAPI) *Model {
	m := New(f)
	m.Update(tea.WindowSizeMsg{Width: 140, Height: 40})
	drive(m, m.Init())
	return m
}

func TestOverviewShowsChainAndRates(t *testing.T) {
	f := newFake()
	m := start(f)
	now := time.Now()
	f.status.Traffic.UserDown = 0
	m.Update(statusMsg{s: &f.status, at: now})
	s2 := f.status
	s2.Traffic.UserDown = 2048
	s2.Chains = []control.ChainStatus{f.status.Chains[0]}
	s2.Chains[0].Hops = append([]control.HopStatus(nil), f.status.Chains[0].Hops...)
	s2.Chains[0].Hops[1].Bytes.Down = 2048
	m.Update(statusMsg{s: &s2, at: now.Add(time.Second)})
	v := m.View()
	for _, want := range []string{"chain up (2 hops)", "chain main", "hop 0", "hop 1", "e1", "x2", "↓ 2.0 KiB/s", "127.0.0.1:1081 -> main/0"} {
		if !strings.Contains(v, want) {
			t.Errorf("overview lacks %q:\n%s", want, v)
		}
	}
	keys(m, "down", "right", "f", "y")
	if len(f.failed) != 1 || f.failed[0] != "main/1" {
		t.Fatalf("failover: %v", f.failed)
	}
	keys(m, "f", "n")
	if len(f.failed) != 1 {
		t.Fatal("a declined failover ran")
	}
}

func TestPoolsSelectsLink(t *testing.T) {
	f := newFake()
	m := start(f)
	keys(m, "2", "down", "right", "down", "enter")
	if m.prompt == nil || !strings.Contains(m.prompt.text, `main hop 1 to "x1"`) {
		t.Fatalf("prompt: %+v", m.prompt)
	}
	keys(m, "y")
	if len(f.selected) != 1 || f.selected[0] != "main/1=0" {
		t.Fatalf("selected %v", f.selected)
	}
	if !strings.Contains(m.View(), "main hop 1 → x1: ok") {
		t.Errorf("no outcome in the footer:\n%s", m.View())
	}
}

// With a pool in two chains, the overview walks every chain's hops and a
// link goes on the hop picked from a prompt.
func TestSeveralChains(t *testing.T) {
	f := newFake()
	f.status.Chains = append(f.status.Chains, control.ChainStatus{Name: "short", Hops: []control.HopStatus{
		{Pool: "exit", Index: 0, Size: 2, Link: "x1", Core: "xray", Up: true},
	}})
	m := start(f)
	if v := m.View(); !strings.Contains(v, "chain short") || !strings.Contains(v, "2 chains up (3 hops)") {
		t.Fatalf("overview:\n%s", v)
	}
	keys(m, "down", "down", "f", "y")
	if len(f.failed) != 1 || f.failed[0] != "short/0" {
		t.Fatalf("failover: %v", f.failed)
	}
	keys(m, "2", "down", "right", "down", "down", "enter")
	if m.prompt == nil || !strings.Contains(m.prompt.text, "1=main hop 1, 2=short hop 0") {
		t.Fatalf("prompt: %+v", m.prompt)
	}
	keys(m, "2")
	if len(f.selected) != 1 || f.selected[0] != "short/0=1" {
		t.Fatalf("selected %v", f.selected)
	}
}

func TestLogsFilterByLevel(t *testing.T) {
	f := newFake()
	f.logs = []control.LogRecord{
		{Seq: 1, Level: "DEBUG", Msg: "noise"},
		{Seq: 2, Level: "INFO", Msg: "hop active", Attrs: map[string]string{"hop": "0"}},
		{Seq: 3, Level: "WARN", Msg: "failing over"},
	}
	m := start(f)
	keys(m, "3")
	v := m.View()
	if !strings.Contains(v, "noise") || !strings.Contains(v, "hop=0") {
		t.Fatalf("logs:\n%s", v)
	}
	keys(m, "L", "L")
	v = m.View()
	if strings.Contains(v, "noise") || strings.Contains(v, "hop active") || !strings.Contains(v, "failing over") {
		t.Fatalf("level ≥ WARN:\n%s", v)
	}
}

func TestConfigEditorBuildsAChain(t *testing.T) {
	f := newFake()
	m := start(f)
	keys(m, "5")
	if !m.cfg.loaded {
		t.Fatal("config not loaded")
	}
	// Pools section: make the implicit pool explicit, then add an exit pool.
	keys(m, "down", "right", "right", "c")
	keys(m, "a")
	typeText(m, "exit")
	keys(m, "tab", "tab")
	typeText(m, "trojan://pw@x.example:443#x")
	keys(m, "enter")
	if m.cfg.form != nil {
		t.Fatalf("pool form still open: %s", m.cfg.form.err)
	}
	// Chains section: append the exit pool to the default chain.
	keys(m, "right", "e", "tab")
	typeText(m, ", exit")
	keys(m, "enter")
	if got := strings.Join(m.cfg.chains["default"], ","); got != "default,exit" {
		t.Fatalf("chain %s (form %v)", got, m.cfg.form)
	}
	if m.cfg.verr != nil {
		t.Fatalf("invalid: %v\n%s", m.cfg.verr, m.cfg.content)
	}
	keys(m, "w")
	if m.cfg.diff == nil {
		t.Fatalf("no diff; footer %q", m.msg)
	}
	keys(m, "y")
	if f.put == "" {
		t.Fatal("nothing written")
	}
	cfg, err := config.Parse([]byte(f.put))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(cfg.Chains["default"], ",") != "default,exit" || cfg.Subscriptions[0].Name != "sub-1" || cfg.Pools["exit"].Links[0] == "" {
		t.Fatalf("written: %+v", cfg)
	}
	for _, want := range []string{"# keep me", "logLevel: info"} {
		if !strings.Contains(f.put, want) {
			t.Errorf("lost %q:\n%s", want, f.put)
		}
	}
}

func TestConfigEditorListeners(t *testing.T) {
	f := newFake()
	m := start(f)
	keys(m, "5", "down", "right", "right", "right", "right")
	if m.cfg.pane != paneListeners || !m.cfg.implicit || len(m.cfg.listeners) != 2 {
		t.Fatalf("pane %d implicit %v listeners %+v", m.cfg.pane, m.cfg.implicit, m.cfg.listeners)
	}
	// Add a socks listener; a bad address keeps the form open.
	keys(m, "a", "s")
	typeText(m, "socks2")
	keys(m, "tab")
	typeText(m, "nope")
	keys(m, "enter")
	if m.cfg.form == nil || !strings.Contains(m.cfg.form.err, "listen") {
		t.Fatalf("bad listen accepted (form %v)", m.cfg.form)
	}
	m.cfg.form.inputs[1].SetValue("127.0.0.1:1081")
	keys(m, "tab")
	typeText(m, "elsewhere")
	keys(m, "enter")
	if m.cfg.form == nil || !strings.Contains(m.cfg.form.err, "route") {
		t.Fatalf("bad route accepted (form %v)", m.cfg.form)
	}
	m.cfg.form.inputs[2].SetValue("")
	keys(m, "enter")
	if m.cfg.form != nil {
		t.Fatalf("listener form still open: %s", m.cfg.form.err)
	}
	// Switch the http listener off.
	m.cfg.cur[paneListeners] = 0
	keys(m, "t")
	if m.cfg.verr != nil {
		t.Fatalf("invalid: %v\n%s", m.cfg.verr, m.cfg.content)
	}
	keys(m, "w", "y")
	cfg, err := config.Parse([]byte(f.put))
	if err != nil {
		t.Fatalf("%v\n%s", err, f.put)
	}
	if len(cfg.Listeners) != 3 || cfg.Listeners[0].IsEnabled() || cfg.Listeners[2].Name != "socks2" || cfg.Listeners[2].Listen != "127.0.0.1:1081" {
		t.Fatalf("written: %+v", cfg.Listeners)
	}
	if !strings.Contains(f.put, "# keep me") {
		t.Errorf("lost a comment:\n%s", f.put)
	}
}

func TestConfigEditorBridge(t *testing.T) {
	f := newFake()
	m := start(f)
	keys(m, "5", "down", "right", "right", "right", "right")
	// A bridge needs no tun listener: it brings its own tun device.
	keys(m, "a", "b")
	in := m.cfg.form.inputs
	if len(in) != 13 {
		t.Fatalf("bridge form has %d fields", len(in))
	}
	in[0].SetValue("guests")
	in[1].SetValue("br-kz")
	in[2].SetValue("10.77.0.1/24")
	in[7].SetValue("10.78.0.100-10.78.0.200") // outside the bridge subnet
	in[9].SetValue("6h")
	keys(m, "enter")
	if m.cfg.form == nil || !strings.Contains(m.cfg.form.err, "dhcp range") {
		t.Fatalf("bad dhcp range accepted (form %v)", m.cfg.form)
	}
	m.cfg.form.inputs[7].SetValue("10.77.0.100-10.77.0.200")
	keys(m, "enter")
	if m.cfg.form != nil {
		t.Fatalf("bridge form still open: %s", m.cfg.form.err)
	}
	if m.cfg.verr != nil {
		t.Fatalf("invalid: %v\n%s", m.cfg.verr, m.cfg.content)
	}
	b := m.cfg.listeners[2]
	if b.DHCP == nil || len(b.DHCP.DNS) != 0 || b.Tun != "" || b.RouteTable != 0 {
		t.Fatalf("defaults leaked into the edit: %+v %+v", b, b.DHCP)
	}
	for _, unwanted := range []string{"lease: 0s", "routeTable", "tun:", "6h0m0s", "create:"} {
		if strings.Contains(m.cfg.content, unwanted) {
			t.Errorf("wrote %q:\n%s", unwanted, m.cfg.content)
		}
	}
	// Switching it off writes enabled: false; on again drops it.
	m.cfg.cur[paneListeners] = 2
	keys(m, "t")
	if m.cfg.listeners[2].IsEnabled() || !strings.Contains(m.cfg.content, "enabled: false") {
		t.Fatalf("toggle:\n%s", m.cfg.content)
	}
	keys(m, "t")
	keys(m, "w", "y")
	cfg, err := config.Parse([]byte(f.put))
	if err != nil {
		t.Fatalf("%v\n%s", err, f.put)
	}
	cfg.Defaults()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("%v\n%s", err, f.put)
	}
	g := cfg.Listeners[2]
	if g.Type != config.ListenerBridge || g.Name != "guests" || g.Device != "br-kz" || g.Tun != "kzb-br-kz" || g.DHCP.Lease != 6*time.Hour {
		t.Fatalf("written: %+v", g)
	}
	if !strings.Contains(f.put, "# keep me") {
		t.Errorf("lost a comment:\n%s", f.put)
	}

}

func TestChainRenameRewritesRoutes(t *testing.T) {
	f := newFake()
	m := start(f)
	keys(m, "5")
	c := &m.cfg
	c.pools = map[string]config.PoolConfig{"default": {Subscriptions: []string{"a"}}}
	c.chains = map[string][]string{"main": {"default"}, "alt": {"default"}}
	c.listeners = []config.ListenerConfig{{Name: "http", Type: "http", Route: "main/0"}, {Name: "socks", Type: "socks", Route: "alt"}}
	c.pane, c.cur[paneChains] = paneChains, slices.Index(c.chainNames(), "main")
	keys(m, "e")
	c.form.inputs[0].SetValue("primary")
	keys(m, "enter")
	if c.form != nil || c.listeners[0].Route != "primary/0" || c.listeners[1].Route != "alt" || !c.changed["listeners"] {
		t.Fatalf("routes %+v (form %v)", c.listeners, c.form)
	}
}

func TestConfigWriteConflict(t *testing.T) {
	f := newFake()
	m := start(f)
	keys(m, "5", "a")
	typeText(m, "b")
	keys(m, "tab")
	typeText(m, "https://b/sub")
	keys(m, "enter", "w")
	f.doc.Hash = "changed"
	keys(m, "y")
	if f.put != "" || !strings.Contains(m.msg, "changed on disk") {
		t.Fatalf("conflict not reported: put=%q msg=%q", f.put, m.msg)
	}
}

func TestLineDiff(t *testing.T) {
	got := strings.Join(lineDiff("a\nb\nc\nd\ne\nf\ng\nh", "a\nb\nc\nX\ne\nf\ng\nh", 1), "|")
	if got != "  …|  c|- d|+ X|  e|  …" {
		t.Fatalf("diff %s", got)
	}
}

// The Health tab shows the local network, each chain's fault with its
// evidence, charts from the sampled history and the recent diagnoses; the
// overview tags the faulty hop.
func TestHealthTab(t *testing.T) {
	f := newFake()
	f.status.Visibility = "directOnFault"
	f.status.Local = &control.LocalHealth{Checked: true, Iface: "wlan0", Wireless: true, Quality: 58, Oper: "up",
		Gateway: "192.168.1.1", Neigh: "REACHABLE"}
	f.status.Chains[0].Fault = &control.Fault{Cause: "dpi-sni-filter", Hop: 1, Confidence: "high",
		Summary: "TLS naming the server's SNI is blocked, other names pass", Evidence: []string{"server (through hop 0): TCP ok, TLS with its SNI reset"}}
	now := time.Now()
	for i := 0; i < 4; i++ {
		f.history = append(f.history, khistory.Record{Time: now.Add(time.Duration(i-4) * 15 * time.Minute), Kind: khistory.Sample,
			Series: khistory.Series{Chain: "main", Hop: 1}, Stats: khistory.Stats{ProbeOK: int64(i), ProbeFail: 1, TTFB: 120 * time.Millisecond}})
	}
	f.history = append(f.history, khistory.Record{Time: now.Add(-time.Minute), Kind: khistory.Event,
		Series: khistory.Series{Chain: "main", Hop: 1}, What: "fault", Cause: "dpi-sni-filter", Confidence: "high"})
	m := start(f)
	if v := m.View(); !strings.Contains(v, "⚠ dpi-sni-filter") {
		t.Errorf("overview does not tag the hop:\n%s", v)
	}
	keys(m, "6")
	v := m.View()
	for _, want := range []string{"directOnFault", "wlan0 (wifi 58%) up, gateway 192.168.1.1 reachable",
		"dpi-sni-filter at hop 1 (high confidence)", "probes", "faults(24h)[1/1]", "main hop 1", "open"} {
		if !strings.Contains(v, want) {
			t.Errorf("health tab lacks %q:\n%s", want, v)
		}
	}
	f.status.Local.Held = true
	f.status.Local.Hold = &control.Fault{Time: now, Cause: "gateway-unreachable", Summary: "the local router (gateway) does not answer"}
	m.Update(statusMsg{s: &f.status, at: now})
	if v := m.View(); !strings.Contains(v, "failover held since") {
		t.Errorf("no hold banner:\n%s", v)
	}
}

// The Health tab lists faults newest first, shows the selected one's every
// datum beside the list (evidence, outcome, the hop's samples around it,
// nearby events), filters, toggles every event and steps the span.
func TestFaultHistoryBrowse(t *testing.T) {
	f := newFake()
	now := time.Now().Truncate(time.Minute)
	hop1 := khistory.Series{Chain: "main", Hop: 1, Pool: "exit", Link: "x2"}
	for i := -15; i <= 5; i++ {
		st := khistory.Stats{ProbeOK: 2, TTFB: 90 * time.Millisecond, Down: 4096}
		if i >= -8 && i < -5 {
			st = khistory.Stats{ProbeFail: 2, Dead: 3}
		}
		f.history = append(f.history, khistory.Record{Time: now.Add(time.Duration(i) * time.Minute), Kind: khistory.Sample, Series: hop1, Stats: st})
	}
	f.history = append(f.history,
		khistory.Record{Time: now.Add(-20 * time.Minute), Kind: khistory.Event, Series: khistory.HostSeries, What: "hold", Cause: "link-down", Confidence: "high"},
		khistory.Record{Time: now.Add(-19 * time.Minute), Kind: khistory.Event, Series: khistory.HostSeries, What: "recover", Cause: "link-down", Detail: []string{"local read ok"}},
		khistory.Record{Time: now.Add(-8 * time.Minute), Kind: khistory.Event, Series: hop1, What: "fault", Cause: "dpi-sni-filter", Confidence: "high",
			Detail: []string{"server (through hop 0): TCP ok, TLS with its SNI reset", "benign SNI: ok"}, Addr: "203.0.113.7:443",
			Attrs: map[string]string{"trigger": "stall", "evidence": diag.SnapshotOf(diag.Evidence{Trigger: "stall", Hop: 1, Hops: 2,
				Prefix: []diag.ProbeResult{{OK: true, Stage: diag.StageDone}, {Stage: diag.StageTLS, Outcome: diag.Reset}},
				Flows:  []router.Flow{{Up: 900, Down: 16 << 10, Dur: 3 * time.Second, Idle: 2 * time.Second, Unanswered: 900}}}).JSON()}},
		khistory.Record{Time: now.Add(-7 * time.Minute), Kind: khistory.Event, Series: hop1, What: "failover",
			Attrs: map[string]string{"from": "x1", "to": "x2", "cause": "dpi-sni-filter", "trigger": "stall"}},
		khistory.Record{Time: now.Add(-5 * time.Minute), Kind: khistory.Event, Series: hop1, What: "clear", Cause: "dpi-sni-filter", Detail: []string{"probe ok"}},
	)
	m := start(f)
	m.Update(tea.WindowSizeMsg{Width: 140, Height: 80})
	keys(m, "6")
	// The sample fetch the load started (the test driver stops at it).
	m.hv.around = map[string]*around{}
	drive(m, m.hv.fetchAround(m))
	v := m.View()
	for _, want := range []string{"faults(24h)[1/2]", "dpi-sni-filter", "3m", "link-down", "1m",
		"path layer", "TLS naming the server's SNI is blocked", "203.0.113.7:443", "TLS with its SNI reset", "benign SNI: ok",
		"cleared after 3m: probe ok", "probes", "ok 26 · fail 6", "dead", "▲ fault · △ clear", "failover",
		"noticed by  stall", "measurements", "hops 0-1 tls reset", "flows    1, the largest:", "while it lasted", "x1 → x2; cause dpi-sni-filter"} {
		if !strings.Contains(v, want) {
			t.Errorf("health lacks %q:\n%s", want, v)
		}
	}
	keys(m, "down", "down")
	if v := m.View(); !strings.Contains(v, "held 1m, recovered: local read ok") || !strings.Contains(v, "gw rtt") {
		t.Errorf("the hold's detail:\n%s", v)
	}
	keys(m, "/")
	typeText(m, "sni")
	keys(m, "enter")
	if v := m.View(); !strings.Contains(v, "faults(24h)[1/1] </sni>") || strings.Contains(v, "link-down (local layer)") {
		t.Errorf("filter:\n%s", v)
	}
	keys(m, "esc", "a")
	if v := m.View(); !strings.Contains(v, "events(24h)[3/5]") {
		t.Errorf("every event:\n%s", v)
	}
	keys(m, "[")
	if v := m.View(); !strings.Contains(v, "events(6h)") {
		t.Errorf("span:\n%s", v)
	}
	keys(m, "D", "y")
	if len(f.diagnosed) != 1 || f.diagnosed[0] != "main/-1" {
		t.Fatalf("diagnosed %v", f.diagnosed)
	}
	// A narrow terminal stacks the detail under the list.
	m.Update(tea.WindowSizeMsg{Width: 90, Height: 40})
	if v := m.View(); !strings.Contains(v, " detail") {
		t.Errorf("stacked detail:\n%s", v)
	}
}

// "?" shows the tab's keys, ":" jumps to a tab by name, and Overview's
// enter opens the hop's pool at its link.
func TestHelpCommandAndDrill(t *testing.T) {
	f := newFake()
	m := start(f)
	keys(m, "?")
	if v := m.View(); !strings.Contains(v, "help(overview)") || !strings.Contains(v, "<D>") || !strings.Contains(v, "fail over") {
		t.Errorf("help:\n%s", v)
	}
	keys(m, "x")
	if m.help {
		t.Fatal("help stayed open")
	}
	keys(m, ":")
	typeText(m, "hl")
	keys(m, "enter")
	if m.tab != tabHealth {
		t.Fatalf("tab %d after :hl", m.tab)
	}
	keys(m, ":")
	typeText(m, "nope")
	keys(m, "enter")
	if m.tab != tabHealth || !m.msgErr {
		t.Fatalf("unknown command: tab %d msg %q", m.tab, m.msg)
	}
	keys(m, "1", "down", "right", "enter")
	if m.tab != tabPools || m.pv.pool != 1 || m.pv.shown[m.pv.tbl.cur].Name != "x2" {
		t.Fatalf("drill: tab %d pool %d cur %d", m.tab, m.pv.pool, m.pv.tbl.cur)
	}
	if v := m.View(); !strings.Contains(v, "pools(exit)[2/2]") {
		t.Errorf("pools title:\n%s", v)
	}
	keys(m, "/")
	typeText(m, "x1")
	keys(m, "enter")
	if v := m.View(); !strings.Contains(v, "pools(exit)[1/1] </x1>") || strings.Contains(v, " x2 ") {
		t.Errorf("pools filter:\n%s", v)
	}
	keys(m, "enter")
	if m.prompt == nil || !strings.Contains(m.prompt.text, `"x1"`) {
		t.Fatalf("filtered pick: %+v", m.prompt)
	}
}

// The arrows move through one hierarchy: the tab bar, then each tab's
// levels; ←/→ act on the nearest horizontal level, else switch tabs.
func TestNavigation(t *testing.T) {
	f := newFake()
	m := start(f)
	if m.tab != tabOverview || m.depth() != 0 {
		t.Fatalf("starts at tab %d depth %d", m.tab, m.depth())
	}
	keys(m, "right")
	if m.tab != tabPools || m.depth() != 0 {
		t.Fatalf("→ on the tab bar: tab %d depth %d", m.tab, m.depth())
	}
	keys(m, "right", "right", "right", "right", "right")
	if m.tab != tabHealth {
		t.Fatalf("→ past the last tab: tab %d", m.tab)
	}
	// Overview: ↓ into the hops, ←/→ along the chain, ↑ back to the tabs.
	keys(m, "1", "down", "right")
	if m.depth() != 1 || m.ov.selected(m) != (hopRef{"main", 1}) {
		t.Fatalf("hops: depth %d selected %v", m.depth(), m.ov.selected(m))
	}
	if v := m.View(); !strings.Contains(v, "overview[1 chain] main hop 1 › hops") {
		t.Errorf("no crumb:\n%s", v)
	}
	keys(m, "up")
	if m.depth() != 0 {
		t.Fatalf("↑ from the only chain: depth %d", m.depth())
	}
	// A plain list has no horizontal level: ←/→ switch tabs from it.
	keys(m, "3", "down", "right")
	if m.tab != tabLeases || m.depth() != 0 {
		t.Fatalf("→ in the logs: tab %d depth %d", m.tab, m.depth())
	}
	// Pools: chips, then links; ↑ on the first link goes back to the chips.
	keys(m, "2", "down", "down")
	if m.depth() != 2 {
		t.Fatalf("pools depth %d", m.depth())
	}
	keys(m, "right")
	if m.pv.pool != 1 || m.depth() != 2 {
		t.Fatalf("→ on the links moves the pool: pool %d depth %d", m.pv.pool, m.depth())
	}
	keys(m, "up")
	if m.depth() != 1 {
		t.Fatalf("↑ on the first link: depth %d", m.depth())
	}
	keys(m, "esc")
	if m.depth() != 0 {
		t.Fatalf("esc on the chips: depth %d", m.depth())
	}
	// A jump returns with esc.
	keys(m, "1", "down", "enter")
	if m.tab != tabPools || m.depth() != 2 || !strings.Contains(m.View(), "(esc: back to overview)") {
		t.Fatalf("jump: tab %d depth %d", m.tab, m.depth())
	}
	keys(m, "esc")
	if m.tab != tabOverview || m.depth() != 1 || len(m.back) != 0 {
		t.Fatalf("esc after a jump: tab %d depth %d back %v", m.tab, m.depth(), m.back)
	}
	// Health side by side: → into the detail, ← back to the list.
	f.history = []khistory.Record{{Time: time.Now().Add(-time.Minute), Kind: khistory.Event, Series: khistory.Series{Chain: "main", Hop: 0}, What: "fault", Cause: "auth-rejected"}}
	m.Update(tea.WindowSizeMsg{Width: 160, Height: 40})
	keys(m, "6", "down", "right")
	if m.depth() != 2 || !m.hv.focus {
		t.Fatalf("→ to the detail: depth %d", m.depth())
	}
	keys(m, "left")
	if m.depth() != 1 || m.tab != tabHealth {
		t.Fatalf("← to the list: tab %d depth %d", m.tab, m.depth())
	}
}

// clickZone clicks the middle of zone id as last drawn.
func clickZone(t *testing.T, m *Model, id string, button tea.MouseButton) {
	t.Helper()
	m.View()
	for _, z := range m.zones.last {
		if z.id == id {
			_, cmd := m.Update(tea.MouseMsg{X: (z.x0 + z.x1) / 2, Y: (z.y0 + z.y1) / 2, Button: button, Action: tea.MouseActionPress})
			drive(m, cmd)
			return
		}
	}
	var ids []string
	for _, z := range m.zones.last {
		ids = append(ids, z.id)
	}
	t.Fatalf("no zone %q (have %v)", id, ids)
}

// Clicks focus and select what is under them, a second click acts on it;
// the wheel scrolls.
func TestMouse(t *testing.T) {
	f := newFake()
	m := start(f)
	clickZone(t, m, "tab/1", tea.MouseButtonLeft)
	if m.tab != tabPools {
		t.Fatalf("tab click: tab %d", m.tab)
	}
	clickZone(t, m, "pool/1", tea.MouseButtonLeft)
	if m.pv.pool != 1 || m.depth() != 1 {
		t.Fatalf("pool click: pool %d depth %d", m.pv.pool, m.depth())
	}
	clickZone(t, m, "row/pools/1", tea.MouseButtonLeft)
	if m.pv.tbl.cur != 1 || m.depth() != 2 || m.prompt != nil {
		t.Fatalf("row click: cur %d depth %d prompt %v", m.pv.tbl.cur, m.depth(), m.prompt)
	}
	clickZone(t, m, "row/pools/1", tea.MouseButtonLeft)
	if m.prompt == nil || !strings.Contains(m.prompt.text, `"x2"`) {
		t.Fatalf("second click: prompt %v", m.prompt)
	}
	keys(m, "n")
	clickZone(t, m, "row/pools/0", tea.MouseButtonWheelDown)
	if m.pv.tbl.cur != 1 {
		t.Fatalf("wheel: cur %d", m.pv.tbl.cur)
	}
	clickZone(t, m, "tab/0", tea.MouseButtonLeft)
	clickZone(t, m, "hop/main/1", tea.MouseButtonLeft)
	if m.ov.selected(m) != (hopRef{"main", 1}) || m.depth() != 1 {
		t.Fatalf("hop click: %v depth %d", m.ov.selected(m), m.depth())
	}
	clickZone(t, m, "hop/main/1", tea.MouseButtonLeft)
	if m.tab != tabPools || m.pv.pool != 1 {
		t.Fatalf("second hop click: tab %d pool %d", m.tab, m.pv.pool)
	}
	keys(m, "esc", "5")
	clickZone(t, m, "pane/4", tea.MouseButtonLeft)
	if m.cfg.pane != paneListeners {
		t.Fatalf("section click: pane %d", m.cfg.pane)
	}
	clickZone(t, m, "row/config/1", tea.MouseButtonLeft)
	if m.cfg.cur[paneListeners] != 1 || m.depth() != 2 {
		t.Fatalf("config row click: cur %d depth %d", m.cfg.cur[paneListeners], m.depth())
	}
}

func TestZones(t *testing.T) {
	var z zones
	screen := "ab" + z.mark("one", "cd") + "e\n" + z.mark("box", "┌─┐\n│x│\n└─┘") + "\n" + z.mark("cut", "xyz")
	// Drop the last end marker, as a truncation past it would.
	screen = screen[:strings.LastIndex(screen, "\x1b[")]
	out := z.scan(screen)
	if out != "abcde\n┌─┐\n│x│\n└─┘\nxyz" {
		t.Fatalf("stripped %q", out)
	}
	for _, tc := range []struct {
		x, y int
		want string
	}{{2, 0, "one"}, {3, 0, "one"}, {4, 0, ""}, {1, 2, "box"}, {2, 3, "box"}, {3, 2, ""}, {2, 4, "cut"}, {0, 9, ""}} {
		if got := z.hit(tc.x, tc.y); got != tc.want {
			t.Errorf("hit(%d,%d) = %q, want %q", tc.x, tc.y, got, tc.want)
		}
	}
}

// x exports the span as Markdown and JSON, X the selected fault alone.
func TestHealthExport(t *testing.T) {
	f := newFake()
	now := time.Now()
	hop1 := khistory.Series{Chain: "main", Hop: 1, Link: "x2"}
	f.history = []khistory.Record{
		{Time: now.Add(-30 * time.Minute), Kind: khistory.Event, Series: hop1, What: "fault", Cause: "dpi-tls-block", Confidence: "high", Detail: []string{"TLS reset"}},
		{Time: now.Add(-25 * time.Minute), Kind: khistory.Event, Series: hop1, What: "clear", Cause: "dpi-tls-block", Detail: []string{"probe ok"}},
		{Time: now.Add(-10 * time.Minute), Kind: khistory.Event, Series: hop1, What: "fault", Cause: "auth-rejected"},
		{Time: now.Add(-28 * time.Minute), Kind: khistory.Sample, Series: hop1, Stats: khistory.Stats{ProbeFail: 3}},
	}
	m := start(f)
	dir := t.TempDir()
	keys(m, "6", "x")
	if m.hv.export == nil || !m.typing() {
		t.Fatal("no export form")
	}
	m.hv.export.inputs[0].SetValue(filepath.Join(dir, "all"))
	keys(m, "enter")
	if m.hv.export != nil || !strings.Contains(m.msg, "exported 2 faults") {
		t.Fatalf("export: form %v, footer %q", m.hv.export, m.msg)
	}
	md, err := os.ReadFile(filepath.Join(dir, "all.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(md), "# kudzu health report: node") || !strings.Contains(string(md), "cleared after 5m (probe ok)") {
		t.Errorf("markdown:\n%s", md)
	}
	if fi, err := os.Stat(filepath.Join(dir, "all.json")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("json: %v %v", fi, err)
	}
	// The selected fault alone: the newest is first.
	keys(m, "down", "down", "X")
	m.hv.export.inputs[0].SetValue(filepath.Join(dir, "one"))
	keys(m, "enter")
	var doc struct {
		Faults []struct{ Cause string }
	}
	b, _ := os.ReadFile(filepath.Join(dir, "one.json"))
	if err := json.Unmarshal(b, &doc); err != nil || len(doc.Faults) != 1 || doc.Faults[0].Cause != "dpi-tls-block" {
		t.Fatalf("one fault: %v %+v\n%s", err, doc, m.msg)
	}
}
