package tui

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"kudzu/internal/config"
	"kudzu/internal/control"
	khistory "kudzu/internal/history"
)

// fakeAPI is a daemon held in memory.
type fakeAPI struct {
	status   control.Status
	pools    []control.PoolStatus
	logs     []control.LogRecord
	doc      control.ConfigDoc
	selected []string
	failed   []string
	put      string
	history  []khistory.Record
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
		if q.Kind == "" || r.Kind.String() == q.Kind {
			out = append(out, r)
		}
	}
	return out, nil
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
	keys(m, "right", "f", "y")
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
	keys(m, "2", "right", "enter")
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
	keys(m, "right", "right", "f", "y")
	if len(f.failed) != 1 || f.failed[0] != "short/0" {
		t.Fatalf("failover: %v", f.failed)
	}
	keys(m, "2", "right", "down", "enter")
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
	keys(m, "l", "l")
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
	keys(m, "right", "right", "c")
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
	keys(m, "5", "left")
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
	keys(m, "5", "left")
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
		"dpi-sni-filter at hop 1 (high confidence)", "TLS with its SNI reset", "main probes", "recent diagnoses", "main hop 1"} {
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
