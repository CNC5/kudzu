// Package tui is `kudzu tui`: a full-screen client of the control socket
// that shows the running chain, steers it (failover, link selection, pool
// refresh) and edits the config the daemon hot-reloads.
package tui

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"

	"kudzu/internal/control"
	khistory "kudzu/internal/history"
)

// API is what the TUI needs of the daemon; *control.Client implements it.
type API interface {
	Status(ctx context.Context) (*control.Status, error)
	Pools(ctx context.Context) ([]control.PoolStatus, error)
	Logs(ctx context.Context, after uint64) ([]control.LogRecord, error)
	Failover(ctx context.Context, chain string, hop int) (control.ActionResult, error)
	Restart(ctx context.Context, chain string, hop int) (control.ActionResult, error)
	Select(ctx context.Context, chain string, hop, index int) (control.ActionResult, error)
	Refresh(ctx context.Context, pool string) (control.ActionResult, error)
	Config(ctx context.Context) (*control.ConfigDoc, error)
	PutConfig(ctx context.Context, content, baseHash string) (control.ActionResult, error)
	History(ctx context.Context, q control.HistoryQuery) ([]khistory.Record, error)
	Diagnose(ctx context.Context, chain string, hop int) (*control.DiagnoseResult, error)
}

// Options adjust the TUI.
type Options struct {
	// NoMouse leaves the mouse to the terminal (text selection) instead of
	// clicking and scrolling the TUI.
	NoMouse bool
	// Version names this build in health exports.
	Version string
}

// Run shows the TUI until the user quits.
func Run(api API, o Options) error {
	m := New(api)
	m.version = o.Version
	opts := []tea.ProgramOption{tea.WithAltScreen()}
	if !o.NoMouse {
		opts = append(opts, tea.WithMouseCellMotion())
	}
	_, err := tea.NewProgram(m, opts...).Run()
	return err
}

const (
	statusEvery = time.Second
	logsEvery   = 500 * time.Millisecond
	callTimeout = 15 * time.Second
	// diagnoseTimeout bounds an on-demand diagnosis, which probes and
	// checks before it answers.
	diagnoseTimeout = 2 * time.Minute
	// history is how many status samples the rate sparklines span.
	history = 60
)

type tab int

const (
	tabOverview tab = iota
	tabPools
	tabLogs
	tabLeases
	tabConfig
	tabHealth
	numTabs
)

var tabNames = [numTabs]string{"Overview", "Pools", "Logs", "Leases", "Config", "Health"}

// Messages.
type (
	statusMsg struct {
		s   *control.Status
		at  time.Time
		err error
	}
	poolsMsg struct {
		pools []control.PoolStatus
		err   error
	}
	logsMsg struct {
		recs []control.LogRecord
		err  error
	}
	actionMsg struct {
		what string
		res  control.ActionResult
		err  error
	}
	statusTick struct{}
	logsTick   struct{}
)

// prompt is a question in the footer; a key of keys answers it, any other
// key dismisses it.
type prompt struct {
	text string
	keys map[string]tea.Cmd
}

// Model is the root model.
type Model struct {
	api    API
	width  int
	height int
	tab    tab
	// depths are each tab's focused level (0: the tab bar); back the jumps
	// esc returns from.
	depths [numTabs]int
	back   []crumb
	zones  zones
	// version names the build in exports.
	version string

	status    *control.Status
	statusErr error
	// prev is the sample rates are computed against; rates the last ones.
	prev     *control.Status
	prevAt   time.Time
	rates    rates
	userHist []float64 // user bytes/s (up+down), oldest first
	// hopHist is each hop's bytes/s (up+down), keyed by hopRef.key.
	hopHist map[string][]float64

	pools    []control.PoolStatus
	poolsErr error

	logs   logView
	ov     overview
	pv     poolsView
	cfg    configEditor
	hv     healthView
	lv     leasesView
	msg    string // footer: last action's outcome
	msgErr bool
	prompt *prompt
	// help is the "?" overlay; cmd the ":" command bar while cmdOpen.
	help    bool
	cmdOpen bool
	cmd     textinput.Model
}

// rates are bytes per second from the last two status samples; hop rates
// are keyed by hopRef.key.
type rates struct {
	userUp, userDown float64
	hopUp, hopDown   map[string]float64
}

// hopRef is one hop of one chain.
type hopRef struct {
	chain string
	i     int
}

func (r hopRef) key() string { return fmt.Sprintf("%s/%d", r.chain, r.i) }

func (r hopRef) String() string { return fmt.Sprintf("%s hop %d", r.chain, r.i) }

// hopsOf lists every hop of every chain, chain by chain.
func hopsOf(s *control.Status) []hopRef {
	if s == nil {
		return nil
	}
	var out []hopRef
	for _, c := range s.Chains {
		for i := range c.Hops {
			out = append(out, hopRef{c.Name, i})
		}
	}
	return out
}

// hopStatus returns the status of hop r.
func hopStatus(s *control.Status, r hopRef) (control.HopStatus, bool) {
	if c := s.Chain(r.chain); c != nil && r.i < len(c.Hops) {
		return c.Hops[r.i], true
	}
	return control.HopStatus{}, false
}

// New returns the root model over api.
func New(api API) *Model {
	m := &Model{api: api, width: 100, height: 30}
	m.logs = newLogView()
	m.cfg = newConfigEditor()
	m.pv = newPoolsView()
	m.lv = leasesView{filter: newFilterBox()}
	m.hv = newHealthView()
	m.cmd = newCommandInput()
	for _, t := range []*table{&m.pv.tbl, &m.lv.tbl, &m.hv.tbl} {
		t.z = &m.zones
	}
	m.pv.tbl.name, m.lv.tbl.name, m.hv.tbl.name = "pools", "leases", "health"
	return m
}

func (m *Model) Init() tea.Cmd {
	return tea.Batch(m.fetchStatus(), m.fetchLogs(), m.fetchPools())
}

func call[T any](f func(context.Context) (T, error)) (T, error) {
	ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
	defer cancel()
	return f(ctx)
}

func (m *Model) fetchStatus() tea.Cmd {
	api := m.api
	return func() tea.Msg {
		s, err := call(api.Status)
		return statusMsg{s: s, at: time.Now(), err: err}
	}
}

func (m *Model) fetchPools() tea.Cmd {
	api := m.api
	return func() tea.Msg {
		p, err := call(api.Pools)
		return poolsMsg{pools: p, err: err}
	}
}

func (m *Model) fetchLogs() tea.Cmd {
	api, after := m.api, m.logs.lastSeq
	return func() tea.Msg {
		recs, err := call(func(ctx context.Context) ([]control.LogRecord, error) { return api.Logs(ctx, after) })
		return logsMsg{recs: recs, err: err}
	}
}

// action runs an action and reports it in the footer; pools and status are
// refetched after it.
func (m *Model) action(what string, f func(context.Context) (control.ActionResult, error)) tea.Cmd {
	return func() tea.Msg {
		res, err := call(f)
		return actionMsg{what: what, res: res, err: err}
	}
}

// diagnose diagnoses a chain (hop < 0: all of it) now and reports the
// verdict in the footer.
func (m *Model) diagnose(chain string, hop int) tea.Cmd {
	api := m.api
	what := "diagnose " + chain
	if hop >= 0 {
		what = fmt.Sprintf("diagnose %s hop %d", chain, hop)
	}
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), diagnoseTimeout)
		defer cancel()
		r, err := api.Diagnose(ctx, chain, hop)
		if err != nil {
			return actionMsg{what: what, err: err}
		}
		return actionMsg{what: what, res: control.ActionResult{Note: control.FaultLine(&r.Fault)}}
	}
}

func (m *Model) confirm(text string, yes tea.Cmd) {
	m.prompt = &prompt{text: text + " [y/N]", keys: map[string]tea.Cmd{"y": yes}}
}

func (m *Model) note(s string, isErr bool) {
	m.msg, m.msgErr = s, isErr
}

// describeErr turns an API error into what the user can do about it.
func describeErr(err error) string {
	switch {
	case control.IsCode(err, 403):
		return "permission denied: run `sudo kudzu tui` (or as the daemon's user) to change things"
	case errors.Is(err, control.ErrUnreachable):
		return err.Error()
	}
	return err.Error()
}

func (m *Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		return m, nil

	case statusMsg:
		m.onStatus(msg)
		return m, tea.Tick(statusEvery, func(time.Time) tea.Msg { return statusTick{} })
	case statusTick:
		return m, m.fetchStatus()

	case logsMsg:
		if msg.err == nil {
			m.logs.add(msg.recs)
		}
		return m, tea.Tick(logsEvery, func(time.Time) tea.Msg { return logsTick{} })
	case logsTick:
		return m, m.fetchLogs()

	case poolsMsg:
		m.pools, m.poolsErr = msg.pools, msg.err
		m.pv.clamp(m.pools)
		return m, nil

	case actionMsg:
		if msg.err != nil {
			m.note(msg.what+": "+describeErr(msg.err), true)
		} else {
			text := msg.what + ": done"
			if msg.res.Note != "" {
				text = msg.what + ": " + msg.res.Note
			}
			m.note(text, false)
		}
		cmds := []tea.Cmd{m.fetchStatus(), m.fetchPools()}
		if m.tab == tabHealth {
			m.hv.gen++
			cmds = append(cmds, m.fetchHistory())
		}
		return m, tea.Batch(cmds...)

	case editDone:
		msg.do()
		return m, nil

	case configMsg, putMsg, editorDoneMsg:
		return m, m.cfg.update(m, msg)

	case historyMsg, historyTick, aroundMsg, exportMsg:
		return m, m.hv.update(m, msg)

	case tea.KeyMsg:
		return m, m.onKey(msg)
	case tea.MouseMsg:
		return m, m.onMouse(msg)
	}
	return m, nil
}

func (m *Model) onStatus(msg statusMsg) {
	if msg.err != nil {
		m.statusErr = msg.err
		return
	}
	m.statusErr = nil
	s := msg.s
	if m.prev != nil {
		dt := msg.at.Sub(m.prevAt).Seconds()
		if dt > 0 {
			rate := func(now, then int64) float64 {
				if now < then {
					return 0 // a counter reset with the daemon
				}
				return float64(now-then) / dt
			}
			r := rates{
				userUp:   rate(s.Traffic.UserUp, m.prev.Traffic.UserUp),
				userDown: rate(s.Traffic.UserDown, m.prev.Traffic.UserDown),
				hopUp:    map[string]float64{},
				hopDown:  map[string]float64{},
			}
			hist := map[string][]float64{}
			for _, ref := range hopsOf(s) {
				h, _ := hopStatus(s, ref)
				was, ok := hopStatus(m.prev, ref)
				if !ok {
					continue
				}
				k := ref.key()
				r.hopUp[k] = rate(h.Bytes.Up, was.Bytes.Up)
				r.hopDown[k] = rate(h.Bytes.Down, was.Bytes.Down)
				hist[k] = push(m.hopHist[k], r.hopUp[k]+r.hopDown[k])
			}
			m.rates = r
			m.userHist = push(m.userHist, r.userUp+r.userDown)
			m.hopHist = hist
		}
	} else {
		m.rates = rates{}
		m.hopHist = nil
	}
	m.prev, m.prevAt, m.status = s, msg.at, s
	m.ov.clamp(len(hopsOf(s)))
	m.hv.refresh(m)
}

func push(h []float64, v float64) []float64 {
	h = append(h, v)
	if len(h) > history {
		h = h[len(h)-history:]
	}
	return h
}

func (m *Model) onKey(k tea.KeyMsg) tea.Cmd {
	key := k.String()
	if key == "ctrl+c" {
		return tea.Quit
	}
	if p := m.prompt; p != nil {
		m.prompt = nil
		if cmd, ok := p.keys[key]; ok {
			return cmd
		}
		m.note("cancelled", false)
		return nil
	}
	if m.help {
		m.help = false
		return nil
	}
	if m.cmdOpen {
		return m.commandKey(k)
	}
	// A focused input (or the config's diff) takes every key.
	if m.modal() {
		return m.tabKey(k)
	}
	switch key {
	case "q":
		return m.quit()
	case "?":
		m.help = true
		return nil
	case ":":
		m.cmdOpen = true
		m.cmd.SetValue("")
		return m.cmd.Focus()
	case "tab":
		return m.setTab((m.tab + 1) % numTabs)
	case "shift+tab":
		return m.setTab((m.tab + numTabs - 1) % numTabs)
	case "1", "2", "3", "4", "5", "6":
		return m.setTab(tab(key[0] - '1'))
	}
	if cmd, ok := m.navKey(k); ok {
		return cmd
	}
	return m.tabKey(k)
}

// modal reports whether the tab takes every key: a text input has focus, or
// the config's diff is up.
func (m *Model) modal() bool {
	return m.typing() || m.tab == tabConfig && m.cfg.diff != nil
}

// quit quits, asking first when config edits would be lost.
func (m *Model) quit() tea.Cmd {
	if m.cfg.dirty {
		m.prompt = &prompt{text: "discard unwritten config edits and quit? [y/N]", keys: map[string]tea.Cmd{"y": tea.Quit}}
		return nil
	}
	return tea.Quit
}

func (m *Model) typing() bool {
	switch m.tab {
	case tabPools:
		return m.pv.filter.active
	case tabLogs:
		return m.logs.filter.active
	case tabLeases:
		return m.lv.filter.active
	case tabConfig:
		return m.cfg.form != nil
	case tabHealth:
		return m.hv.filter.active || m.hv.export != nil
	}
	return false
}

// setTab switches to tab t at its tab bar, forgetting the jumps made.
func (m *Model) setTab(t tab) tea.Cmd {
	m.back = nil
	cmd := m.switchTab(t)
	m.setDepth(0)
	return cmd
}

// switchTab shows tab t, fetching what it shows.
func (m *Model) switchTab(t tab) tea.Cmd {
	m.tab = t
	switch t {
	case tabPools:
		return m.fetchPools()
	case tabConfig:
		if !m.cfg.loaded && !m.cfg.loading {
			m.cfg.loading = true
			return m.cfg.load(m)
		}
	case tabHealth:
		m.hv.gen++ // a tick left from an earlier visit is superseded
		return m.fetchHistory()
	}
	return nil
}

func (m *Model) tabKey(k tea.KeyMsg) tea.Cmd {
	switch m.tab {
	case tabOverview:
		return m.ov.key(m, k)
	case tabPools:
		return m.pv.key(m, k)
	case tabLogs:
		return m.logs.key(m, k)
	case tabLeases:
		return m.lv.key(m, k)
	case tabConfig:
		return m.cfg.key(m, k)
	case tabHealth:
		return m.hv.key(m, k)
	}
	return nil
}

// bodyHeight is the rows between the header and the footer: the tab's
// frame.
func (m *Model) bodyHeight() int {
	return max(m.height-4, 3)
}

// innerW and innerH are the cells inside the tab's frame.
func (m *Model) innerW() int { return max(m.width-2, 10) }
func (m *Model) innerH() int { return max(m.bodyHeight()-2, 1) }

// bindings are the current tab's keys, as things stand in it.
func (m *Model) bindings() []binding {
	switch m.tab {
	case tabOverview:
		return m.ov.bindings(m.depth())
	case tabPools:
		return m.pv.bindings(m.depth())
	case tabLogs:
		return m.logs.bindings(m.depth())
	case tabLeases:
		return m.lv.bindings(m.depth())
	case tabConfig:
		return m.cfg.bindings(m.depth())
	case tabHealth:
		return m.hv.bindings(m.depth())
	}
	return nil
}

func (m *Model) View() string {
	var b strings.Builder
	b.WriteString(m.header())
	b.WriteString("\n")
	b.WriteString(m.tabBar())
	b.WriteString("\n")
	var title, body string
	switch {
	case m.help:
		title, body = "help("+strings.ToLower(tabNames[m.tab])+")", m.helpView(m.innerW(), m.innerH())
	case m.tab == tabOverview:
		title, body = m.ov.title(m), m.ov.view(m)
	case m.tab == tabPools:
		title, body = m.pv.title(m), m.pv.view(m)
	case m.tab == tabLogs:
		title, body = m.logs.title(), m.logs.view(m.innerW(), m.innerH())
	case m.tab == tabLeases:
		title, body = m.lv.title(m), m.lv.view(m)
	case m.tab == tabConfig:
		title, body = m.cfg.title(), m.cfg.view(m)
	case m.tab == tabHealth:
		title, body = m.hv.title(m), m.hv.view(m)
	}
	if !m.help {
		title += m.crumb()
	}
	b.WriteString(frame(title, body, m.width, m.bodyHeight()))
	b.WriteString("\n")
	b.WriteString(m.footer())
	return m.zones.scan(b.String())
}

func (m *Model) header() string {
	if m.statusErr != nil && m.status == nil {
		return errStyle.Render(" kudzu · " + describeErr(m.statusErr) + " · retrying")
	}
	if m.status == nil {
		return titleStyle.Render(" kudzu") + dimStyle.Render(" · connecting…")
	}
	s := m.status
	name := s.Name
	if name == "" {
		name = "kudzu"
	}
	parts := []string{titleStyle.Render(" kudzu · " + name), chainHealth(s), "up " + s.Uptime}
	if m.statusErr != nil {
		parts = append(parts, errStyle.Render("lost contact: "+describeErr(m.statusErr)))
	}
	return truncate(strings.Join(parts, dimStyle.Render(" │ ")), m.width)
}

func chainHealth(s *control.Status) string {
	up, hops := 0, 0
	for _, c := range s.Chains {
		for _, h := range c.Hops {
			hops++
			if h.Up {
				up++
			}
		}
	}
	what := "chain"
	if len(s.Chains) > 1 {
		what = fmt.Sprintf("%d chains", len(s.Chains))
	}
	switch {
	case hops == 0:
		return errStyle.Render("no chain")
	case up == hops:
		return okStyle.Render(fmt.Sprintf("%s up (%d hop%s)", what, up, plural(up)))
	case up == 0:
		return errStyle.Render(what + " down")
	}
	return warnStyle.Render(fmt.Sprintf("%s degraded (%d/%d hops up)", what, up, hops))
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

func (m *Model) tabBar() string {
	var parts []string
	for i, n := range tabNames {
		label := fmt.Sprintf(" %d %s ", i+1, n)
		if tab(i) == tabConfig && m.cfg.dirty {
			label = fmt.Sprintf(" %d %s* ", i+1, n)
		}
		st := tabStyle
		switch {
		case tab(i) == m.tab && m.depth() == 0:
			st = activeTabStyle
		case tab(i) == m.tab:
			st = openTabStyle
		}
		parts = append(parts, m.zones.mark(fmt.Sprintf("tab/%d", i), st.Render(label)))
	}
	return truncate(strings.Join(parts, ""), m.width)
}

func (m *Model) footer() string {
	if m.prompt != nil {
		return "\n" + warnStyle.Render(truncate(" "+m.prompt.text, m.width))
	}
	msg := "\n"
	if m.msg != "" {
		st := okStyle
		if m.msgErr {
			st = errStyle
		}
		msg = st.Render(truncate(" "+m.msg, m.width)) + "\n"
	}
	if m.cmdOpen {
		return msg + " " + m.cmd.View()
	}
	bs := m.bindings()
	if !m.typing() && !m.help {
		bs = append(bs, binding{"?", "help"}, binding{":", "command"}, binding{"q", "quit"})
	}
	return msg + truncate(" "+renderBindings(bs), m.width)
}
