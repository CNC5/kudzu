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

	tea "github.com/charmbracelet/bubbletea"

	"kudzu/internal/control"
)

// API is what the TUI needs of the daemon; *control.Client implements it.
type API interface {
	Status(ctx context.Context) (*control.Status, error)
	Pools(ctx context.Context) ([]control.PoolStatus, error)
	Logs(ctx context.Context, after uint64) ([]control.LogRecord, error)
	Failover(ctx context.Context, hop int) (control.ActionResult, error)
	Restart(ctx context.Context, hop int) (control.ActionResult, error)
	Select(ctx context.Context, hop, index int) (control.ActionResult, error)
	Refresh(ctx context.Context, pool string) (control.ActionResult, error)
	Config(ctx context.Context) (*control.ConfigDoc, error)
	PutConfig(ctx context.Context, content, baseHash string) (control.ActionResult, error)
}

// Run shows the TUI until the user quits.
func Run(api API) error {
	_, err := tea.NewProgram(New(api), tea.WithAltScreen()).Run()
	return err
}

const (
	statusEvery = time.Second
	logsEvery   = 500 * time.Millisecond
	callTimeout = 15 * time.Second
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
	numTabs
)

var tabNames = [numTabs]string{"Overview", "Pools", "Logs", "Leases", "Config"}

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

	status    *control.Status
	statusErr error
	// prev is the sample rates are computed against; rates the last ones.
	prev     *control.Status
	prevAt   time.Time
	rates    rates
	userHist []float64 // user bytes/s (up+down), oldest first
	hopHist  [][]float64

	pools    []control.PoolStatus
	poolsErr error

	logs   logView
	ov     overview
	pv     poolsView
	cfg    configEditor
	msg    string // footer: last action's outcome
	msgErr bool
	prompt *prompt
}

// rates are bytes per second from the last two status samples.
type rates struct {
	userUp, userDown float64
	hopUp, hopDown   []float64
}

// New returns the root model over api.
func New(api API) *Model {
	m := &Model{api: api, width: 100, height: 30}
	m.logs = newLogView()
	m.cfg = newConfigEditor()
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
		return m, tea.Batch(m.fetchStatus(), m.fetchPools())

	case editDone:
		msg.do()
		return m, nil

	case configMsg, putMsg, editorDoneMsg:
		return m, m.cfg.update(m, msg)

	case tea.KeyMsg:
		return m, m.onKey(msg)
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
	if m.prev != nil && len(m.prev.Hops) == len(s.Hops) {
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
				hopUp:    make([]float64, len(s.Hops)),
				hopDown:  make([]float64, len(s.Hops)),
			}
			for i, h := range s.Hops {
				r.hopUp[i] = rate(h.Bytes.Up, m.prev.Hops[i].Bytes.Up)
				r.hopDown[i] = rate(h.Bytes.Down, m.prev.Hops[i].Bytes.Down)
			}
			m.rates = r
			m.userHist = push(m.userHist, r.userUp+r.userDown)
			m.hopHist = m.hopHist[:min(len(m.hopHist), len(s.Hops))]
			for i := range s.Hops {
				if i == len(m.hopHist) {
					m.hopHist = append(m.hopHist, nil)
				}
				m.hopHist[i] = push(m.hopHist[i], r.hopUp[i]+r.hopDown[i])
			}
		}
	} else {
		m.rates = rates{}
		m.hopHist = nil
	}
	m.prev, m.prevAt, m.status = s, msg.at, s
	m.ov.clamp(len(s.Hops))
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
	// A focused input takes every key.
	if m.typing() {
		return m.tabKey(k)
	}
	switch key {
	case "q":
		if m.tab == tabConfig && m.cfg.dirty {
			m.prompt = &prompt{text: "discard unwritten config edits and quit? [y/N]", keys: map[string]tea.Cmd{"y": tea.Quit}}
			return nil
		}
		return tea.Quit
	case "tab":
		return m.setTab((m.tab + 1) % numTabs)
	case "shift+tab":
		return m.setTab((m.tab + numTabs - 1) % numTabs)
	case "1", "2", "3", "4", "5":
		return m.setTab(tab(key[0] - '1'))
	}
	return m.tabKey(k)
}

func (m *Model) typing() bool {
	switch m.tab {
	case tabLogs:
		return m.logs.searching
	case tabConfig:
		return m.cfg.form != nil
	}
	return false
}

func (m *Model) setTab(t tab) tea.Cmd {
	m.tab = t
	switch t {
	case tabPools:
		return m.fetchPools()
	case tabConfig:
		if !m.cfg.loaded && !m.cfg.loading {
			m.cfg.loading = true
			return m.cfg.load(m)
		}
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
		return m.logs.key(k, m.bodyHeight())
	case tabConfig:
		return m.cfg.key(m, k)
	}
	return nil
}

// bodyHeight is the rows between the header and the footer.
func (m *Model) bodyHeight() int {
	return max(m.height-4, 3)
}

func (m *Model) View() string {
	var b strings.Builder
	b.WriteString(m.header())
	b.WriteString("\n")
	b.WriteString(m.tabBar())
	b.WriteString("\n")
	var body string
	switch m.tab {
	case tabOverview:
		body = m.ov.view(m)
	case tabPools:
		body = m.pv.view(m)
	case tabLogs:
		body = m.logs.view(m.width, m.bodyHeight())
	case tabLeases:
		body = leasesView(m)
	case tabConfig:
		body = m.cfg.view(m)
	}
	b.WriteString(fit(body, m.width, m.bodyHeight()))
	b.WriteString("\n")
	b.WriteString(m.footer())
	return b.String()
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
	up := 0
	for _, h := range s.Hops {
		if h.Up {
			up++
		}
	}
	switch {
	case len(s.Hops) == 0:
		return errStyle.Render("no chain")
	case up == len(s.Hops):
		return okStyle.Render(fmt.Sprintf("chain up (%d hop%s)", up, plural(up)))
	case up == 0:
		return errStyle.Render("chain down")
	}
	return warnStyle.Render(fmt.Sprintf("chain degraded (%d/%d hops up)", up, len(s.Hops)))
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
		if tab(i) == m.tab {
			parts = append(parts, activeTabStyle.Render(label))
		} else {
			parts = append(parts, tabStyle.Render(label))
		}
	}
	return truncate(strings.Join(parts, ""), m.width)
}

func (m *Model) footer() string {
	if m.prompt != nil {
		return warnStyle.Render(" " + m.prompt.text)
	}
	msg := ""
	if m.msg != "" {
		st := okStyle
		if m.msgErr {
			st = errStyle
		}
		msg = st.Render(" "+m.msg) + "\n"
	} else {
		msg = "\n"
	}
	var hints string
	switch m.tab {
	case tabOverview:
		hints = "←/→ hop · f fail over · R restart · r refresh pool · a refresh all"
	case tabPools:
		hints = "↑/↓ link · ←/→ pool · enter use link · r refresh pool"
	case tabLogs:
		hints = m.logs.hints()
	case tabLeases:
		hints = ""
	case tabConfig:
		hints = m.cfg.hints()
	}
	if !m.typing() {
		hints = strings.TrimPrefix(hints+" · tab/1-5 switch · q quit", " · ")
	}
	return msg + hintStyle.Render(truncate(" "+hints, m.width))
}
