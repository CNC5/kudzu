package main

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"kudzu/internal/config"
	"kudzu/internal/filter"
	"kudzu/internal/link"
	"kudzu/internal/subscription"

	"github.com/charmbracelet/bubbles/spinner"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/mattn/go-runewidth"
)

// runUseTUI fetches the subscription and drives the interactive affinity picker.
// It returns the chosen filter (nil = keep all links) and whether the user
// confirmed writing the config.
func runUseTUI(sub config.SubscriptionConfig, parser subscription.Parser) (*filter.Filter, bool, error) {
	m := newUseModel(sub, parser)
	p := tea.NewProgram(m, tea.WithAltScreen())
	final, err := p.Run()
	if err != nil {
		return nil, false, err
	}
	fm := final.(useModel)
	if fm.err != nil {
		return nil, false, fm.err
	}
	return fm.result, fm.confirmed, nil
}

type useState int

const (
	stateFetching useState = iota
	stateMode
	stateSelect
	stateExpr
	stateConfirm
)

type exprRule struct {
	field string
	op    string
	value string
	not   bool
}

func (r exprRule) String() string {
	prefix := ""
	if r.not {
		prefix = "NOT "
	}
	return fmt.Sprintf("%s%s %s %q", prefix, r.field, r.op, r.value)
}

type fetchedMsg struct {
	links []*link.ProxyLink
	err   error
}

type useModel struct {
	sub    config.SubscriptionConfig
	client *http.Client
	parser subscription.Parser

	state   useState
	spinner spinner.Model
	links   []*link.ProxyLink
	err     error

	// list navigation (shared by select + expr preview)
	cursor     int
	top        int
	height     int // visible rows for the select list
	width      int
	termHeight int

	// mode picker
	modeCursor int

	// select mode
	selected map[int]bool

	// expr mode
	rules      []exprRule
	fieldIdx   int
	opIdx      int
	value      textinput.Model
	combinator string // "and" | "or"

	// outcome
	result    *filter.Filter
	confirmed bool
}

func newUseModel(sub config.SubscriptionConfig, p subscription.Parser) useModel {
	sp := spinner.New()
	sp.Spinner = spinner.Dot

	ti := textinput.New()
	ti.Placeholder = "match value"
	ti.Prompt = "value: "
	ti.CharLimit = 128
	ti.Focus()

	return useModel{
		sub:        sub,
		client:     &http.Client{Timeout: 30 * time.Second},
		parser:     p,
		state:      stateFetching,
		spinner:    sp,
		selected:   map[int]bool{},
		value:      ti,
		combinator: "or",
		height:     15,
		width:      100,
		termHeight: 24,
	}
}

// selectChrome is the number of non-list lines in the select view (title,
// spacing, scroll indicator, footer). listBudget subtracts it from the terminal
// height so the proxy list fills the remaining space.
const selectChrome = 6

func (m useModel) listBudget() int {
	h := m.termHeight - selectChrome
	if h < 3 {
		return 3
	}
	return h
}

func (m useModel) Init() tea.Cmd {
	return tea.Batch(m.spinner.Tick, m.fetch())
}

func (m useModel) fetch() tea.Cmd {
	sub := m.sub
	client, parser := m.client, m.parser
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		links, err := subscription.FetchLinks(ctx, client, sub, parser)
		return fetchedMsg{links: links, err: err}
	}
}

var fieldChoices = filter.Fields()
var opChoices = filter.Ops()

func (m useModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.termHeight = msg.Height
		m.height = m.listBudget()
		return m, nil

	case fetchedMsg:
		if msg.err != nil {
			m.err = msg.err
			return m, tea.Quit
		}
		m.links = msg.links
		if len(m.links) == 0 {
			m.err = fmt.Errorf("subscription returned no usable proxy links")
			return m, tea.Quit
		}
		m.state = stateMode
		return m, nil

	case spinner.TickMsg:
		if m.state == stateFetching {
			var cmd tea.Cmd
			m.spinner, cmd = m.spinner.Update(msg)
			return m, cmd
		}
		return m, nil

	case tea.KeyMsg:
		if msg.Type == tea.KeyCtrlC {
			m.confirmed = false
			return m, tea.Quit
		}
		switch m.state {
		case stateMode:
			return m.updateMode(msg)
		case stateSelect:
			return m.updateSelect(msg)
		case stateExpr:
			return m.updateExpr(msg)
		case stateConfirm:
			return m.updateConfirm(msg)
		}
	}
	return m, nil
}

func (m useModel) updateMode(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "up", "k":
		if m.modeCursor > 0 {
			m.modeCursor--
		}
	case "down", "j":
		if m.modeCursor < 1 {
			m.modeCursor++
		}
	case "enter":
		if m.modeCursor == 0 {
			m.state = stateSelect
			// default to all selected so "confirm" keeps everything
			for i := range m.links {
				m.selected[i] = true
			}
		} else {
			m.state = stateExpr
		}
	case "q", "esc":
		return m, tea.Quit
	}
	return m, nil
}

func (m useModel) updateSelect(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "up", "k":
		m.moveCursor(-1)
	case "down", "j":
		m.moveCursor(1)
	case " ":
		m.selected[m.cursor] = !m.selected[m.cursor]
	case "a":
		for i := range m.links {
			m.selected[i] = true
		}
	case "n":
		m.selected = map[int]bool{}
	case "enter":
		m.result = selectFilter(m.links, m.selected)
		m.state = stateConfirm
	case "esc":
		m.state = stateMode
	case "q":
		return m, tea.Quit
	}
	return m, nil
}

func (m useModel) updateExpr(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "ctrl+f":
		m.fieldIdx = (m.fieldIdx + 1) % len(fieldChoices)
		return m, nil
	case "ctrl+o":
		m.opIdx = (m.opIdx + 1) % len(opChoices)
		return m, nil
	case "ctrl+t":
		if m.combinator == "or" {
			m.combinator = "and"
		} else {
			m.combinator = "or"
		}
		return m, nil
	case "ctrl+d":
		if len(m.rules) > 0 {
			m.rules = m.rules[:len(m.rules)-1]
		}
		return m, nil
	case "enter":
		if v := strings.TrimSpace(m.value.Value()); v != "" {
			m.rules = append(m.rules, exprRule{
				field: fieldChoices[m.fieldIdx],
				op:    opChoices[m.opIdx],
				value: v,
			})
			m.value.SetValue("")
		}
		return m, nil
	case "ctrl+s":
		m.result = buildExprFilter(m.rules, m.combinator)
		m.state = stateConfirm
		return m, nil
	case "esc":
		m.state = stateMode
		return m, nil
	}
	var cmd tea.Cmd
	m.value, cmd = m.value.Update(msg)
	return m, cmd
}

func (m useModel) updateConfirm(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "y", "enter":
		m.confirmed = true
		return m, tea.Quit
	case "n", "q", "esc":
		m.confirmed = false
		return m, tea.Quit
	}
	return m, nil
}

func (m *useModel) moveCursor(delta int) {
	m.cursor += delta
	if m.cursor < 0 {
		m.cursor = 0
	}
	if m.cursor > len(m.links)-1 {
		m.cursor = len(m.links) - 1
	}
	if m.cursor < m.top {
		m.top = m.cursor
	}
	if m.cursor >= m.top+m.height {
		m.top = m.cursor - m.height + 1
	}
}

// ---- filter construction ----

func selectFilter(links []*link.ProxyLink, selected map[int]bool) *filter.Filter {
	count := 0
	for i := range links {
		if selected[i] {
			count++
		}
	}
	if count == 0 || count == len(links) {
		return nil // keep everything
	}
	leaves := make([]*filter.Filter, 0, count)
	for i, l := range links {
		if selected[i] {
			leaves = append(leaves, &filter.Filter{Field: "name", Op: "equals", Value: l.Name})
		}
	}
	if len(leaves) == 1 {
		return leaves[0]
	}
	return &filter.Filter{Or: leaves}
}

func buildExprFilter(rules []exprRule, combinator string) *filter.Filter {
	if len(rules) == 0 {
		return nil
	}
	leaves := make([]*filter.Filter, len(rules))
	for i, r := range rules {
		leaves[i] = &filter.Filter{Field: r.field, Op: r.op, Value: r.value, Not: r.not}
	}
	if len(leaves) == 1 {
		return leaves[0]
	}
	if combinator == "and" {
		return &filter.Filter{And: leaves}
	}
	return &filter.Filter{Or: leaves}
}

// ---- views ----

var (
	titleStyle = lipgloss.NewStyle().Bold(true)
	dimStyle   = lipgloss.NewStyle().Faint(true)
	okStyle    = lipgloss.NewStyle().Foreground(lipgloss.Color("42"))
	hintStyle  = lipgloss.NewStyle().Faint(true)
)

func (m useModel) View() string {
	switch m.state {
	case stateFetching:
		return fmt.Sprintf("\n %s fetching subscription %s ...\n", m.spinner.View(), m.sub.URL)
	case stateMode:
		return m.viewMode()
	case stateSelect:
		return m.viewSelect()
	case stateExpr:
		return m.viewExpr()
	case stateConfirm:
		return m.viewConfirm()
	}
	return ""
}

func (m useModel) viewMode() string {
	var b strings.Builder
	fmt.Fprintf(&b, "\n %s\n\n", titleStyle.Render(fmt.Sprintf("Fetched %d links. How do you want to select them?", len(m.links))))
	opts := []string{"Select individual links", "Build a filter expression"}
	for i, o := range opts {
		cursor := "  "
		if i == m.modeCursor {
			cursor = "> "
		}
		fmt.Fprintf(&b, " %s%s\n", cursor, o)
	}
	fmt.Fprintf(&b, "\n %s\n", hintStyle.Render("↑/↓ move · enter select · q quit"))
	return b.String()
}

// linkLabel renders one proxy as its filterable field values, using the exact
// filter field names (protocol, host, network, sni, …) so it is clear what can
// be typed into the filter. The line is truncated to the terminal width.
func (m useModel) linkLabel(l *link.ProxyLink) string {
	name := l.Name
	if name == "" {
		name = "(unnamed)"
	}
	fields := []string{
		"protocol=" + l.Protocol,
		"host=" + l.Host,
		fmt.Sprintf("port=%d", l.Port),
	}
	for _, kv := range []struct{ k, v string }{
		{"network", l.Field("network")},
		{"security", l.Field("security")},
		{"sni", l.Field("sni")},
		{"flow", l.Field("flow")},
		{"alpn", l.Field("alpn")},
		{"path", l.Field("path")},
	} {
		if kv.v != "" {
			fields = append(fields, kv.k+"="+kv.v)
		}
	}
	nameCol := runewidth.FillRight(runewidth.Truncate(name, 28, "…"), 28)
	label := nameCol + " " + strings.Join(fields, " ")
	if max := m.width - 8; max > 12 {
		label = runewidth.Truncate(label, max, "…")
	}
	return label
}

func (m useModel) viewSelect() string {
	var b strings.Builder
	count := 0
	for i := range m.links {
		if m.selected[i] {
			count++
		}
	}
	fmt.Fprintf(&b, "\n %s\n\n", titleStyle.Render(fmt.Sprintf("Select links (%d/%d)", count, len(m.links))))
	m.renderList(&b, func(i int) string {
		box := "[ ]"
		if m.selected[i] {
			box = okStyle.Render("[x]")
		}
		return box + " " + m.linkLabel(m.links[i])
	})
	fmt.Fprintf(&b, "\n %s\n", hintStyle.Render("space toggle · a all · n none · enter confirm · esc back"))
	return b.String()
}

// previewRules returns the committed rules plus the rule currently being typed
// (when its value is non-empty), so the live preview reflects keystrokes before
// the rule is committed with enter.
func (m useModel) previewRules() []exprRule {
	if v := strings.TrimSpace(m.value.Value()); v != "" {
		rules := make([]exprRule, len(m.rules), len(m.rules)+1)
		copy(rules, m.rules)
		return append(rules, exprRule{
			field: fieldChoices[m.fieldIdx],
			op:    opChoices[m.opIdx],
			value: v,
		})
	}
	return m.rules
}

func (m useModel) viewExpr() string {
	var b strings.Builder
	f := buildExprFilter(m.previewRules(), m.combinator)
	matched := 0
	for _, l := range m.links {
		if f.Match(l) {
			matched++
		}
	}
	fmt.Fprintf(&b, "\n %s\n\n", titleStyle.Render(fmt.Sprintf("Build filter — %d/%d links match", matched, len(m.links))))

	if len(m.rules) == 0 {
		fmt.Fprintf(&b, " %s\n", dimStyle.Render("(no rules yet — matches all)"))
	} else {
		for _, r := range m.rules {
			fmt.Fprintf(&b, " • %s\n", r.String())
		}
	}
	fmt.Fprintf(&b, " %s\n\n", dimStyle.Render("combine with: "+strings.ToUpper(m.combinator)))

	fmt.Fprintf(&b, " new rule:  field=%s  op=%s\n", okStyle.Render(fieldChoices[m.fieldIdx]), okStyle.Render(opChoices[m.opIdx]))
	fmt.Fprintf(&b, " %s\n\n", m.value.View())

	// preview matching links, filling the remaining terminal height
	budget := m.termHeight - 11 - max(len(m.rules), 1)
	if budget < 3 {
		budget = 3
	}
	fmt.Fprintf(&b, " %s\n", dimStyle.Render("matching:"))
	shown := 0
	for _, l := range m.links {
		if f.Match(l) {
			if shown >= budget {
				fmt.Fprintf(&b, "   %s\n", dimStyle.Render("…more"))
				break
			}
			fmt.Fprintf(&b, "   %s\n", m.linkLabel(l))
			shown++
		}
	}

	fmt.Fprintf(&b, "\n %s\n", hintStyle.Render("ctrl+f field · ctrl+o op · ctrl+t and/or · enter add rule · ctrl+d undo · ctrl+s done · esc back"))
	return b.String()
}

func (m useModel) renderList(b *strings.Builder, row func(i int) string) {
	end := m.top + m.height
	if end > len(m.links) {
		end = len(m.links)
	}
	for i := m.top; i < end; i++ {
		cursor := "  "
		if i == m.cursor {
			cursor = "> "
		}
		fmt.Fprintf(b, " %s%s\n", cursor, row(i))
	}
	if len(m.links) > m.height {
		fmt.Fprintf(b, " %s\n", dimStyle.Render(fmt.Sprintf("[%d-%d of %d]", m.top+1, end, len(m.links))))
	}
}

func (m useModel) viewConfirm() string {
	var b strings.Builder
	fmt.Fprintf(&b, "\n %s\n\n", titleStyle.Render("Ready to write config"))
	matched := 0
	for _, l := range m.links {
		if m.result.Match(l) {
			matched++
		}
	}
	if m.result == nil {
		fmt.Fprintf(&b, " filter: %s\n", dimStyle.Render("none (keep all links)"))
	} else {
		fmt.Fprintf(&b, " filter selects %d of %d links\n", matched, len(m.links))
	}
	fmt.Fprintf(&b, "\n Write this subscription + filter to your config? %s\n", hintStyle.Render("[y/N]"))
	return b.String()
}
