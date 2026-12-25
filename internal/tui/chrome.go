package tui

import (
	"sort"
	"strings"

	"github.com/charmbracelet/bubbles/cursor"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// binding is one key a view answers, as the footer and the help show it.
type binding struct {
	key, help string
}

// globalBindings work in every tab (outside a text input).
var globalBindings = []binding{
	{"tab/1-6", "switch tab"},
	{":", "command (:pools, :health, …)"},
	{"/", "filter the list"},
	{"esc", "back / clear filter"},
	{"?", "help"},
	{"q", "quit"},
}

// listBindings are the movement keys every list shares.
var listBindings = []binding{
	{"↑/↓ j/k", "move"},
	{"pgup/pgdn", "page"},
	{"g/G", "first/last"},
}

// renderBindings draws bindings the way the footer shows them.
func renderBindings(bs []binding) string {
	parts := make([]string, len(bs))
	for i, b := range bs {
		parts[i] = keyStyle.Render("<"+b.key+">") + " " + b.help
	}
	return strings.Join(parts, "  ")
}

// filterBox is a list's "/" filter: typing narrows the list as it goes,
// enter keeps the text, esc puts the old one back.
type filterBox struct {
	query  string
	active bool
	in     textinput.Model
}

func newFilterBox() filterBox {
	ti := textinput.New()
	ti.Prompt = "/"
	ti.Placeholder = "filter"
	ti.CharLimit = 128
	ti.Cursor.SetMode(cursor.CursorStatic)
	return filterBox{in: ti}
}

func (f *filterBox) start() tea.Cmd {
	f.active = true
	f.in.SetValue(f.query)
	f.in.CursorEnd()
	return f.in.Focus()
}

// key handles a key while the filter is being typed.
func (f *filterBox) key(k tea.KeyMsg) tea.Cmd {
	switch k.String() {
	case "enter":
		f.query, f.active = strings.TrimSpace(f.in.Value()), false
		f.in.Blur()
	case "esc":
		f.active = false
		f.in.Blur()
		f.in.SetValue(f.query)
	default:
		var cmd tea.Cmd
		f.in, cmd = f.in.Update(k)
		return cmd
	}
	return nil
}

// text is the filter in force: what is typed so far while typing.
func (f *filterBox) text() string {
	if f.active {
		return strings.TrimSpace(f.in.Value())
	}
	return f.query
}

// match reports whether s passes the filter (case-insensitively).
func (f *filterBox) match(s string) bool {
	q := strings.ToLower(f.text())
	return q == "" || strings.Contains(strings.ToLower(s), q)
}

// clear drops the filter; it reports whether there was one.
func (f *filterBox) clear() bool {
	had := f.query != ""
	f.query = ""
	f.in.SetValue("")
	return had
}

// label is the filter for a frame title: " </text>", or "".
func (f *filterBox) label() string {
	if t := f.text(); t != "" {
		return " </" + t + ">"
	}
	return ""
}

// commands are the ":" names of the tabs, with their aliases.
var commands = map[string]tab{
	"overview": tabOverview, "ov": tabOverview, "chains": tabOverview, "hops": tabOverview,
	"pools": tabPools, "po": tabPools, "links": tabPools,
	"logs": tabLogs, "log": tabLogs,
	"leases": tabLeases, "le": tabLeases, "dhcp": tabLeases,
	"config": tabConfig, "cfg": tabConfig,
	"health": tabHealth, "hl": tabHealth, "faults": tabHealth, "fault": tabHealth, "history": tabHealth,
}

// resolveCommand is the tab a ":" command names: an exact name or alias,
// else the one name it begins.
func resolveCommand(s string) (tab, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	if t, ok := commands[s]; ok {
		return t, true
	}
	var found []tab
	seen := map[tab]bool{}
	for name, t := range commands {
		if s != "" && strings.HasPrefix(name, s) && !seen[t] {
			seen[t] = true
			found = append(found, t)
		}
	}
	if len(found) == 1 {
		return found[0], true
	}
	return 0, false
}

// completeCommand completes s to the first command name it begins.
func completeCommand(s string) string {
	var names []string
	for _, n := range tabNames {
		if strings.HasPrefix(strings.ToLower(n), strings.ToLower(s)) {
			names = append(names, strings.ToLower(n))
		}
	}
	sort.Strings(names)
	if len(names) == 0 {
		return s
	}
	return names[0]
}

func newCommandInput() textinput.Model {
	ti := textinput.New()
	ti.Prompt = ":"
	ti.Placeholder = "overview pools logs leases config health quit"
	ti.CharLimit = 32
	ti.Cursor.SetMode(cursor.CursorStatic)
	return ti
}

// commandKey handles a key while the command bar is open.
func (m *Model) commandKey(k tea.KeyMsg) tea.Cmd {
	switch k.String() {
	case "esc":
		m.cmdOpen = false
		m.cmd.Blur()
		return nil
	case "tab":
		m.cmd.SetValue(completeCommand(m.cmd.Value()))
		m.cmd.CursorEnd()
		return nil
	case "enter":
		m.cmdOpen = false
		m.cmd.Blur()
		s := strings.TrimSpace(m.cmd.Value())
		switch s {
		case "":
			return nil
		case "q", "q!", "quit":
			return m.quit()
		}
		t, ok := resolveCommand(s)
		if !ok {
			m.note("no such view: "+s+" (overview, pools, logs, leases, config, health)", true)
			return nil
		}
		return m.setTab(t)
	}
	var cmd tea.Cmd
	m.cmd, cmd = m.cmd.Update(k)
	return cmd
}

// helpView is the "?" overlay: the general keys and the current tab's,
// its sections side by side when they do not fit in h lines.
func (m *Model) helpView(w, h int) string {
	section := func(title string, bs []binding) string {
		var b strings.Builder
		b.WriteString("  " + titleStyle.Render(title) + "\n")
		kw := 0
		for _, bd := range bs {
			kw = max(kw, len([]rune(bd.key))+2)
		}
		for _, bd := range bs {
			b.WriteString("    " + keyStyle.Render(pad("<"+bd.key+">", kw)) + "  " + bd.help + "\n")
		}
		return b.String()
	}
	secs := []string{section(tabNames[m.tab], m.bindings()), section("Lists", listBindings), section("General", globalBindings)}
	body := "\n" + strings.Join(secs, "\n")
	if strings.Count(body, "\n") > h-2 {
		for i := range secs[:len(secs)-1] {
			secs[i] = lipgloss.NewStyle().PaddingRight(4).Render(secs[i])
		}
		body = "\n" + lipgloss.JoinHorizontal(lipgloss.Top, secs...) + "\n"
	}
	return body + "\n  " + dimStyle.Render("any key closes this help") + "\n"
}
