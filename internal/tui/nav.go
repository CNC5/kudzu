package tui

import (
	"strconv"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
)

// Navigation is one hierarchy of focus levels, laid out top to bottom: the
// tab bar (depth 0), then each tab's levels (a selector row, a list, a
// detail). The arrows move focus the way things lie on screen:
//
//   - ←/→ move the nearest horizontal level at or above the focus: the
//     tab's selector row (pools, config sections, hops), else the tab bar,
//     so in a plain list they switch tabs; a switch lands on the tab bar.
//   - ↓ and enter go down a level (enter on a list acts on its item); ↑ on
//     a list's first row, or on a selector row, goes back up.
//   - esc first clears what the tab has open (a filter), then returns
//     from a jump (Overview's enter into Pools), else goes up a level.
//
// tab/shift+tab, 1-6 and ":" switch tabs from anywhere too.

const (
	horizontal = true
	vertical   = false
)

// crumb is a jump to return to with esc: the tab and depth it left.
type crumb struct {
	tab   tab
	depth int
}

// levels are the orientations of the current tab's levels below the tab
// bar (depth 1 first).
func (m *Model) levels() []bool {
	switch m.tab {
	case tabOverview:
		return []bool{horizontal}
	case tabPools, tabConfig:
		return []bool{horizontal, vertical}
	case tabLogs, tabLeases:
		return []bool{vertical}
	case tabHealth:
		return []bool{vertical, vertical}
	}
	return nil
}

func (m *Model) depth() int { return m.depths[m.tab] }

// setDepth focuses level d of the current tab.
func (m *Model) setDepth(d int) {
	d = min(max(d, 0), len(m.levels()))
	m.depths[m.tab] = d
	m.hv.focus = m.tab == tabHealth && d == 2
}

func (m *Model) up()   { m.setDepth(m.depth() - 1) }
func (m *Model) down() { m.setDepth(m.depth() + 1) }

// escape returns from a jump, else goes up a level.
func (m *Model) escape() tea.Cmd {
	if n := len(m.back); n > 0 {
		c := m.back[n-1]
		m.back = m.back[:n-1]
		cmd := m.switchTab(c.tab)
		m.setDepth(c.depth)
		return cmd
	}
	m.up()
	return nil
}

// jump opens tab t at depth d, esc returning here.
func (m *Model) jump(t tab, d int) tea.Cmd {
	m.back = append(m.back, crumb{m.tab, m.depth()})
	cmd := m.switchTab(t)
	m.setDepth(d)
	return cmd
}

// navKey handles the keys that move focus between levels and tabs; the
// rest (and movement inside a level) go to the tab.
func (m *Model) navKey(k tea.KeyMsg) (tea.Cmd, bool) {
	d := m.depth()
	key := k.String()
	dir := 0
	switch key {
	case "left", "h":
		dir = -1
	case "right", "l":
		dir = 1
	}
	if dir != 0 {
		if m.tab == tabHealth {
			if nd, ok := m.hv.pair(m, d, dir); ok {
				m.setDepth(nd)
				return nil, true
			}
		}
		lv := m.levels()
		for l := d; l >= 1; l-- {
			if lv[l-1] == horizontal {
				return m.horizontal(l, dir), true
			}
		}
		t := int(m.tab) + dir
		if t < 0 || t >= int(numTabs) {
			return nil, true
		}
		return m.setTab(tab(t)), true
	}
	if d > 0 {
		return nil, false
	}
	switch key {
	case "down", "j", "enter":
		if len(m.levels()) > 0 {
			m.setDepth(1)
		}
		return nil, true
	case "up", "k":
		return nil, true
	case "esc":
		if len(m.back) > 0 {
			return m.escape(), true
		}
		return nil, true
	}
	return nil, false
}

// horizontal moves the current tab's horizontal level l by dir.
func (m *Model) horizontal(l, dir int) tea.Cmd {
	switch m.tab {
	case tabOverview:
		m.ov.move(m, dir)
	case tabPools:
		m.pv.movePool(m, dir)
	case tabConfig:
		m.cfg.movePane(dir)
	}
	return nil
}

// levelNames name each tab's levels for the frame title's crumb.
var levelNames = [numTabs][]string{
	tabOverview: {"hops"},
	tabPools:    {"pools", "links"},
	tabLogs:     {"records"},
	tabLeases:   {"leases"},
	tabConfig:   {"sections", "items"},
	tabHealth:   {"events", "detail"},
}

// crumb is where the focus is, for the frame title: " › links", and the
// jump esc returns from.
func (m *Model) crumb() string {
	out := ""
	if d := m.depth(); d > 0 && d <= len(levelNames[m.tab]) {
		out = " › " + levelNames[m.tab][d-1]
	}
	if n := len(m.back); n > 0 {
		out += " (esc: back to " + strings.ToLower(tabNames[m.back[n-1].tab]) + ")"
	}
	return out
}

// onMouse handles a click (focus and select what is under it; a second
// click on the selection acts like enter) and the wheel (scroll what is
// under the pointer).
func (m *Model) onMouse(ev tea.MouseMsg) tea.Cmd {
	if m.prompt != nil || m.cmdOpen || m.modal() || ev.Action != tea.MouseActionPress {
		return nil
	}
	if m.help {
		m.help = false
		return nil
	}
	id := m.zones.hit(ev.X, ev.Y)
	switch ev.Button {
	case tea.MouseButtonWheelUp, tea.MouseButtonWheelDown:
		n := 3
		if ev.Button == tea.MouseButtonWheelUp {
			n = -3
		}
		return m.scroll(id, n)
	case tea.MouseButtonLeft:
		return m.click(id)
	}
	return nil
}

// click acts on the zone id.
func (m *Model) click(id string) tea.Cmd {
	kind, rest, _ := strings.Cut(id, "/")
	switch kind {
	case "tab":
		t, err := strconv.Atoi(rest)
		if err != nil {
			return nil
		}
		return m.setTab(tab(t))
	case "hop":
		chain, i, ok := cutIndex(rest)
		if !ok {
			return nil
		}
		again := m.depth() == 1 && m.ov.selected(m) == hopRef{chain, i}
		m.ov.selectHop(m, hopRef{chain, i})
		m.setDepth(1)
		if again {
			return m.tabKey(enterKey)
		}
	case "pool":
		if i, err := strconv.Atoi(rest); err == nil {
			m.pv.pool, m.pv.tbl.cur, m.pv.tbl.top = i, 0, 0
			m.pv.rows(m)
			m.setDepth(1)
		}
	case "pane":
		if i, err := strconv.Atoi(rest); err == nil && i < int(numPanes) {
			m.cfg.pane = pane(i)
			m.setDepth(1)
		}
	case "row":
		name, i, ok := cutIndex(rest)
		if !ok {
			return nil
		}
		t, d := m.tableNamed(name)
		if t == nil {
			if name == "config" {
				again := m.depth() == 2 && m.cfg.cur[m.cfg.pane] == i
				m.cfg.cur[m.cfg.pane] = i
				m.setDepth(2)
				if again {
					return m.tabKey(enterKey)
				}
			}
			return nil
		}
		again := m.depth() == d && t.cur == i
		t.cur = i
		t.clamp()
		m.setDepth(d)
		if again {
			return m.tabKey(enterKey)
		}
		if m.tab == tabHealth {
			m.hv.dOff = 0
			return m.hv.fetchAround(m)
		}
	case "detail":
		m.setDepth(2)
	}
	return nil
}

// scroll moves the list (or the Health detail) under the pointer by n
// rows, without moving the focus.
func (m *Model) scroll(id string, n int) tea.Cmd {
	switch m.tab {
	case tabPools:
		m.pv.tbl.cur += n
		m.pv.tbl.clamp()
	case tabLeases:
		m.lv.tbl.cur += n
		m.lv.tbl.clamp()
	case tabLogs:
		m.logs.scroll(n, m.innerH())
	case tabConfig:
		m.cfg.cur[m.cfg.pane] += n
		m.cfg.clamp()
	case tabHealth:
		if id == "detail" || m.hv.focus {
			m.hv.dOff = max(m.hv.dOff+n, 0)
			return nil
		}
		m.hv.tbl.cur += n
		m.hv.tbl.clamp()
		m.hv.dOff = 0
		return m.hv.fetchAround(m)
	}
	return nil
}

// tableNamed is the table a row zone names and its level.
func (m *Model) tableNamed(name string) (*table, int) {
	switch {
	case name == "pools" && m.tab == tabPools:
		return &m.pv.tbl, 2
	case name == "leases" && m.tab == tabLeases:
		return &m.lv.tbl, 1
	case name == "health" && m.tab == tabHealth:
		return &m.hv.tbl, 1
	}
	return nil, 0
}

// cutIndex splits "name/3".
func cutIndex(s string) (string, int, bool) {
	i := strings.LastIndex(s, "/")
	if i < 0 {
		return "", 0, false
	}
	n, err := strconv.Atoi(s[i+1:])
	return s[:i], n, err == nil
}

var enterKey = tea.KeyMsg{Type: tea.KeyEnter}
