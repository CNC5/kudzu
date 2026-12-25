package tui

import (
	"fmt"
	"sort"
	"strings"

	tea "github.com/charmbracelet/bubbletea"

	"kudzu/internal/control"
)

// leasesView is the Leases tab: every bridge listener's DHCP leases.
type leasesView struct {
	tbl    table
	filter filterBox
}

func (l *leasesView) rows(m *Model) {
	if l.tbl.cols == nil {
		l.tbl.cols = []column{{title: "bridge", width: 14}, {title: "mac", width: 18}, {title: "ip", width: 16},
			{title: "hostname", flex: true}, {title: "expires", width: 19}}
	}
	var rows [][]string
	if m.status != nil {
		for _, br := range m.status.Bridges {
			ls := append([]control.DHCPLease(nil), br.Leases...)
			sort.Slice(ls, func(i, j int) bool { return ls[i].IP < ls[j].IP })
			for _, ls := range ls {
				row := []string{br.Name, ls.MAC, ls.IP, ls.Hostname, ls.Expires.Local().Format("2006-01-02 15:04:05")}
				if l.filter.match(strings.Join(row, " ")) {
					rows = append(rows, row)
				}
			}
		}
	}
	l.tbl.set(rows, nil)
}

func (l *leasesView) key(m *Model, k tea.KeyMsg) tea.Cmd {
	if l.filter.active {
		return l.filter.key(k)
	}
	l.rows(m)
	switch key := k.String(); {
	case key == "/":
		m.setDepth(1)
		return l.filter.start()
	case key == "esc":
		if !l.filter.clear() {
			return m.escape()
		}
	case (key == "up" || key == "k") && l.tbl.cur == 0:
		m.up()
	default:
		l.tbl.key(key)
	}
	return nil
}

func (l *leasesView) bindings(depth int) []binding {
	switch {
	case l.filter.active:
		return []binding{{"enter", "keep filter"}, {"esc", "cancel"}}
	case depth == 0:
		return []binding{{"←/→", "tab"}, {"↓", "leases"}, {"/", "filter"}}
	}
	return []binding{{"←/→", "tab"}, {"↑/↓", "lease"}, {"/", "filter"}}
}

func (l *leasesView) title(m *Model) string {
	l.rows(m)
	return "leases" + l.tbl.count() + l.filter.label()
}

func (l *leasesView) view(m *Model) string {
	s := m.status
	if s == nil {
		return ""
	}
	if len(s.Bridges) == 0 {
		return dimStyle.Render("\n  no bridge listener running: no DHCP leases")
	}
	var b strings.Builder
	for _, br := range s.Bridges {
		fmt.Fprintf(&b, " %s  %s\n", titleStyle.Render(br.Name), control.BridgeLine(br))
	}
	if l.filter.active {
		b.WriteString(" " + l.filter.in.View() + "\n")
	}
	b.WriteString("\n")
	l.rows(m)
	used := strings.Count(b.String(), "\n")
	l.tbl.focused = m.depth() == 1
	b.WriteString(l.tbl.view(m.innerW(), m.innerH()-used, "no leases"))
	return b.String()
}
