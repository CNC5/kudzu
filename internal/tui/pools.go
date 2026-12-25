package tui

import (
	"context"
	"fmt"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"kudzu/internal/control"
)

// poolsView is the Pools tab: every pool's links in failover order, with
// the links hops run marked; a link can be put on a hop.
type poolsView struct {
	pool   int
	tbl    table
	filter filterBox
	// shown are the selected pool's links the filter passes, in the table's
	// order.
	shown []control.LinkInfo
}

func newPoolsView() poolsView {
	return poolsView{filter: newFilterBox(), tbl: table{cols: []column{
		{title: "#", width: 4}, {title: "name", flex: true}, {title: "type", width: 14},
		{title: "core", width: 10}, {title: "server", width: 26}, {title: "running", width: 22},
	}}}
}

func (p *poolsView) clamp(pools []control.PoolStatus) {
	p.pool = min(max(p.pool, 0), max(len(pools)-1, 0))
}

// show selects the pool named name at its link index (Overview's enter).
func (p *poolsView) show(m *Model, name string, index int) tea.Cmd {
	for i, pl := range m.pools {
		if pl.Name == name {
			p.pool = i
		}
	}
	p.filter.clear()
	p.rows(m)
	for i, l := range p.shown {
		if l.Index == index {
			p.tbl.cur = i
		}
	}
	return m.jump(tabPools, 2)
}

// movePool selects the pool dir away.
func (p *poolsView) movePool(m *Model, dir int) {
	p.pool += dir
	p.tbl.cur, p.tbl.top = 0, 0
	p.rows(m)
}

// rows fills the table from the selected pool and the filter.
func (p *poolsView) rows(m *Model) {
	p.clamp(m.pools)
	p.shown = nil
	if p.pool >= len(m.pools) {
		p.tbl.set(nil, nil)
		return
	}
	pool := m.pools[p.pool]
	// Which hop runs which index of this pool.
	running := map[int][]string{}
	if m.status != nil {
		for _, r := range hopsOn(m.status, pool.Name) {
			if hs, _ := hopStatus(m.status, r); hs.Up {
				running[hs.Index] = append(running[hs.Index], r.String())
			}
		}
	}
	var rows [][]string
	var styles []lipgloss.Style
	for _, l := range pool.Links {
		typ := l.Type
		if l.Security != "" {
			typ += "+" + l.Security
		}
		mark := ""
		if r := running[l.Index]; len(r) > 0 {
			mark = "● " + strings.Join(r, ", ")
		}
		row := []string{fmt.Sprint(l.Index + 1), l.Name, typ, l.Core, l.Server, mark}
		if !p.filter.match(strings.Join(row, " ")) {
			continue
		}
		st := lipgloss.NewStyle()
		if mark != "" {
			st = okStyle
		}
		p.shown = append(p.shown, l)
		rows = append(rows, row)
		styles = append(styles, st)
	}
	p.tbl.set(rows, styles)
}

// hopsOn returns the hops, in every chain, running pool name.
func hopsOn(s *control.Status, name string) []hopRef {
	var out []hopRef
	for _, r := range hopsOf(s) {
		if h, _ := hopStatus(s, r); h.Pool == name {
			out = append(out, r)
		}
	}
	return out
}

func (p *poolsView) key(m *Model, k tea.KeyMsg) tea.Cmd {
	if p.filter.active {
		cmd := p.filter.key(k)
		p.rows(m)
		return cmd
	}
	if len(m.pools) == 0 {
		if k.String() == "esc" {
			return m.escape()
		}
		return nil
	}
	p.rows(m)
	key := k.String()
	switch key {
	case "/":
		m.setDepth(2)
		return p.filter.start()
	case "esc":
		if !p.filter.clear() {
			return m.escape()
		}
	case "r":
		name := m.pools[p.pool].Name
		return m.action("refresh pool "+name, func(ctx context.Context) (control.ActionResult, error) { return m.api.Refresh(ctx, name) })
	}
	switch m.depth() {
	case 1: // the pool chips
		switch key {
		case "down", "j", "enter":
			m.down()
		case "up", "k":
			m.up()
		}
	case 2: // the links
		switch {
		case key == "enter":
			return p.use(m)
		case (key == "up" || key == "k") && p.tbl.cur == 0:
			m.up()
		default:
			p.tbl.key(key)
		}
	}
	p.rows(m)
	return nil
}

func (p *poolsView) bindings(depth int) []binding {
	switch {
	case p.filter.active:
		return []binding{{"enter", "keep filter"}, {"esc", "cancel"}}
	case depth == 0:
		return []binding{{"←/→", "tab"}, {"↓", "pools"}, {"r", "refresh pool"}, {"/", "filter"}}
	case depth == 1:
		return []binding{{"←/→", "pool"}, {"↓", "links"}, {"r", "refresh pool"}, {"/", "filter"}}
	}
	return []binding{{"↑/↓", "link"}, {"←/→", "pool"}, {"enter", "use link"}, {"r", "refresh pool"}, {"/", "filter"}}
}

func (p *poolsView) title(m *Model) string {
	p.rows(m)
	if p.pool >= len(m.pools) {
		return "pools"
	}
	return fmt.Sprintf("pools(%s)%s%s", m.pools[p.pool].Name, p.tbl.count(), p.filter.label())
}

// use asks which hop to put the selected link on (when the pool feeds
// several) and confirms.
func (p *poolsView) use(m *Model) tea.Cmd {
	pool := m.pools[p.pool]
	if p.tbl.cur >= len(p.shown) {
		return nil
	}
	l := p.shown[p.tbl.cur]
	hops := hopsOn(m.status, pool.Name)
	sel := func(hop hopRef) tea.Cmd {
		return m.action(fmt.Sprintf("%s → %s", hop, l.Name), func(ctx context.Context) (control.ActionResult, error) {
			return m.api.Select(ctx, hop.chain, hop.i, l.Index)
		})
	}
	switch len(hops) {
	case 0:
		m.note("pool "+pool.Name+" is in no running chain", true)
		return nil
	case 1:
		m.confirm(fmt.Sprintf("switch %s to %q?", hops[0], l.Name), sel(hops[0]))
		return nil
	}
	keys := map[string]tea.Cmd{}
	var names []string
	for n, h := range hops {
		if n >= 9 {
			break
		}
		keys[fmt.Sprint(n+1)] = sel(h)
		names = append(names, fmt.Sprintf("%d=%s", n+1, h))
	}
	m.prompt = &prompt{text: fmt.Sprintf("put %q on which hop? [%s]", l.Name, strings.Join(names, ", ")), keys: keys}
	return nil
}

func (p *poolsView) view(m *Model) string {
	if m.poolsErr != nil {
		return errStyle.Render("\n  " + describeErr(m.poolsErr))
	}
	if len(m.pools) == 0 {
		return dimStyle.Render("\n  no pools yet")
	}
	p.rows(m)
	var b strings.Builder
	// Pool selector.
	var tabs []string
	for i, pl := range m.pools {
		label := fmt.Sprintf(" %s (%d) ", pl.Name, len(pl.Links))
		switch {
		case i == p.pool && m.depth() == 1:
			label = selStyle.Render(label)
		case i == p.pool:
			label = openTabStyle.Render(label)
		}
		tabs = append(tabs, m.zones.mark(fmt.Sprintf("pool/%d", i), label))
	}
	b.WriteString(" " + strings.Join(tabs, " ") + "\n")
	pool := m.pools[p.pool]
	subs := "standalone links only"
	if len(pool.Subscriptions) > 0 {
		subs = "subscriptions: " + strings.Join(pool.Subscriptions, ", ")
	}
	head := dimStyle.Render(subs)
	if p.filter.active {
		head = p.filter.in.View()
	}
	b.WriteString(" " + head + "\n")
	empty := "no link of this pool can run on a core"
	if p.filter.text() != "" {
		empty = "no link matches the filter"
	}
	p.tbl.focused = m.depth() == 2
	b.WriteString(p.tbl.view(m.innerW(), m.innerH()-2, empty))
	return b.String()
}
