package tui

import (
	"context"
	"fmt"
	"strings"

	tea "github.com/charmbracelet/bubbletea"

	"kudzu/internal/control"
)

// poolsView is the Pools tab: every pool's links in failover order, with
// the links hops run marked; a link can be put on a hop.
type poolsView struct {
	pool, link, top int
}

func (p *poolsView) clamp(pools []control.PoolStatus) {
	p.pool = min(max(p.pool, 0), max(len(pools)-1, 0))
	n := 0
	if p.pool < len(pools) {
		n = len(pools[p.pool].Links)
	}
	p.link = min(max(p.link, 0), max(n-1, 0))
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
	if len(m.pools) == 0 {
		return nil
	}
	switch k.String() {
	case "up", "k":
		p.link--
	case "down", "j":
		p.link++
	case "pgup":
		p.link -= 10
	case "pgdown":
		p.link += 10
	case "home", "g":
		p.link = 0
	case "end", "G":
		p.link = 1 << 30
	case "left", "h":
		p.pool--
		p.link, p.top = 0, 0
	case "right", "l":
		p.pool++
		p.link, p.top = 0, 0
	case "r":
		name := m.pools[p.pool].Name
		return m.action("refresh pool "+name, func(ctx context.Context) (control.ActionResult, error) { return m.api.Refresh(ctx, name) })
	case "enter":
		return p.use(m)
	}
	p.clamp(m.pools)
	return nil
}

// use asks which hop to put the selected link on (when the pool feeds
// several) and confirms.
func (p *poolsView) use(m *Model) tea.Cmd {
	pool := m.pools[p.pool]
	if p.link >= len(pool.Links) {
		return nil
	}
	l := pool.Links[p.link]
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
	h := m.bodyHeight()
	var b strings.Builder
	// Pool selector.
	var tabs []string
	for i, pl := range m.pools {
		label := fmt.Sprintf(" %s (%d) ", pl.Name, len(pl.Links))
		if i == p.pool {
			label = selStyle.Render(label)
		}
		tabs = append(tabs, label)
	}
	b.WriteString(" " + strings.Join(tabs, " ") + "\n")
	pool := m.pools[p.pool]
	subs := "standalone links only"
	if len(pool.Subscriptions) > 0 {
		subs = "subscriptions: " + strings.Join(pool.Subscriptions, ", ")
	}
	fmt.Fprintf(&b, " %s\n", dimStyle.Render(subs))

	// Which hop runs which index of this pool.
	running := map[int][]string{}
	if m.status != nil {
		for _, r := range hopsOn(m.status, pool.Name) {
			if hs, _ := hopStatus(m.status, r); hs.Up {
				running[hs.Index] = append(running[hs.Index], r.String())
			}
		}
	}
	nameW := max(min(m.width-60, 48), 16)
	fmt.Fprintf(&b, " %s\n", titleStyle.Render(fmt.Sprintf("  %4s  %s  %-12s  %-8s  %-24s  %s", "#", pad("name", nameW), "type", "core", "server", "")))
	rows := max(h-4, 1)
	if p.link < p.top {
		p.top = p.link
	}
	if p.link >= p.top+rows {
		p.top = p.link - rows + 1
	}
	if len(pool.Links) == 0 {
		b.WriteString(dimStyle.Render("   no link of this pool can run on a core") + "\n")
	}
	for i := p.top; i < len(pool.Links) && i < p.top+rows; i++ {
		l := pool.Links[i]
		typ := l.Type
		if l.Security != "" {
			typ += "+" + l.Security
		}
		mark := ""
		if r := running[l.Index]; len(r) > 0 {
			mark = okStyle.Render("● " + strings.Join(r, ", "))
		}
		line := fmt.Sprintf("  %4d  %s  %-12s  %-8s  %-24s  ", l.Index+1, pad(l.Name, nameW), truncate(typ, 12), truncate(l.Core, 8), truncate(l.Server, 24))
		if i == p.link {
			line = selStyle.Render(line)
		}
		b.WriteString(" " + line + mark + "\n")
	}
	return b.String()
}
