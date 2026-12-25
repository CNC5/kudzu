package tui

import (
	"context"
	"fmt"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"kudzu/internal/control"
)

// overview is the Overview tab: the chains, their traffic, the listeners and
// the node's state.
type overview struct {
	hop int // selected hop, an index into hopsOf
}

func (o *overview) clamp(n int) {
	o.hop = min(max(o.hop, 0), max(n-1, 0))
}

// selected is the selected hop (zero when there is none).
func (o *overview) selected(m *Model) hopRef {
	refs := hopsOf(m.status)
	if o.hop < len(refs) {
		return refs[o.hop]
	}
	return hopRef{}
}

func (o *overview) selectHop(m *Model, r hopRef) {
	for i, x := range hopsOf(m.status) {
		if x == r {
			o.hop = i
		}
	}
}

// move selects the hop dir away along the selected one's chain.
func (o *overview) move(m *Model, dir int) {
	if m.status == nil {
		return
	}
	r := o.selected(m)
	if c := m.status.Chain(r.chain); c != nil {
		r.i = min(max(r.i+dir, 0), len(c.Hops)-1)
		o.selectHop(m, r)
	}
}

// moveChain selects the hop at the same place of the chain dir away; it
// reports false past the first or last chain.
func (o *overview) moveChain(m *Model, dir int) bool {
	s := m.status
	r := o.selected(m)
	ci := -1
	for i, c := range s.Chains {
		if c.Name == r.chain {
			ci = i
		}
	}
	ci += dir
	if ci < 0 || ci >= len(s.Chains) {
		return false
	}
	c := s.Chains[ci]
	if len(c.Hops) == 0 {
		return true
	}
	o.selectHop(m, hopRef{c.Name, min(r.i, len(c.Hops)-1)})
	return true
}

func (o *overview) key(m *Model, k tea.KeyMsg) tea.Cmd {
	s := m.status
	if s == nil {
		return nil
	}
	switch k.String() {
	case "up", "k":
		if !o.moveChain(m, -1) {
			m.up()
		}
		return nil
	case "down", "j":
		o.moveChain(m, 1)
		return nil
	case "esc":
		return m.escape()
	case "a":
		return m.action("refresh all pools", func(ctx context.Context) (control.ActionResult, error) { return m.api.Refresh(ctx, "") })
	}
	refs := hopsOf(s)
	o.clamp(len(refs))
	if len(refs) == 0 {
		return nil
	}
	ref := refs[o.hop]
	h, _ := hopStatus(s, ref)
	switch k.String() {
	case "enter":
		return m.pv.show(m, h.Pool, h.Index)
	case "D":
		m.confirm(fmt.Sprintf("diagnose %s now (checks as the visibility profile allows, fails nothing over)?", ref), m.diagnose(ref.chain, ref.i))
	case "f":
		m.confirm(fmt.Sprintf("fail %s over to the next link of pool %s?", ref, h.Pool), m.action("fail over "+ref.String(), func(ctx context.Context) (control.ActionResult, error) { return m.api.Failover(ctx, ref.chain, ref.i) }))
	case "R":
		m.confirm(fmt.Sprintf("restart %s on its current link?", ref), m.action("restart "+ref.String(), func(ctx context.Context) (control.ActionResult, error) { return m.api.Restart(ctx, ref.chain, ref.i) }))
	case "r":
		return m.action("refresh pool "+h.Pool, func(ctx context.Context) (control.ActionResult, error) { return m.api.Refresh(ctx, h.Pool) })
	}
	return nil
}

func (o *overview) bindings(depth int) []binding {
	acts := []binding{{"f", "fail over"}, {"R", "restart"}, {"D", "diagnose"}, {"r", "refresh pool"}, {"a", "refresh all"}}
	if depth == 0 {
		return append([]binding{{"←/→", "tab"}, {"↓", "hops"}}, acts...)
	}
	return append([]binding{{"←/→", "hop"}, {"↑/↓", "chain"}, {"enter", "its pool"}}, acts...)
}

func (o *overview) title(m *Model) string {
	if m.status == nil {
		return "overview"
	}
	refs := hopsOf(m.status)
	t := fmt.Sprintf("overview[%d chain%s]", len(m.status.Chains), plural(len(m.status.Chains)))
	if o.hop < len(refs) {
		t += " " + refs[o.hop].String()
	}
	return t
}

func (o *overview) view(m *Model) string {
	s := m.status
	if s == nil {
		return dimStyle.Render("\n  waiting for the daemon…")
	}
	var b strings.Builder
	spark := max(min(m.innerW()-40, history), 10)
	row := func(k, v string) { fmt.Fprintf(&b, "  %s %s\n", dimStyle.Render(pad(k, 14)), v) }

	if len(s.Chains) == 0 {
		b.WriteString("\n  " + errStyle.Render("no chains: user traffic fails closed") + "\n")
	}
	refs := hopsOf(s)
	var sel hopRef
	if o.hop < len(refs) {
		sel = refs[o.hop]
	}
	for _, c := range s.Chains {
		b.WriteString("\n")
		probe := control.ProbeLine(s.ProbeEnabled, c.Probe)
		switch {
		case !s.ProbeEnabled || c.Probe.Time.IsZero():
			probe = dimStyle.Render(probe)
		case c.Probe.OK:
			probe = okStyle.Render(probe)
		default:
			probe = errStyle.Render(probe)
		}
		fmt.Fprintf(&b, "  %s %s\n", titleStyle.Render("chain "+c.Name), dimStyle.Render(fmt.Sprintf("· %d answered · %d dead · probe ", c.OK, c.Dead))+probe)
		if f := c.Fault; f != nil && f.Hop < 0 {
			b.WriteString("  " + warnStyle.Render("⚠ "+control.FaultLine(f)) + "\n")
		}
		b.WriteString(o.chain(m, c, sel))
		b.WriteString("\n")
	}
	b.WriteString("\n")

	row("traffic", fmt.Sprintf("↑ %s  ↓ %s  %s", rateHuman(m.rates.userUp), rateHuman(m.rates.userDown), accentStyle.Render(sparkline(m.userHist, spark))))
	row("totals", fmt.Sprintf("user %s ↑ %s ↓ · probe %s ↑ %s ↓", control.BytesHuman(s.Traffic.UserUp), control.BytesHuman(s.Traffic.UserDown), control.BytesHuman(s.Traffic.ProbeUp), control.BytesHuman(s.Traffic.ProbeDown)))
	b.WriteString("\n")
	for _, l := range s.Listeners {
		line := control.ListenerLine(l)
		if !l.Running {
			line = errStyle.Render(line)
		}
		row(l.Name, line)
	}
	for _, br := range s.Bridges {
		row("bridge "+br.Name, control.BridgeLine(br))
	}
	row("subscriptions", fmt.Sprintf("%d · standalone links %d", s.Subscriptions, s.Links))
	lr := "never"
	if !s.LastRefresh.IsZero() {
		lr = fmt.Sprintf("%s (%s ago)", s.LastRefresh.Format("2006-01-02 15:04:05"), time.Since(s.LastRefresh).Round(time.Second))
	}
	row("last refresh", lr)

	if h, ok := hopStatus(s, sel); ok {
		k := sel.key()
		b.WriteString("\n")
		fmt.Fprintf(&b, "  %s\n", titleStyle.Render(sel.String()))
		row("state", control.HopLine(h))
		if hist, ok := m.hopHist[k]; ok {
			row("rate", fmt.Sprintf("↑ %s  ↓ %s  %s", rateHuman(m.rates.hopUp[k]), rateHuman(m.rates.hopDown[k]), accentStyle.Render(sparkline(hist, spark))))
		}
	}
	return b.String()
}

// chain draws you → hop boxes → internet for one chain, across when the
// terminal is wide enough, else down.
func (o *overview) chain(m *Model, c control.ChainStatus, sel hopRef) string {
	if len(c.Hops) == 0 {
		return "  " + errStyle.Render("no hops: the chain is empty, its routes fail closed")
	}
	boxes := make([]string, len(c.Hops))
	for i, h := range c.Hops {
		k := hopRef{c.Name, i}.key()
		st := boxStyle
		state := okStyle.Render("● up")
		if !h.Up {
			st = st.BorderForeground(lipgloss.Color("203"))
			state = errStyle.Render("● down")
		} else {
			st = st.BorderForeground(lipgloss.Color("42"))
		}
		if sel.chain == c.Name && sel.i == i && m.depth() == 1 {
			st = st.BorderStyle(lipgloss.DoubleBorder())
		}
		link := h.Link
		if !h.Up {
			link = "—"
		}
		lines := []string{
			titleStyle.Render(fmt.Sprintf("hop %d", i)) + "  " + state,
			truncate(link, 24),
			dimStyle.Render(truncate(fmt.Sprintf("%s %d/%d · %s", h.Pool, h.Index+1, h.Size, control.OrOff(h.Core)), 24)),
			fmt.Sprintf("↑%s ↓%s", rateHuman(m.rates.hopUp[k]), rateHuman(m.rates.hopDown[k])),
		}
		if f := c.Fault; f != nil && f.Hop == i {
			lines = append(lines, warnStyle.Render(truncate("⚠ "+f.Cause, 24)))
		}
		boxes[i] = m.zones.mark(fmt.Sprintf("hop/%s/%d", c.Name, i), st.Render(strings.Join(lines, "\n")))
	}
	ends := func(s string) string { return lipgloss.NewStyle().Padding(1, 0).Render(dimStyle.Render(s)) }
	across := []string{ends(" you ─▶ ")}
	for i, bx := range boxes {
		across = append(across, bx)
		if i < len(boxes)-1 {
			across = append(across, ends(" ─▶ "))
		}
	}
	across = append(across, ends(" ─▶ internet"))
	row := lipgloss.JoinHorizontal(lipgloss.Top, across...)
	if lipgloss.Width(row) <= m.innerW()-2 {
		return indent(row, 2)
	}
	down := []string{dimStyle.Render("you")}
	for _, bx := range boxes {
		down = append(down, dimStyle.Render(" │"), bx)
	}
	down = append(down, dimStyle.Render(" ▼"), dimStyle.Render("internet"))
	return indent(strings.Join(down, "\n"), 2)
}

func indent(s string, n int) string {
	p := strings.Repeat(" ", n)
	return p + strings.ReplaceAll(s, "\n", "\n"+p)
}
