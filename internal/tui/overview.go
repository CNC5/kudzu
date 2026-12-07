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

// overview is the Overview tab: the chain, its traffic and the node's state.
type overview struct {
	hop int // selected hop
}

func (o *overview) clamp(n int) {
	o.hop = min(max(o.hop, 0), max(n-1, 0))
}

func (o *overview) key(m *Model, k tea.KeyMsg) tea.Cmd {
	s := m.status
	if s == nil {
		return nil
	}
	switch k.String() {
	case "left", "h", "up", "k":
		o.hop--
	case "right", "l", "down", "j":
		o.hop++
	case "a":
		return m.action("refresh all pools", func(ctx context.Context) (control.ActionResult, error) { return m.api.Refresh(ctx, "") })
	}
	o.clamp(len(s.Hops))
	if len(s.Hops) == 0 {
		return nil
	}
	i, h := o.hop, s.Hops[o.hop]
	switch k.String() {
	case "f":
		m.confirm(fmt.Sprintf("fail hop %d over to the next link of pool %s?", i, h.Pool), m.action(fmt.Sprintf("fail over hop %d", i), func(ctx context.Context) (control.ActionResult, error) { return m.api.Failover(ctx, i) }))
	case "R":
		m.confirm(fmt.Sprintf("restart hop %d on its current link?", i), m.action(fmt.Sprintf("restart hop %d", i), func(ctx context.Context) (control.ActionResult, error) { return m.api.Restart(ctx, i) }))
	case "r":
		return m.action("refresh pool "+h.Pool, func(ctx context.Context) (control.ActionResult, error) { return m.api.Refresh(ctx, h.Pool) })
	}
	return nil
}

func (o *overview) view(m *Model) string {
	s := m.status
	if s == nil {
		return dimStyle.Render("\n  waiting for the daemon…")
	}
	var b strings.Builder
	b.WriteString("\n")
	b.WriteString(o.chain(m))
	b.WriteString("\n\n")

	spark := max(min(m.width-40, history), 10)
	row := func(k, v string) { fmt.Fprintf(&b, "  %s %s\n", dimStyle.Render(pad(k, 14)), v) }
	row("traffic", fmt.Sprintf("↑ %s  ↓ %s  %s", rateHuman(m.rates.userUp), rateHuman(m.rates.userDown), accentStyle.Render(sparkline(m.userHist, spark))))
	row("totals", fmt.Sprintf("user %s ↑ %s ↓ · probe %s ↑ %s ↓", control.BytesHuman(s.Traffic.UserUp), control.BytesHuman(s.Traffic.UserDown), control.BytesHuman(s.Traffic.ProbeUp), control.BytesHuman(s.Traffic.ProbeDown)))
	row("exit flows", fmt.Sprintf("%d answered · %d dead", s.Traffic.ExitOK, s.Traffic.ExitDead))
	probe := control.ProbeLine(s)
	switch {
	case !s.ProbeEnabled || s.LastProbeTime.IsZero():
		probe = dimStyle.Render(probe)
	case s.LastProbeOK:
		probe = okStyle.Render(probe)
	default:
		probe = errStyle.Render(probe)
	}
	row("probe", probe)
	b.WriteString("\n")
	row("http", control.OrOff(s.ListenHTTP))
	row("socks", control.OrOff(s.ListenSOCKS5))
	row("tun", control.OrOff(s.ListenTUN))
	row("bridge", control.BridgeLine(s))
	row("subscriptions", fmt.Sprintf("%d · standalone links %d", s.Subscriptions, s.Links))
	lr := "never"
	if !s.LastRefresh.IsZero() {
		lr = fmt.Sprintf("%s (%s ago)", s.LastRefresh.Format("2006-01-02 15:04:05"), time.Since(s.LastRefresh).Round(time.Second))
	}
	row("last refresh", lr)

	if len(s.Hops) > 0 {
		i := o.hop
		h := s.Hops[i]
		b.WriteString("\n")
		fmt.Fprintf(&b, "  %s\n", titleStyle.Render(fmt.Sprintf("hop %d", i)))
		row("state", control.HopLine(h))
		if i < len(m.hopHist) {
			row("rate", fmt.Sprintf("↑ %s  ↓ %s  %s", rateHuman(at(m.rates.hopUp, i)), rateHuman(at(m.rates.hopDown, i)), accentStyle.Render(sparkline(m.hopHist[i], spark))))
		}
	}
	return b.String()
}

func at(v []float64, i int) float64 {
	if i < len(v) {
		return v[i]
	}
	return 0
}

// chain draws you → hop boxes → internet, across when the terminal is wide
// enough, else down.
func (o *overview) chain(m *Model) string {
	s := m.status
	if len(s.Hops) == 0 {
		return "  " + errStyle.Render("no hops: the chain is empty, user traffic fails closed")
	}
	boxes := make([]string, len(s.Hops))
	for i, h := range s.Hops {
		st := boxStyle
		state := okStyle.Render("● up")
		if !h.Up {
			st = st.BorderForeground(lipgloss.Color("203"))
			state = errStyle.Render("● down")
		} else {
			st = st.BorderForeground(lipgloss.Color("42"))
		}
		if i == o.hop {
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
			fmt.Sprintf("↑%s ↓%s", rateHuman(at(m.rates.hopUp, i)), rateHuman(at(m.rates.hopDown, i))),
		}
		boxes[i] = st.Render(strings.Join(lines, "\n"))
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
	if lipgloss.Width(row) <= m.width-2 {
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
