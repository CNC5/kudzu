package tui

import (
	"context"
	"fmt"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"kudzu/internal/control"
	khistory "kudzu/internal/history"
)

const (
	// healthEvery is how often the Health tab refetches the history while
	// shown; healthSpan and healthStep the span and bucket of its charts.
	healthEvery = 15 * time.Second
	healthSpan  = 24 * time.Hour
	healthStep  = 15 * time.Minute
	// healthEvents is how many recent diagnoses the tab lists.
	healthEvents = 50
)

type (
	historyMsg struct {
		events, samples []khistory.Record
		err             error
	}
	historyTick struct{ gen int }
)

// healthView is the Health tab's state: the recorded history it charts.
type healthView struct {
	events, samples []khistory.Record
	err             error
	loaded          bool
	// gen numbers the refetch ticks, so only the latest one refetches.
	gen int
}

func (m *Model) fetchHistory() tea.Cmd {
	api := m.api
	now := time.Now()
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
		defer cancel()
		ev, err := api.History(ctx, control.HistoryQuery{From: now.Add(-healthSpan), Kind: "event", Limit: healthEvents})
		if err != nil {
			return historyMsg{err: err}
		}
		smp, err := api.History(ctx, control.HistoryQuery{From: now.Add(-healthSpan), Kind: "sample", Step: healthStep})
		return historyMsg{events: ev, samples: smp, err: err}
	}
}

func (h *healthView) update(m *Model, msg tea.Msg) tea.Cmd {
	switch msg := msg.(type) {
	case historyMsg:
		h.err, h.loaded = msg.err, true
		if msg.err == nil {
			h.events, h.samples = msg.events, msg.samples
		}
		h.gen++
		gen := h.gen
		return tea.Tick(healthEvery, func(time.Time) tea.Msg { return historyTick{gen} })
	case historyTick:
		if msg.gen == h.gen && m.tab == tabHealth {
			return m.fetchHistory()
		}
	}
	return nil
}

func (h *healthView) key(m *Model, k tea.KeyMsg) tea.Cmd {
	if k.String() == "r" {
		h.gen++ // the pending tick is superseded
		return m.fetchHistory()
	}
	return nil
}

func (h *healthView) view(m *Model) string {
	s := m.status
	if s == nil {
		return dimStyle.Render("\n  waiting for the daemon…")
	}
	var b strings.Builder
	row := func(k, v string) { fmt.Fprintf(&b, "  %s %s\n", dimStyle.Render(pad(k, 14)), v) }
	b.WriteString("\n")
	vis := control.VisibilityLine(s.Visibility)
	if s.Visibility == "" {
		vis = warnStyle.Render(vis)
	}
	row("visibility", vis)
	row("local", control.LocalLine(s.Local))
	if hl := control.HoldLine(s.Local); hl != "" {
		row("", errStyle.Render(hl))
	}
	for _, c := range s.Chains {
		b.WriteString("\n")
		if c.Fault == nil {
			row("chain "+c.Name, okStyle.Render("no fault"))
			continue
		}
		st := warnStyle
		if c.Fault.Confidence == "high" {
			st = errStyle
		}
		row("chain "+c.Name, st.Render(control.FaultLine(c.Fault)))
		for _, e := range c.Fault.Evidence {
			row("", dimStyle.Render("· "+e))
		}
	}

	b.WriteString("\n")
	switch {
	case h.err != nil:
		b.WriteString("  " + dimStyle.Render("history: "+describeErr(h.err)) + "\n")
		return b.String()
	case !h.loaded:
		b.WriteString("  " + dimStyle.Render("loading history…") + "\n")
		return b.String()
	}
	spark := max(min(m.width-30, int(healthSpan/healthStep)), 10)
	fmt.Fprintf(&b, "  %s\n", titleStyle.Render(fmt.Sprintf("last %s", healthSpan)))
	for _, c := range s.Chains {
		ok, ttfb := chainSeries(h.samples, c.Name, len(c.Hops)-1)
		row(c.Name+" probes", okStyle.Render(sparkline(ok, spark))+dimStyle.Render(" ok share"))
		row(c.Name+" ttfb", accentStyle.Render(sparkline(ttfb, spark)))
	}
	rtt, wifi := hostSeries(h.samples)
	row("gateway rtt", accentStyle.Render(sparkline(rtt, spark)))
	if s.Local != nil && s.Local.Wireless {
		row("wifi quality", accentStyle.Render(sparkline(wifi, spark)))
	}

	b.WriteString("\n  " + titleStyle.Render("recent diagnoses") + "\n")
	if len(h.events) == 0 {
		b.WriteString("  " + dimStyle.Render("none recorded") + "\n")
	}
	for i := len(h.events) - 1; i >= 0; i-- {
		e := h.events[i]
		where := "host"
		if e.Series.Chain != "" {
			where = fmt.Sprintf("%s hop %d", e.Series.Chain, e.Series.Hop)
		}
		line := pad(e.Time.Local().Format("01-02 15:04:05"), 16) + pad(where, 16) + pad(e.What, 10) + pad(e.Cause, 22) + e.Confidence
		if e.What == "fault" || e.What == "hold" {
			line = warnStyle.Render(line)
		}
		b.WriteString("  " + line + "\n")
	}
	return b.String()
}

// chainSeries is a chain's exit hop's probe success share and median TTFB
// (ms) per bucket, oldest first.
func chainSeries(smp []khistory.Record, chain string, exit int) (ok, ttfb []float64) {
	for _, r := range smp {
		if r.Series.Chain != chain || r.Series.Hop != exit {
			continue
		}
		n := r.Stats.ProbeOK + r.Stats.ProbeFail
		v := 0.0
		if n > 0 {
			v = float64(r.Stats.ProbeOK) / float64(n)
		}
		ok = append(ok, v)
		ttfb = append(ttfb, float64(r.Stats.TTFB.Milliseconds()))
	}
	return ok, ttfb
}

// hostSeries is the gateway RTT (µs) and Wi-Fi quality per bucket.
func hostSeries(smp []khistory.Record) (rtt, wifi []float64) {
	for _, r := range smp {
		if r.Series.Chain != "" || r.Series.Hop != -1 {
			continue
		}
		rtt = append(rtt, float64(r.Stats.GatewayRTT.Microseconds()))
		wifi = append(wifi, float64(max(r.Stats.Quality, 0)))
	}
	return rtt, wifi
}
