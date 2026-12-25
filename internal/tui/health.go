package tui

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"kudzu/internal/control"
	"kudzu/internal/diag"
	khistory "kudzu/internal/history"
)

const (
	// healthEvery is how often the Health tab refetches the history while
	// shown; healthBuckets how many buckets its charts split the span into.
	healthEvery   = 15 * time.Second
	healthBuckets = 96
	// healthEvents caps the events loaded for the span.
	healthEvents = 1000
	// aroundSpan is how far before and after an event its detail charts
	// the series' samples (past its end too, by aroundTail); nearbySpan how
	// far the related events it lists are.
	aroundSpan = 10 * time.Minute
	aroundTail = 5 * time.Minute
	nearbySpan = 5 * time.Minute
	// sideBySide is the width from which the detail sits beside the list.
	sideBySide = 140
)

// healthSpans are the spans "[" and "]" step through; healthSpan24h the
// one the tab opens on.
var healthSpans = []time.Duration{time.Hour, 6 * time.Hour, 24 * time.Hour, 7 * 24 * time.Hour, 30 * 24 * time.Hour}

const healthSpan24h = 2

// faultKinds are the events the default list shows: diagnoses and holds.
var faultKinds = []string{"fault", "hold", "diagnose"}

type (
	historyMsg struct {
		events, samples []khistory.Record
		err             error
	}
	historyTick struct{ gen int }
	// aroundMsg is the samples around the event keyed key.
	aroundMsg struct {
		key     string
		samples []khistory.Record
		err     error
	}
)

// eventRow is one recorded event and, for a fault or a hold, the event
// that ended it (nil: none in the history loaded).
type eventRow struct {
	rec khistory.Record
	end *khistory.Record
}

// around is the samples charted in an event's detail.
type around struct {
	samples []khistory.Record
	step    time.Duration
	err     error
	done    bool
}

// healthView is the Health tab: the host's and the chains' state now, the
// history charted, and the recorded events, each one's data in a detail
// pane beside the list.
type healthView struct {
	events, samples []khistory.Record
	err             error
	loaded          bool
	// gen numbers the refetch ticks, so only the latest one refetches.
	gen int

	span     int  // index into healthSpans
	all      bool // every event, not just faults
	noCharts bool
	tbl      table
	filter   filterBox
	rows     []eventRow // as the table shows them, newest first
	// focus is whether keys scroll the detail (off its first dOff lines)
	// rather than move in the list.
	focus  bool
	dOff   int
	around map[string]*around
}

func newHealthView() healthView {
	return healthView{span: healthSpan24h, filter: newFilterBox(), around: map[string]*around{}, tbl: table{cols: []column{
		{title: "time", width: 14}, {title: "where", width: 14}, {title: "event", width: 9}, {title: "cause", width: 20},
		{title: "conf", width: 6}, {title: "lasted", width: 12}, {title: "link", flex: true},
	}}}
}

func (h *healthView) spanDur() time.Duration { return healthSpans[h.span] }

func spanLabel(d time.Duration) string {
	if d >= 48*time.Hour {
		return fmt.Sprintf("%dd", int(d/(24*time.Hour)))
	}
	return fmt.Sprintf("%dh", int(d/time.Hour))
}

func (m *Model) fetchHistory() tea.Cmd {
	api := m.api
	now := time.Now()
	span := m.hv.spanDur()
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
		defer cancel()
		ev, err := api.History(ctx, control.HistoryQuery{From: now.Add(-span), Kind: "event", Limit: healthEvents})
		if err != nil {
			return historyMsg{err: err}
		}
		smp, err := api.History(ctx, control.HistoryQuery{From: now.Add(-span), Kind: "sample", Step: span / healthBuckets})
		return historyMsg{events: ev, samples: smp, err: err}
	}
}

// pairEvents gives every event (oldest first) its end: a fault ends at the
// chain's next clear or fault (which replaces it), a hold at the next
// recover.
func pairEvents(recs []khistory.Record) []eventRow {
	rows := make([]eventRow, len(recs))
	for i, r := range recs {
		rows[i].rec = r
		var ends func(khistory.Record) bool
		switch r.What {
		case "fault":
			ends = func(e khistory.Record) bool {
				return e.Series.Chain == r.Series.Chain && (e.What == "clear" || e.What == "fault")
			}
		case "hold":
			ends = func(e khistory.Record) bool { return e.What == "recover" }
		default:
			continue
		}
		for _, e := range recs[i+1:] {
			if ends(e) {
				rows[i].end = &e
				break
			}
		}
	}
	return rows
}

// durHuman is d to the second without its zero tail: 3m, 1h2m, 45s.
func durHuman(d time.Duration) string {
	s := d.Round(time.Second).String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

func where(s khistory.Series) string {
	if s.Chain == "" {
		return "host"
	}
	return fmt.Sprintf("%s hop %d", s.Chain, s.Hop)
}

// rowKey names an event, for the samples fetched around it.
func rowKey(r khistory.Record) string {
	return fmt.Sprintf("%d/%s/%d/%s", r.Time.UnixNano(), r.Series.Chain, r.Series.Hop, r.What)
}

// open reports whether a fault or hold with no end is still in force.
func (r eventRow) open(s *control.Status) bool {
	if r.end != nil || s == nil {
		return false
	}
	switch r.rec.What {
	case "fault":
		c := s.Chain(r.rec.Series.Chain)
		return c != nil && c.Fault != nil && c.Fault.Cause == r.rec.Cause
	case "hold":
		return s.Local != nil && s.Local.Held
	}
	return false
}

// lasted is how long a fault or hold lasted, or how long it has been open.
func (r eventRow) lasted(s *control.Status) string {
	switch {
	case r.end != nil:
		return durHuman(r.end.Time.Sub(r.rec.Time))
	case r.open(s):
		return "open " + durHuman(time.Since(r.rec.Time))
	case r.rec.What == "fault" || r.rec.What == "hold":
		return "—"
	}
	return ""
}

// refresh rebuilds the list from the loaded events, the filter and the
// state now.
func (h *healthView) refresh(m *Model) {
	var sel string
	if h.tbl.cur < len(h.rows) {
		sel = rowKey(h.rows[h.tbl.cur].rec)
	}
	all := pairEvents(h.events)
	h.rows = h.rows[:0]
	var cells [][]string
	var styles []lipgloss.Style
	cur := -1
	for i := len(all) - 1; i >= 0; i-- {
		r := all[i]
		if !h.all && !slices.Contains(faultKinds, r.rec.What) {
			continue
		}
		e := r.rec
		row := []string{e.Time.Local().Format("01-02 15:04:05"), where(e.Series), e.What, e.Cause, e.Confidence, r.lasted(m.status), e.Series.Link}
		if !h.filter.match(strings.Join(row, " ") + " " + e.Series.Pool + " " + e.Addr + " " + strings.Join(e.Detail, " ")) {
			continue
		}
		st := lipgloss.NewStyle()
		switch {
		case r.open(m.status):
			st = errStyle
		case e.What == "fault" || e.What == "hold":
			st = warnStyle
		case e.What == "clear" || e.What == "recover":
			st = okStyle
		case e.What == "heartbeat":
			st = dimStyle
		}
		if rowKey(e) == sel {
			cur = len(h.rows)
		}
		h.rows = append(h.rows, r)
		cells = append(cells, row)
		styles = append(styles, st)
	}
	if cur >= 0 {
		h.tbl.cur = cur
	}
	h.tbl.set(cells, styles)
}

func (h *healthView) selected() (eventRow, bool) {
	if h.tbl.cur < len(h.rows) {
		return h.rows[h.tbl.cur], true
	}
	return eventRow{}, false
}

// fetchAround fetches the samples around the selected event, once.
func (h *healthView) fetchAround(m *Model) tea.Cmd {
	r, ok := h.selected()
	if !ok {
		return nil
	}
	key := rowKey(r.rec)
	if h.around[key] != nil {
		return nil
	}
	from, to := r.rec.Time.Add(-aroundSpan), r.rec.Time.Add(aroundSpan)
	now := time.Now()
	if r.end != nil {
		if t := r.end.Time.Add(aroundTail); t.After(to) {
			to = t
		}
	} else if r.open(m.status) {
		to = now
	}
	if to.After(now) {
		to = now
	}
	// Minutes, or as many buckets as the detail has room for.
	step := time.Minute
	if n := time.Duration(h.chartWidth(m)); to.Sub(from) > n*time.Minute {
		step = (to.Sub(from) / n).Truncate(time.Minute) + time.Minute
	}
	h.around[key] = &around{step: step}
	api, s := m.api, r.rec.Series
	hop := s.Hop
	return func() tea.Msg {
		smp, err := call(func(ctx context.Context) ([]khistory.Record, error) {
			return api.History(ctx, control.HistoryQuery{From: from, To: to, Chain: s.Chain, Hop: &hop, Kind: "sample", Step: step})
		})
		return aroundMsg{key: key, samples: smp, err: err}
	}
}

func (h *healthView) update(m *Model, msg tea.Msg) tea.Cmd {
	switch msg := msg.(type) {
	case historyMsg:
		h.err, h.loaded = msg.err, true
		if msg.err == nil {
			h.events, h.samples = msg.events, msg.samples
		}
		// The samples around a recent event may have grown.
		h.around = map[string]*around{}
		h.refresh(m)
		h.gen++
		gen := h.gen
		return tea.Batch(tea.Tick(healthEvery, func(time.Time) tea.Msg { return historyTick{gen} }), h.fetchAround(m))
	case historyTick:
		if msg.gen == h.gen && m.tab == tabHealth {
			return m.fetchHistory()
		}
	case aroundMsg:
		if a := h.around[msg.key]; a != nil {
			a.samples, a.err, a.done = msg.samples, msg.err, true
		}
	}
	return nil
}

func (h *healthView) reload(m *Model) tea.Cmd {
	h.gen++ // the pending tick is superseded
	return m.fetchHistory()
}

func (h *healthView) key(m *Model, k tea.KeyMsg) tea.Cmd {
	if h.filter.active {
		cmd := h.filter.key(k)
		h.refresh(m)
		return tea.Batch(cmd, h.fetchAround(m))
	}
	key := k.String()
	if h.focus {
		switch key {
		case "esc", "enter", "left", "h":
			h.focus = false
		case "up", "k":
			h.dOff--
		case "down", "j":
			h.dOff++
		case "pgup", "ctrl+b":
			h.dOff -= 10
		case "pgdown", "ctrl+f", " ":
			h.dOff += 10
		case "home", "g":
			h.dOff = 0
		case "end", "G":
			h.dOff = 1 << 20
		default:
			h.focus = false
			return h.key(m, k)
		}
		h.dOff = max(h.dOff, 0)
		return nil
	}
	switch key {
	case "/":
		return h.filter.start()
	case "esc":
		h.filter.clear()
		h.refresh(m)
	case "enter", "right", "l":
		if _, ok := h.selected(); ok {
			h.focus = true
		}
	case "a":
		h.all = !h.all
		h.refresh(m)
		h.dOff = 0
	case "c":
		h.noCharts = !h.noCharts
	case "[":
		if h.span > 0 {
			h.span--
			return h.reload(m)
		}
	case "]":
		if h.span < len(healthSpans)-1 {
			h.span++
			return h.reload(m)
		}
	case "r":
		return h.reload(m)
	case "D":
		chain := ""
		if r, ok := h.selected(); ok {
			chain = r.rec.Series.Chain
		}
		if chain == "" && m.status != nil && len(m.status.Chains) > 0 {
			chain = m.status.Chains[0].Name
		}
		if chain == "" {
			m.note("no chain to diagnose", true)
			return nil
		}
		m.confirm(fmt.Sprintf("diagnose chain %s now (checks as the visibility profile allows, fails nothing over)?", chain), m.diagnose(chain, -1))
	default:
		if h.tbl.key(key) {
			h.dOff = 0
		}
	}
	return h.fetchAround(m)
}

func (h *healthView) bindings() []binding {
	switch {
	case h.filter.active:
		return []binding{{"enter", "keep filter"}, {"esc", "cancel"}}
	case h.focus:
		return []binding{{"↑/↓", "scroll detail"}, {"pgup/pgdn", "page"}, {"esc", "back to the list"}}
	}
	all := binding{"a", "all events"}
	if h.all {
		all = binding{"a", "faults only"}
	}
	return []binding{{"↑/↓", "event"}, {"enter", "scroll detail"}, all, {"[/]", "span"}, {"c", "charts"},
		{"D", "diagnose now"}, {"r", "reload"}, {"/", "filter"}}
}

func (h *healthView) title(m *Model) string {
	what := "faults"
	if h.all {
		what = "events"
	}
	return fmt.Sprintf("%s(%s)%s%s", what, spanLabel(h.spanDur()), h.tbl.count(), h.filter.label())
}

// layout splits the inner width between the list and the detail: side by
// side (detail width dw > 0 and list width lw) or stacked (dw 0).
func (h *healthView) layout(m *Model) (lw, dw int) {
	w := m.innerW()
	if w >= sideBySide {
		lw = w * 55 / 100
		return lw, w - lw - 1
	}
	return w, 0
}

// chartWidth is how many buckets the detail's charts have room for.
func (h *healthView) chartWidth(m *Model) int {
	lw, dw := h.layout(m)
	if dw == 0 {
		dw = lw
	}
	return max(dw-34, 10)
}

func (h *healthView) view(m *Model) string {
	s := m.status
	if s == nil {
		return dimStyle.Render("\n  waiting for the daemon…")
	}
	w, ht := m.innerW(), m.innerH()
	var top []string
	row := func(k, v string) { top = append(top, " "+dimStyle.Render(pad(k, 12))+" "+v) }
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
		if c.Fault == nil {
			row("chain "+c.Name, okStyle.Render("no fault"))
			continue
		}
		st := warnStyle
		if c.Fault.Confidence == "high" {
			st = errStyle
		}
		row("chain "+c.Name, st.Render(control.FaultLine(c.Fault)))
	}
	if h.loaded && h.err == nil && !h.noCharts {
		top = append(top, h.charts(m, w)...)
	}
	if h.filter.active {
		top = append(top, " "+h.filter.in.View())
	}
	top = append(top, "")
	var b strings.Builder
	b.WriteString(strings.Join(top, "\n") + "\n")
	switch {
	case h.err != nil:
		b.WriteString("  " + dimStyle.Render("history: "+describeErr(h.err)) + "\n")
		return b.String()
	case !h.loaded:
		b.WriteString("  " + dimStyle.Render("loading history…") + "\n")
		return b.String()
	}
	rest := max(ht-len(top), 4)
	empty := "no fault recorded in the last " + spanLabel(h.spanDur()) + " (a: every event, ]: a longer span)"
	if h.filter.text() != "" {
		empty = "no event matches the filter"
	}
	lw, dw := h.layout(m)
	if dw > 0 {
		left := strings.Split(fit(h.tbl.view(lw, rest, empty), lw, rest), "\n")
		right := strings.Split(fit(h.detail(m, dw, rest), dw, rest), "\n")
		for i := range left {
			b.WriteString(pad(left[i], lw) + frameStyle.Render("│") + right[i] + "\n")
		}
		return b.String()
	}
	th := min(max(rest/3, 4), len(h.rows)+1)
	th = max(th, 2)
	b.WriteString(fit(h.tbl.view(w, th, empty), w, th) + "\n")
	b.WriteString(frameStyle.Render(strings.Repeat("─", w)) + "\n")
	b.WriteString(h.detail(m, w, max(rest-th-1, 1)))
	return b.String()
}

// charts are the span's sparklines: each chain's exit probes and TTFB, the
// gateway's RTT and the Wi-Fi quality.
func (h *healthView) charts(m *Model, w int) []string {
	s := m.status
	sw := max(min((w-44)/2, healthBuckets), 10)
	var out []string
	line := func(name, l1, s1, l2, s2 string) {
		out = append(out, " "+dimStyle.Render(pad(name, 12))+" "+dimStyle.Render(pad(l1, 7))+s1+"  "+dimStyle.Render(pad(l2, 9))+s2)
	}
	for _, c := range s.Chains {
		ok, ttfb := chainSeries(h.samples, c.Name, len(c.Hops)-1)
		line(c.Name, "probes", okStyle.Render(sparkline(ok, sw)), "ttfb", accentStyle.Render(sparkline(ttfb, sw)))
	}
	rtt, wifi := hostSeries(h.samples)
	l2, s2 := "", ""
	if s.Local != nil && s.Local.Wireless {
		l2, s2 = "wifi", accentStyle.Render(sparkline(wifi, sw))
	}
	line("host", "gw rtt", accentStyle.Render(sparkline(rtt, sw)), l2, s2)
	return out
}

// detail is the selected event's every recorded datum, scrolled to dOff,
// in w×ht.
func (h *healthView) detail(m *Model, w, ht int) string {
	r, ok := h.selected()
	if !ok {
		return dimStyle.Render("  select an event to see its detail")
	}
	lines := h.detailLines(m, r, w-1)
	h.dOff = min(h.dOff, max(len(lines)-(ht-1), 0))
	head := titleStyle.Render(" detail")
	if h.focus {
		head = keyStyle.Render(" detail ↕")
	}
	if len(lines) > ht-1 {
		head += dimStyle.Render(fmt.Sprintf(" %d-%d/%d", h.dOff+1, min(h.dOff+ht-1, len(lines)), len(lines)))
	}
	end := min(h.dOff+ht-1, len(lines))
	return head + "\n" + strings.Join(lines[h.dOff:end], "\n")
}

func (h *healthView) detailLines(m *Model, r eventRow, w int) []string {
	e := r.rec
	var out []string
	const kw = 11
	add := func(k, v string) {
		for i, l := range wrap(v, w-kw-2) {
			if i > 0 {
				k = ""
			}
			out = append(out, " "+dimStyle.Render(pad(k, kw))+" "+l)
		}
	}
	add("event", titleStyle.Render(e.What)+" "+e.Cause)
	add("time", fmt.Sprintf("%s (%s ago)", e.Time.Local().Format("2006-01-02 15:04:05"), durHuman(time.Since(e.Time))))
	if e.Series.Chain == "" {
		add("where", "this host")
	} else {
		at := fmt.Sprintf("chain %s · hop %d", e.Series.Chain, e.Series.Hop)
		if e.Series.Pool != "" {
			at += " · pool " + e.Series.Pool
		}
		if e.Series.Link != "" {
			at += " · link " + e.Series.Link
		}
		add("where", at)
	}
	diagnosis := e.What == "fault" || e.What == "hold" || e.What == "diagnose" || e.What == "heartbeat"
	if e.Cause != "" {
		if c, ok := diag.ParseCause(e.Cause); ok {
			add("cause", fmt.Sprintf("%s (%s layer)", e.Cause, c.Layer()))
			add("", dimStyle.Render(c.Summary()))
		} else {
			add("cause", e.Cause)
		}
	}
	if e.Confidence != "" {
		add("confidence", e.Confidence)
	}
	switch {
	case e.Addr != "":
		add("server", e.Addr)
	case diagnosis && e.Series.Chain != "":
		add("server", dimStyle.Render("hidden: only the daemon's owner sees server addresses"))
	}
	if o := r.outcome(m.status); o != "" {
		add("outcome", o)
	}
	if len(e.Detail) > 0 {
		label := "evidence"
		if !diagnosis {
			label = "detail"
		}
		out = append(out, " "+dimStyle.Render(label))
		for _, d := range e.Detail {
			for i, l := range wrap(d, w-5) {
				lead := "   · "
				if i > 0 {
					lead = "     "
				}
				out = append(out, lead+l)
			}
		}
	} else if diagnosis {
		add("evidence", dimStyle.Render("none recorded"))
	}
	out = append(out, "")
	out = append(out, h.aroundLines(m, r, w)...)
	if near := h.nearby(r); len(near) > 0 {
		out = append(out, "", " "+dimStyle.Render(fmt.Sprintf("nearby (±%s)", durHuman(nearbySpan))))
		for _, n := range near {
			l := fmt.Sprintf("   %s %+6s  %-9s %s", n.Time.Local().Format("15:04:05"), signed(n.Time.Sub(e.Time)), n.What, where(n.Series))
			if n.Cause != "" {
				l += "  " + n.Cause
			}
			if len(n.Detail) > 0 && (n.What == "clear" || n.What == "recover") {
				l += ": " + n.Detail[0]
			}
			out = append(out, truncate(l, w))
		}
	}
	return out
}

// signed is d with its sign, for offsets from an event.
func signed(d time.Duration) string {
	if d < 0 {
		return "-" + durHuman(-d)
	}
	return "+" + durHuman(d)
}

// outcome is how a fault or hold ended.
func (r eventRow) outcome(s *control.Status) string {
	e := r.rec
	if e.What != "fault" && e.What != "hold" {
		return ""
	}
	if r.end == nil {
		if r.open(s) {
			return errStyle.Render("still open after " + durHuman(time.Since(e.Time)))
		}
		return dimStyle.Render("no end recorded (the daemon restarted, or the history stops)")
	}
	d := durHuman(r.end.Time.Sub(e.Time))
	why := ""
	if len(r.end.Detail) > 0 {
		why = ": " + r.end.Detail[0]
	}
	switch r.end.What {
	case "clear":
		return okStyle.Render(fmt.Sprintf("cleared after %s", d)) + why
	case "recover":
		return okStyle.Render(fmt.Sprintf("held %s, recovered", d)) + why
	case "fault":
		return warnStyle.Render(fmt.Sprintf("replaced after %s by %s at %s", d, r.end.Cause, where(r.end.Series)))
	}
	return ""
}

// nearby are the other events within nearbySpan of r on its chain (or the
// host's), oldest first.
func (h *healthView) nearby(r eventRow) []khistory.Record {
	var out []khistory.Record
	for _, e := range h.events {
		if e.Time.Equal(r.rec.Time) && e.What == r.rec.What && e.Series == r.rec.Series {
			continue
		}
		if e.Series.Chain != r.rec.Series.Chain && e.Series.Chain != "" {
			continue
		}
		if d := e.Time.Sub(r.rec.Time); d < -nearbySpan || d > nearbySpan {
			continue
		}
		out = append(out, e)
	}
	return out
}

// aroundLines chart the event's series around it, with the event (▲) and
// its end (△) marked.
func (h *healthView) aroundLines(m *Model, r eventRow, w int) []string {
	a := h.around[rowKey(r.rec)]
	label := " " + dimStyle.Render("around it")
	switch {
	case a == nil || !a.done:
		return []string{label + dimStyle.Render(" loading samples…")}
	case a.err != nil:
		return []string{label + " " + dimStyle.Render(describeErr(a.err))}
	}
	host := r.rec.Series.Chain == ""
	bs := buckets(a.samples, func(s khistory.Series) bool {
		return s.Chain == r.rec.Series.Chain && s.Hop == r.rec.Series.Hop
	})
	if len(bs) == 0 {
		return []string{label + dimStyle.Render(" no samples recorded")}
	}
	sw := min(len(bs), max(w-34, 10))
	bs = bs[len(bs)-sw:]
	out := []string{label + dimStyle.Render(fmt.Sprintf(" %s – %s, %s buckets", bs[0].t.Local().Format("15:04"), bs[len(bs)-1].t.Add(a.step).Local().Format("15:04"), durHuman(a.step)))}
	chart := func(name string, vals []float64, st lipgloss.Style, sum string) {
		out = append(out, " "+dimStyle.Render(pad("  "+name, 11))+" "+st.Render(sparkline(vals, sw))+"  "+dimStyle.Render(sum))
	}
	var tot khistory.Stats
	var peakTTFB, peakRTT time.Duration
	var ok, ttfb, traffic, dead, rtt, wifi []float64
	for _, b := range bs {
		st := b.st
		tot.Up += st.Up
		tot.Down += st.Down
		tot.OK += st.OK
		tot.Dead += st.Dead
		tot.ProbeOK += st.ProbeOK
		tot.ProbeFail += st.ProbeFail
		peakTTFB, peakRTT = max(peakTTFB, st.TTFB), max(peakRTT, st.GatewayRTT)
		share := 0.0
		if n := st.ProbeOK + st.ProbeFail; n > 0 {
			share = float64(st.ProbeOK) / float64(n)
		}
		ok = append(ok, share)
		ttfb = append(ttfb, float64(st.TTFB.Milliseconds()))
		traffic = append(traffic, float64(st.Up+st.Down))
		dead = append(dead, float64(st.Dead))
		rtt = append(rtt, float64(st.GatewayRTT.Microseconds()))
		wifi = append(wifi, float64(max(st.Quality, 0)))
	}
	if host {
		chart("gw rtt", rtt, accentStyle, "peak "+peakRTT.Round(100*time.Microsecond).String())
		chart("wifi", wifi, accentStyle, "")
	} else {
		chart("probes", ok, okStyle, fmt.Sprintf("ok %d · fail %d", tot.ProbeOK, tot.ProbeFail))
		chart("ttfb", ttfb, accentStyle, "peak "+peakTTFB.Round(time.Millisecond).String())
		chart("traffic", traffic, accentStyle, fmt.Sprintf("↑ %s ↓ %s", control.BytesHuman(tot.Up), control.BytesHuman(tot.Down)))
		chart("dead", dead, errStyle, fmt.Sprintf("flows ok %d · dead %d", tot.OK, tot.Dead))
	}
	// The marker row under the charts.
	marks := []rune(strings.Repeat(" ", sw))
	mark := func(t time.Time, c rune) {
		for i, b := range bs {
			if !t.Before(b.t) && t.Before(b.t.Add(a.step)) {
				marks[i] = c
			}
		}
	}
	if r.end != nil {
		mark(r.end.Time, '△')
	}
	mark(r.rec.Time, '▲')
	legend := "▲ " + r.rec.What
	if r.end != nil {
		legend += " · △ " + r.end.What
	}
	out = append(out, " "+pad("", 11)+" "+warnStyle.Render(string(marks))+"  "+dimStyle.Render(legend))
	return out
}

// bucket is one time bucket's samples summed across series (a hop that ran
// several links in it): counts add up, timings keep the worst.
type bucket struct {
	t  time.Time
	st khistory.Stats
}

func buckets(smp []khistory.Record, keep func(khistory.Series) bool) []bucket {
	var out []bucket
	idx := map[int64]int{}
	for _, r := range smp {
		if r.Kind != khistory.Sample || !keep(r.Series) {
			continue
		}
		k := r.Time.UnixNano()
		i, ok := idx[k]
		if !ok {
			i = len(out)
			idx[k] = i
			out = append(out, bucket{t: r.Time, st: khistory.Stats{Quality: -1}})
		}
		st, in := &out[i].st, r.Stats
		st.Up += in.Up
		st.Down += in.Down
		st.OK += in.OK
		st.Dead += in.Dead
		st.ProbeOK += in.ProbeOK
		st.ProbeFail += in.ProbeFail
		st.Connect, st.TLS, st.TTFB = max(st.Connect, in.Connect), max(st.TLS, in.TLS), max(st.TTFB, in.TTFB)
		st.GatewayRTT, st.Quality = max(st.GatewayRTT, in.GatewayRTT), max(st.Quality, in.Quality)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].t.Before(out[j].t) })
	return out
}

// chainSeries is a chain's exit hop's probe success share and median TTFB
// (ms) per bucket, oldest first.
func chainSeries(smp []khistory.Record, chain string, exit int) (ok, ttfb []float64) {
	for _, b := range buckets(smp, func(s khistory.Series) bool { return s.Chain == chain && s.Hop == exit }) {
		n := b.st.ProbeOK + b.st.ProbeFail
		v := 0.0
		if n > 0 {
			v = float64(b.st.ProbeOK) / float64(n)
		}
		ok = append(ok, v)
		ttfb = append(ttfb, float64(b.st.TTFB.Milliseconds()))
	}
	return ok, ttfb
}

// hostSeries is the gateway RTT (µs) and Wi-Fi quality per bucket.
func hostSeries(smp []khistory.Record) (rtt, wifi []float64) {
	for _, b := range buckets(smp, func(s khistory.Series) bool { return s.Chain == "" && s.Hop == -1 }) {
		rtt = append(rtt, float64(b.st.GatewayRTT.Microseconds()))
		wifi = append(wifi, float64(max(b.st.Quality, 0)))
	}
	return rtt, wifi
}
