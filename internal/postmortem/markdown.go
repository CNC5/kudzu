package postmortem

import (
	"bufio"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"kudzu/internal/control"
	"kudzu/internal/diag"
)

// WriteMarkdown writes the report for people: the summary, the timeline of
// every event, then each fault with its evidence, measurements, the actions
// taken while it lasted and its samples. Plain GitHub-flavoured Markdown,
// times in UTC.
func (r Report) WriteMarkdown(w io.Writer) error {
	b := bufio.NewWriter(w)
	p := func(format string, a ...any) { fmt.Fprintf(b, format, a...) }

	title := "kudzu health report"
	if r.Node != "" {
		title += ": " + r.Node
	}
	p("# %s\n\n", title)
	p("_%s – %s UTC · generated %s", stamp(r.Span.From), stamp(r.Span.To), stamp(r.GeneratedAt))
	if r.KudzuVersion != "" {
		p(" · kudzu %s", r.KudzuVersion)
	}
	if r.ExporterVersion != "" {
		p(" (exported by %s)", r.ExporterVersion)
	}
	p("_\n\n")

	s := r.Summary
	p("## Summary\n\n| | |\n|---|---|\n")
	p("| Span | %s |\n", dur(r.Span.To.Sub(r.Span.From).Seconds()))
	if c := r.Coverage; c != nil {
		p("| History covers | %s – %s UTC (%s) |\n", stamp(c.From), stamp(c.To), dur(c.To.Sub(c.From).Seconds()))
	}
	for _, st := range r.Builds {
		p("| Daemon started | %s UTC, kudzu %s |\n", stamp(st.Time), esc(orNone(st.Version)))
	}
	p("| Faults | %d |\n", s.Faults)
	p("| Holds (local network) | %d, failover held %s |\n", s.Holds, dur(s.HeldSeconds))
	p("| Failovers | %d |\n", s.Failovers)
	p("| Core exits | %d |\n", s.UnitExits)
	p("| On-demand diagnoses | %d |\n", s.Diagnoses)
	if r.Visibility != "" {
		p("| Visibility profile | %s |\n", r.Visibility)
	}
	addrs := "hidden (the exporter is not the daemon's owner, or no server was checked)"
	if r.AddressesIncluded {
		addrs = "included: share with care"
	}
	p("| Server addresses | %s |\n", addrs)
	if r.Local != nil {
		p("| Local network now | %s |\n", esc(control.LocalLine(r.Local)))
	}
	p("\n")
	for _, n := range s.Notes {
		p("> **Note:** %s.\n\n", esc(n))
	}

	if len(s.Chains) > 0 {
		p("### Chains\n\n| Chain | Faults | Incidents | Fault time | Availability | MTTR | Longest | Failovers |\n|---|---:|---:|---:|---:|---:|---:|---:|\n")
		for _, c := range s.Chains {
			p("| %s | %d | %d | %s | %.2f%% | %s | %s | %d |\n", esc(c.Name), c.Faults, c.Incidents, dur(c.FaultSeconds),
				c.AvailabilityPct, durOr(c.MTTRSeconds), durOr(c.LongestSeconds), c.Failovers)
		}
		p("\n")
	}
	if len(s.ByCause) > 0 {
		p("### Causes\n\n| Cause | Layer | Faults | Meaning |\n|---|---|---:|---|\n")
		causes := make([]string, 0, len(s.ByCause))
		for c := range s.ByCause {
			causes = append(causes, c)
		}
		sort.Slice(causes, func(i, j int) bool {
			if s.ByCause[causes[i]] != s.ByCause[causes[j]] {
				return s.ByCause[causes[i]] > s.ByCause[causes[j]]
			}
			return causes[i] < causes[j]
		})
		for _, c := range causes {
			layer, summary := "", ""
			if cs, ok := diag.ParseCause(c); ok {
				layer, summary = string(cs.Layer()), cs.Summary()
			}
			p("| %s | %s | %d | %s |\n", esc(c), layer, s.ByCause[c], esc(summary))
		}
		p("\n")
	}
	if len(r.Topology) > 0 {
		p("### Topology at export\n\n| Chain | Hop | Pool | Link | Core | State |\n|---|---:|---|---|---|---|\n")
		for _, c := range r.Topology {
			for i, h := range c.Hops {
				state := "down"
				if h.Up {
					state = "up"
				}
				p("| %s | %d | %s | %s | %s | %s (%d/%d) |\n", esc(c.Name), i, esc(h.Pool), esc(h.Link), esc(h.Core), state, h.Index+1, h.Size)
			}
		}
		p("\n")
	}

	p("## Timeline\n\n")
	if len(r.Events) == 0 {
		p("No events recorded in the span.\n\n")
	} else {
		p("| Time (UTC) | Where | Event | Cause | Detail |\n|---|---|---|---|---|\n")
		for _, e := range r.Events {
			what := e.What
			if e.Fault != "" {
				what += " (" + e.Fault + ")"
			}
			p("| %s | %s | %s | %s | %s |\n", stamp(e.Time), esc(where(e.Chain, e.Hop, e.Pool)), what, esc(e.Cause), esc(Describe(e)))
		}
		p("\n")
	}

	p("## Faults\n\n")
	if len(r.Faults) == 0 {
		p("No fault recorded in the span.\n")
	}
	for _, f := range r.Faults {
		writeFault(b, f)
	}
	return b.Flush()
}

func writeFault(b *bufio.Writer, f Fault) {
	p := func(format string, a ...any) { fmt.Fprintf(b, format, a...) }
	p("### %s · %s at %s · %s", f.ID, f.Cause, where(f.Chain, f.Hop, f.Pool), stamp(f.Start))
	if f.DurationSeconds > 0 {
		p(" · %s", dur(f.DurationSeconds))
	}
	p("\n\n")
	p("- **Kind:** %s\n", f.Kind)
	if f.Onset != nil {
		p("- **Began:** %s, %s before the diagnosis\n", stamp(*f.Onset), dur(f.Start.Sub(*f.Onset).Seconds()))
	}
	p("- **Outcome:** %s\n", outcomeText(f))
	if f.Chain != "" {
		at := fmt.Sprintf("chain %s, hop %d", f.Chain, f.Hop)
		if f.Pool != "" {
			at += ", pool " + f.Pool
		}
		if f.Link != "" {
			at += ", link " + f.Link
		}
		p("- **Where:** %s\n", esc(at))
	} else {
		p("- **Where:** this host\n")
	}
	if f.Layer != "" {
		p("- **Layer:** %s: %s\n", f.Layer, f.Summary)
	}
	if f.Confidence != "" {
		p("- **Confidence:** %s\n", f.Confidence)
	}
	if f.Trigger != "" {
		p("- **Noticed by:** %s\n", f.Trigger)
	}
	if f.Server != "" {
		p("- **Server:** `%s`\n", f.Server)
	}
	p("\n")
	if len(f.Evidence) > 0 {
		p("**Evidence**\n\n")
		for _, e := range f.Evidence {
			p("- %s\n", e)
		}
		p("\n")
	}
	if s := f.Structured; s != nil {
		writeSnapshot(b, s)
	}
	if len(f.Actions) > 0 {
		p("**While it lasted**\n\n| Time (UTC) | Event | Detail |\n|---|---|---|\n")
		for _, a := range f.Actions {
			p("| %s | %s | %s |\n", stamp(a.Time), a.What, esc(Describe(a)))
		}
		p("\n")
	}
	if len(f.Samples) > 0 {
		writeSamples(b, f)
	}
	if len(f.Fine) > 0 {
		writeFine(b, f)
	}
}

// writeFine is a fault's samples as recorded, one row each.
func writeFine(b *bufio.Writer, f Fault) {
	p := func(format string, a ...any) { fmt.Fprintf(b, format, a...) }
	p("**Samples as recorded** (▲ the diagnosis, ● the onset, △ the end)\n\n")
	if f.Chain == "" {
		p("| Time (UTC) | | Gateway RTT |\n|---|---|---:|\n")
	} else {
		p("| Time (UTC) | | Probes ok/fail | Up | Down | Flows ok/dead |\n|---|---|---:|---:|---:|---:|\n")
	}
	for i, s := range f.Fine {
		next := s.Time.Add(time.Hour)
		if i+1 < len(f.Fine) {
			next = f.Fine[i+1].Time
		}
		in := func(t time.Time) bool { return !t.Before(s.Time) && t.Before(next) }
		var m []string
		if f.Onset != nil && in(*f.Onset) {
			m = append(m, "●")
		}
		if in(f.Start) {
			m = append(m, "▲")
		}
		if f.End != nil && in(*f.End) {
			m = append(m, "△")
		}
		mark := strings.Join(m, "")
		if f.Chain == "" {
			p("| %s | %s | %s |\n", stamp(s.Time), mark, msText(s.GatewayRTTms))
			continue
		}
		p("| %s | %s | %d/%d | %s | %s | %d/%d |\n", stamp(s.Time), mark, s.ProbeOK, s.ProbeFail,
			control.BytesHuman(s.Up), control.BytesHuman(s.Down), s.OK, s.Dead)
	}
	p("\n")
}

func writeSnapshot(b *bufio.Writer, s *diag.Snapshot) {
	p := func(format string, a ...any) { fmt.Fprintf(b, format, a...) }
	p("**Measurements**\n\n")
	if l := s.Local; l != nil && l.Checked {
		line := l.Iface
		if l.NoRoute {
			line = "no route towards the servers"
		}
		if l.Oper != "" {
			line += " " + l.Oper
		}
		if l.Wireless && l.Quality >= 0 {
			line += fmt.Sprintf(" (wifi %d%%)", l.Quality)
		}
		if l.Gateway != "" {
			line += ", gateway " + l.Gateway
			if l.Neigh != "" {
				line += " " + strings.ToLower(l.Neigh)
			}
		}
		if l.GatewayProbe != "" {
			line += ", gateway probe " + string(l.GatewayProbe)
			if l.GatewayRTTms > 0 {
				line += fmt.Sprintf(" %.1f ms", l.GatewayRTTms)
			}
		}
		if l.DNS != "" {
			line += ", DNS " + string(l.DNS)
		}
		p("- Local network: %s\n", esc(line))
	}
	if c := s.Control; c != nil {
		var tcp []string
		for _, o := range c.TCP {
			tcp = append(tcp, outcome(o))
		}
		p("- Control hosts: TCP %s, TLS %s\n", strings.Join(tcp, " "), outcome(c.TLS))
	}
	if sv := s.Server; sv != nil {
		via := "direct"
		if sv.Via >= 0 {
			via = fmt.Sprintf("through hop %d", sv.Via)
		}
		if sv.UDP {
			p("- Server (%s): reached over UDP, not checked over TCP\n", via)
		} else {
			p("- Server (%s): TCP %s, TLS with its SNI %s, TLS with a benign SNI %s\n", via, outcome(sv.TCP), outcome(sv.TLSReal), outcome(sv.TLSBenign))
		}
	}
	if len(s.Signals) > 0 {
		keys := make([]string, 0, len(s.Signals))
		for k := range s.Signals {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var parts []string
		for _, k := range keys {
			parts = append(parts, fmt.Sprintf("%s ×%d", k, s.Signals[k]))
		}
		p("- Core log signals: %s\n", strings.Join(parts, ", "))
	}
	if s.UnitExits > 0 {
		p("- Core exits: %d", s.UnitExits)
		if s.UnitErr != "" {
			p(" (last: `%s`)", s.UnitErr)
		}
		p("\n")
	}
	p("\n")
	probes := func(title string, ps []diag.ProbeSnapshot, prefix bool) {
		if len(ps) == 0 {
			return
		}
		p("%s\n\n| %s | Result | Stage | Outcome | Connect | TLS | TTFB | Body |\n|---|---|---|---|---:|---:|---:|---:|\n", title, map[bool]string{true: "Hops", false: "Time (UTC)"}[prefix])
		for i, pr := range ps {
			first := stamp(pr.At)
			if prefix {
				first = "0"
				if i > 0 {
					first = fmt.Sprintf("0-%d", i)
				}
			}
			res := "fail"
			if pr.OK {
				res = "ok"
			}
			p("| %s | %s | %s | %s | %s | %s | %s | %s |\n", first, res, pr.Stage, outcome(pr.Outcome), msText(pr.ConnectMs), msText(pr.TLSms), msText(pr.TTFBms), control.BytesHuman(pr.Body))
		}
		p("\n")
	}
	probes("**Prefix probes** (each through the hops before the blamed one)", s.Prefix, true)
	probes("**Exit probes** (through the whole chain)", s.Exit, false)
	if len(s.Flows) > 0 {
		p("**The route's user flows**\n\n| Ended (UTC) | State | Up | Down | Duration | Idle | Unanswered |\n|---|---|---:|---:|---:|---:|---:|\n")
		for _, f := range s.Flows {
			state := "closed"
			switch {
			case f.Open:
				state = "open"
			case f.Failed:
				state = "failed to open"
				if f.SOCKSCode != 0 {
					state += fmt.Sprintf(" (SOCKS %d)", f.SOCKSCode)
				}
			}
			p("| %s | %s | %s | %s | %s | %s | %s |\n", stamp(f.End), state, control.BytesHuman(f.Up), control.BytesHuman(f.Down),
				dur(f.DurMs/1000), dur(f.IdleMs/1000), control.BytesHuman(f.Unanswered))
		}
		p("\n")
	}
}

func writeSamples(b *bufio.Writer, f Fault) {
	p := func(format string, a ...any) { fmt.Fprintf(b, format, a...) }
	host := f.Chain == ""
	p("**Samples around it** (one row per bucket; ▲ the fault, △ its end)\n\n")
	var spark [4][]float64
	for _, s := range f.Samples {
		if host {
			spark[0] = append(spark[0], s.GatewayRTTms)
			q := 0.0
			if s.WifiQuality != nil {
				q = float64(*s.WifiQuality)
			}
			spark[1] = append(spark[1], q)
			continue
		}
		share := 0.0
		if n := s.ProbeOK + s.ProbeFail; n > 0 {
			share = float64(s.ProbeOK) / float64(n)
		}
		spark[0] = append(spark[0], share)
		spark[1] = append(spark[1], s.TTFBms)
		spark[2] = append(spark[2], float64(s.Up+s.Down))
		spark[3] = append(spark[3], float64(s.Dead))
	}
	names := []string{"probes ok", "ttfb", "traffic", "dead flows"}
	if host {
		names = []string{"gateway rtt", "wifi"}
	}
	p("```\n")
	for i, n := range names {
		p("%-11s %s\n", n, Spark(spark[i]))
	}
	marks := make([]rune, len(f.Samples))
	for i, s := range f.Samples {
		marks[i] = ' '
		next := s.Time.Add(time.Minute)
		if i+1 < len(f.Samples) {
			next = f.Samples[i+1].Time
		}
		if f.End != nil && !f.End.Before(s.Time) && f.End.Before(next) {
			marks[i] = '△'
		}
		if !f.Start.Before(s.Time) && f.Start.Before(next) {
			marks[i] = '▲'
		}
	}
	p("%-11s %s\n```\n\n", "", strings.TrimRight(string(marks), " "))
	if host {
		p("| Time (UTC) | | Gateway RTT | Wi-Fi |\n|---|---|---:|---:|\n")
	} else {
		p("| Time (UTC) | | Probes ok/fail | TTFB | Up | Down | Flows ok/dead |\n|---|---|---:|---:|---:|---:|---:|\n")
	}
	for i, s := range f.Samples {
		m := string(marks[i])
		if host {
			q := "-"
			if s.WifiQuality != nil {
				q = fmt.Sprintf("%d%%", *s.WifiQuality)
			}
			p("| %s | %s | %s | %s |\n", stamp(s.Time), m, msText(s.GatewayRTTms), q)
			continue
		}
		p("| %s | %s | %d/%d | %s | %s | %s | %d/%d |\n", stamp(s.Time), m, s.ProbeOK, s.ProbeFail, msText(s.TTFBms),
			control.BytesHuman(s.Up), control.BytesHuman(s.Down), s.OK, s.Dead)
	}
	p("\n")
}

func outcomeText(f Fault) string {
	o := f.Outcome
	switch o.Kind {
	case "cleared":
		t := "cleared after " + dur(f.DurationSeconds)
		if o.Reason != "" {
			t += " (" + o.Reason + ")"
		}
		return t
	case "recovered":
		t := "held " + dur(f.DurationSeconds) + ", the local network recovered"
		if o.Reason != "" {
			t += " (" + o.Reason + ")"
		}
		return t
	case "replaced":
		return fmt.Sprintf("replaced after %s by a new diagnosis: %s", dur(f.DurationSeconds), o.By)
	case "open":
		return "still open at export (" + dur(f.DurationSeconds) + " so far)"
	}
	return "no end recorded (the daemon restarted, or the span stops first)"
}

// Describe is an event's facts in one line.
func Describe(e Event) string {
	a := e.Attrs
	var parts []string
	switch e.What {
	case "failover", "select", "restart":
		from, to := orNone(a["from"]), orNone(a["to"])
		parts = append(parts, from+" → "+to)
		if a["cause"] != "" {
			parts = append(parts, "cause "+a["cause"])
		}
		if a["exhausted"] == "true" {
			parts = append(parts, "pool exhausted, refreshing")
		}
	case "unit-exit":
		parts = append(parts, fmt.Sprintf("core %s, exit %s", a["core"], a["exits"]))
		if a["err"] != "" {
			parts = append(parts, a["err"])
		}
		if a["backoff"] != "" {
			parts = append(parts, "restart in "+a["backoff"])
		}
	case "refresh":
		parts = append(parts, a["links"]+" links")
		if a["err"] != "" {
			parts = append(parts, a["err"])
		}
	case "start":
		parts = append(parts, "kudzu "+orNone(a["version"]))
	case "clear", "recover":
		if len(e.Detail) > 0 {
			parts = append(parts, "by "+e.Detail[0])
		}
	default:
		if e.Confidence != "" {
			parts = append(parts, e.Confidence+" confidence")
		}
		if len(e.Detail) > 0 {
			parts = append(parts, e.Detail[0])
			if len(e.Detail) > 1 {
				parts = append(parts, fmt.Sprintf("+%d more", len(e.Detail)-1))
			}
		}
	}
	if t := a["trigger"]; t != "" {
		parts = append(parts, "trigger "+t)
	}
	return strings.Join(parts, "; ")
}

func where(chain string, hop int, pool string) string {
	switch {
	case chain != "":
		return fmt.Sprintf("%s hop %d", chain, hop)
	case pool != "":
		return "pool " + pool
	}
	return "host"
}

func orNone(s string) string {
	if s == "" {
		return "(none)"
	}
	return s
}

func outcome(o diag.Outcome) string {
	if o == diag.NotRun {
		return "not run"
	}
	return string(o)
}

// esc keeps a table cell in its column.
func esc(s string) string {
	return strings.NewReplacer("|", `\|`, "\n", " ").Replace(s)
}

func stamp(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05") }

func msText(v float64) string {
	if v == 0 {
		return "-"
	}
	if v < 10 {
		return fmt.Sprintf("%.1f ms", v)
	}
	return fmt.Sprintf("%.0f ms", v)
}

// dur renders seconds as 3m, 1h2m, 45s, 0.8s.
func dur(s float64) string {
	if s < 10 {
		return strings.TrimSuffix(fmt.Sprintf("%.1f", s), ".0") + "s"
	}
	d := time.Duration(s * float64(time.Second)).Round(time.Second)
	out := d.String()
	if strings.HasSuffix(out, "m0s") {
		out = strings.TrimSuffix(out, "0s")
	}
	if strings.HasSuffix(out, "h0m") {
		out = strings.TrimSuffix(out, "0m")
	}
	return out
}

func durOr(s float64) string {
	if s == 0 {
		return "-"
	}
	return dur(s)
}

var sparks = []rune("▁▂▃▄▅▆▇█")

// Spark is a text sparkline of vs scaled to their maximum.
func Spark(vs []float64) string {
	peak := 0.0
	for _, v := range vs {
		peak = max(peak, v)
	}
	out := make([]rune, len(vs))
	for i, v := range vs {
		j := 0
		if peak > 0 {
			j = int(v / peak * float64(len(sparks)-1))
		}
		out[i] = sparks[j]
	}
	return string(out)
}
