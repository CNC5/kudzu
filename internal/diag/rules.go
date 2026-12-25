package diag

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"kudzu/internal/router"
)

// Volume cut-off: a middlebox that cannot classify a flow lets a budget of
// a few kilobytes (about 25 packets either way) through, then silently
// drops everything. Flows that froze like that carried between cutoffMin
// and cutoffMax bytes both ways and had gone quiet for cutoffIdle (closed
// since, or still open), and none carried more: a flow past cutoffMax
// within cutoffRecent says the path is not capped.
const (
	cutoffMin    = 4 << 10
	cutoffMax    = 64 << 10
	cutoffIdle   = 2 * time.Second
	cutoffFlows  = 3
	cutoffRecent = 2 * time.Minute
	// cutoffBand is how far apart (max/min) the frozen flows' sizes may
	// be: a cut-off is a fixed budget.
	cutoffBand = 1.5
	// A multiplexed tunnel freezes all at once: freezeFlows flows going
	// quiet within freezeWindow, while one opened after got data (the
	// fresh budget of the tunnel's new connection).
	freezeFlows  = 3
	freezeWindow = time.Second
	// probeCutoffs probes whose body froze short of cutoffMax.
	probeCutoffs = 2
	// silentFlows sent but got nothing back make a pattern.
	silentFlows = 3
)

// Analyze turns evidence into a diagnosis: the first rule that matches,
// from the host's own network outwards.
func Analyze(ev Evidence) Diagnosis {
	cause, hop, conf := decide(ev)
	d := Diagnosis{At: time.Now(), Cause: cause, Hop: hop, Confidence: conf, Evidence: describe(ev)}
	if ev.Server != nil {
		d.Addr = ev.Server.Addr
	}
	return d
}

func decide(ev Evidence) (Cause, int, Confidence) {
	const host = -1
	l := ev.Local
	if l != nil && l.Checked {
		if l.NoRoute {
			return NoRoute, host, High
		}
		if linkDown(l) {
			return LinkDown, host, High
		}
		if l.Gateway != "" {
			neighDead := l.Neigh == "FAILED" || l.Neigh == "INCOMPLETE"
			probeDead := l.GatewayProbe == Timeout || l.GatewayProbe == Unreachable
			switch {
			case probeDead && (neighDead || l.Neigh == ""):
				return GatewayUnreachable, host, High
			case probeDead:
				return GatewayUnreachable, host, Medium
			case neighDead && l.GatewayProbe == NotRun:
				return GatewayUnreachable, host, Medium
			}
		}
	}
	c := ev.Control
	controlUp := c != nil && (anyAnswered(c.TCP) || c.TLS.Answered())
	if c != nil && (len(c.TCP) > 0 || c.TLS != NotRun) && !controlUp {
		conf := Medium
		if l != nil && l.GatewayProbe.Answered() {
			conf = High
		}
		return UpstreamDown, host, conf
	}
	if l != nil && (l.DNS == DNS || l.DNS == Timeout) {
		conf := Medium
		if controlUp {
			conf = High
		}
		return LocalDNS, host, conf
	}

	hop := ev.Hop
	if ev.Signals["auth"] > 0 {
		return AuthRejected, hop, High
	}
	if ev.UnitExits >= 3 || ev.Trigger == "unit-exits" {
		return CoreCrash, hop, High
	}

	s := ev.Server
	reachable := false
	if s != nil && !s.UDP {
		switch s.TCP {
		case Refused:
			return ServerRefused, hop, High
		case Timeout, Unreachable:
			conf := Medium
			if controlUp || s.Via >= 0 {
				conf = High
			}
			return ServerUnreachable, hop, conf
		case EOF, Reset, SOCKS:
			return ServerUnreachable, hop, Low
		case OK:
			if s.Via >= 0 {
				// Through a hop, the ingress accepts before its server
				// dials: only an answer to the TLS handshake proves the
				// server is there, and silence may be either.
				switch {
				case s.TLSReal.Answered():
					reachable = true
				case s.TLSReal.Blocked() && s.TLSBenign.Answered():
					return DPISNIFilter, hop, Medium
				case s.TLSReal.Blocked():
					return ServerUnreachable, hop, Low
				}
				break
			}
			switch {
			case s.TLSReal.Blocked() && s.TLSBenign.Answered():
				return DPISNIFilter, hop, High
			case s.TLSReal.Blocked() && s.TLSBenign.Blocked() && c != nil && c.TLS.Answered():
				return DPITLSBlock, hop, Medium
			case s.TLSReal.Blocked():
				return DPITLSBlock, hop, Low
			}
			reachable = true
		}
	}

	if VolumeCutoff(ev.Flows, allProbes(ev)) || len(probeCutoff(allProbes(ev))) >= probeCutoffs {
		return DPIVolumeCutoff, hop, Medium
	}
	if exitEgress(ev) {
		return ExitEgress, ev.Hops - 1, Medium
	}
	silent := silentCount(ev.Flows)
	cut := silent >= silentFlows || ev.Signals["reset"] > 0 || ev.Trigger == "rst" || ev.Trigger == "dead-flows"
	if reachable && cut {
		return DPIProtocol, hop, Medium
	}
	if reachable && probesCutInside(ev.Exit) {
		return DPIProtocol, hop, Low
	}

	// Only the core's own words left.
	switch {
	case ev.Signals["refused"] > 0:
		return ServerRefused, hop, Medium
	case ev.Signals["timeout"] > 0, ev.Signals["unreachable"] > 0:
		return ServerUnreachable, hop, Low
	case ev.Signals["tls"] > 0:
		return DPITLSBlock, hop, Low
	case ev.Signals["dns"] > 0:
		return LocalDNS, host, Low
	case ev.Signals["reset"] > 0 && silent >= silentFlows:
		return DPIProtocol, hop, Low
	}
	return Unknown, hop, Low
}

// linkDown is an interface that cannot carry traffic: administratively or
// operationally down, no carrier, or a Wi-Fi interface waiting to associate
// (dormant).
func linkDown(l *LocalEvidence) bool {
	switch l.Oper {
	case "down", "dormant", "lowerlayerdown", "notpresent":
		return true
	}
	return l.Carrier != nil && !*l.Carrier
}

func anyAnswered(os []Outcome) bool {
	for _, o := range os {
		if o.Answered() {
			return true
		}
	}
	return false
}

// frozenFlows are the sizes (both ways) of the flows that went quiet after
// a small exchange, when at least cutoffFlows of them carried about the
// same amount (a cut-off budget) and no recent flow carried more than
// cutoffMax. A download that froze waits without sending, so quiet is
// enough: idle keep-alive flows of a similar size are told apart by the
// larger flows beside them.
func frozenFlows(fl []router.Flow) []int64 {
	var newest time.Time
	for _, f := range fl {
		if f.End.After(newest) {
			newest = f.End
		}
	}
	var downs []int64
	for _, f := range fl {
		n := f.Up + f.Down
		if !f.Failed && n > cutoffMax && newest.Sub(lastByte(f)) < cutoffRecent {
			return nil
		}
		if !f.Failed && f.Idle >= cutoffIdle && n >= cutoffMin && n <= cutoffMax {
			downs = append(downs, n)
		}
	}
	sort.Slice(downs, func(i, j int) bool { return downs[i] < downs[j] })
	// The widest run within the band.
	best := []int64(nil)
	for i := range downs {
		j := i
		for j+1 < len(downs) && float64(downs[j+1]) <= float64(downs[i])*cutoffBand {
			j++
		}
		if j-i+1 > len(best) {
			best = downs[i : j+1]
		}
	}
	return best
}

// deepRead is the largest body past cutoffMax a probe read within
// cutoffRecent of the newest flow (0: none): a fresh connection that carried
// that much says the path is not capped, like a large flow does.
func deepRead(fl []router.Flow, ps []ProbeResult) int64 {
	var newest time.Time
	for _, f := range fl {
		if f.End.After(newest) {
			newest = f.End
		}
	}
	var n int64
	for _, p := range ps {
		if p.OK && p.Body > cutoffMax && newest.Sub(p.At) < cutoffRecent {
			n = max(n, p.Body)
		}
	}
	return n
}

// flowsFroze reports whether flows froze the way a volume cut-off freezes
// them, whatever the probes say.
func flowsFroze(flows []router.Flow) bool {
	return len(frozenFlows(flows)) >= cutoffFlows || !tunnelFreeze(flows).IsZero()
}

// VolumeCutoff reports whether flows froze the way a volume cut-off freezes
// them: many at one small size, or a whole tunnel at once while its next
// connection worked; unless one of probes read past cutoffMax since.
func VolumeCutoff(flows []router.Flow, probes []ProbeResult) bool {
	return flowsFroze(flows) && deepRead(flows, probes) == 0
}

// frozen is a flow that stopped while it had sent something unanswered.
func frozen(f router.Flow) bool {
	return !f.Failed && f.Unanswered > 0 && f.Idle >= cutoffIdle
}

// lastByte is when a flow last carried a byte.
func lastByte(f router.Flow) time.Time { return f.End.Add(-f.Idle) }

// tunnelFreeze is when at least freezeFlows flows that had been answered
// froze within freezeWindow of each other, while a flow opened after that
// got data back: one tunnel connection cut, the next one working. Zero when
// there is no such moment (a server that died freezes everything too, but
// nothing works after it).
func tunnelFreeze(fl []router.Flow) time.Time {
	var at []time.Time
	for _, f := range fl {
		if frozen(f) && f.Down > 0 {
			at = append(at, lastByte(f))
		}
	}
	sort.Slice(at, func(i, j int) bool { return at[i].Before(at[j]) })
	for i := 0; i+freezeFlows <= len(at); i++ {
		t := at[i+freezeFlows-1]
		if t.Sub(at[i]) > freezeWindow {
			continue
		}
		for _, f := range fl {
			if !f.Failed && f.Down > 0 && f.End.Add(-f.Dur).After(t) {
				return t
			}
		}
	}
	return time.Time{}
}

// probeCutoff are the body sizes of the probes whose body froze short of
// cutoffMax.
func probeCutoff(ps []ProbeResult) []int64 {
	var out []int64
	for _, p := range ps {
		if !p.OK && p.Stage == StageBody && p.Body > 0 && p.Body <= cutoffMax && p.Outcome.Blocked() {
			out = append(out, p.Body)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// allProbes is the prefix and exit probes together.
func allProbes(ev Evidence) []ProbeResult {
	return append(append([]ProbeResult(nil), ev.Prefix...), ev.Exit...)
}

// silentCount is the recent flows that sent and never got a byte back.
func silentCount(fl []router.Flow) int {
	n := 0
	for _, f := range fl {
		if !f.Failed && f.Up > 0 && f.Down == 0 {
			n++
		}
	}
	return n
}

// exitEgress: probes leave the exit's core but its server reports the
// destinations unreachable (SOCKS 3, 4, 5) or unresolvable, for at least two
// destinations, while every shorter prefix works.
func exitEgress(ev Evidence) bool {
	for _, p := range ev.Prefix {
		if !p.OK {
			return false
		}
	}
	dests := map[string]bool{}
	for _, p := range ev.Exit {
		if !p.OK && (p.SOCKSCode >= 3 && p.SOCKSCode <= 5) {
			dests[p.Dest] = true
		}
	}
	return len(dests) >= 2
}

// probesCutInside: probes get through the hops' SOCKS handshakes but die in
// the TLS handshake or the response, through a server that answers directly.
func probesCutInside(ps []ProbeResult) bool {
	n := 0
	for _, p := range ps {
		if !p.OK && (p.Stage == StageTLS || p.Stage == StageHTTP) && p.Outcome.Blocked() {
			n++
		}
	}
	return n >= 2
}

// describe puts the evidence in words, without any address past the
// gateway (Diagnosis.Addr carries the server's).
func describe(ev Evidence) []string {
	var out []string
	add := func(f string, a ...any) { out = append(out, fmt.Sprintf(f, a...)) }
	if ev.Trigger != "" {
		add("trigger: %s", ev.Trigger)
	}
	if l := ev.Local; l != nil && l.Checked {
		switch {
		case l.NoRoute:
			add("no route towards the server")
		default:
			kind := ""
			if l.Wireless {
				kind = " (wifi)"
			}
			line := fmt.Sprintf("interface %s%s %s", l.Iface, kind, orUnknown(l.Oper))
			if l.Carrier != nil && !*l.Carrier {
				line += ", no carrier"
			}
			if l.Quality >= 0 && l.Wireless {
				line += fmt.Sprintf(", quality %d%%", l.Quality)
			}
			out = append(out, line)
		}
		if l.Gateway != "" {
			line := fmt.Sprintf("gateway %s: neighbour %s", l.Gateway, orUnknown(l.Neigh))
			switch {
			case l.GatewayProbe.Answered():
				line += fmt.Sprintf(", answers in %s", l.GatewayRTT.Round(time.Millisecond))
			case l.GatewayProbe != NotRun:
				line += ", no answer (" + string(l.GatewayProbe) + ")"
			}
			out = append(out, line)
		}
		if l.DNS != NotRun {
			add("local DNS for the server: %s", l.DNS)
		}
	}
	if c := ev.Control; c != nil {
		n := 0
		for _, o := range c.TCP {
			if o.Answered() {
				n++
			}
		}
		line := fmt.Sprintf("control hosts: %d of %d answer", n, len(c.TCP))
		if c.TLS != NotRun {
			line += ", TLS " + string(c.TLS)
		}
		out = append(out, line)
	}
	if s := ev.Server; s != nil {
		via := "direct"
		if s.Via >= 0 {
			via = fmt.Sprintf("through hop %d", s.Via)
		}
		if s.UDP {
			add("server (%s): reached over UDP, not checked", via)
		} else {
			line := fmt.Sprintf("server (%s): TCP %s", via, s.TCP)
			if s.TLSReal != NotRun {
				line += ", TLS with its SNI " + string(s.TLSReal)
			}
			if s.TLSBenign != NotRun {
				line += ", TLS with an unrelated SNI " + string(s.TLSBenign)
			}
			out = append(out, line)
		}
	}
	for k, p := range ev.Prefix {
		if p.OK {
			add("probe through hops 0-%d: ok", k)
		} else {
			add("probe through hops 0-%d: failed at %s (%s)", k, p.Stage, p.Outcome)
		}
	}
	if pc := probeCutoff(allProbes(ev)); len(pc) > 0 {
		add("probes froze in the body after %d-%d KB", pc[0]>>10, pc[len(pc)-1]>>10)
	}
	if len(ev.Exit) > 0 {
		failed := 0
		var how []string
		for _, p := range ev.Exit {
			if !p.OK {
				failed++
				how = append(how, string(p.Stage)+"/"+string(p.Outcome))
			}
		}
		if failed > 0 {
			add("last probes: %d of %d failed (%s)", failed, len(ev.Exit), strings.Join(uniq(how), ", "))
		} else {
			add("last probes: %d ok", len(ev.Exit))
		}
	}
	if len(ev.Flows) > 0 {
		open := 0
		for _, f := range ev.Flows {
			if f.Open {
				open++
			}
		}
		line := fmt.Sprintf("recent flows: %d ended, %d still open, %d got nothing back", len(ev.Flows)-open, open, silentCount(ev.Flows))
		if fr := frozenFlows(ev.Flows); len(fr) >= cutoffFlows {
			line += fmt.Sprintf(", %d froze after %d-%d KB (both ways)", len(fr), fr[0]>>10, fr[len(fr)-1]>>10)
		}
		if t := tunnelFreeze(ev.Flows); !t.IsZero() {
			line += fmt.Sprintf(", flows froze together at %s and later ones got data", t.Format(time.TimeOnly))
		}
		if n := deepRead(ev.Flows, allProbes(ev)); n > 0 && flowsFroze(ev.Flows) {
			line += fmt.Sprintf(", but a probe read %d KB since (not capped)", n>>10)
		}
		out = append(out, line)
	}
	if len(ev.Signals) > 0 {
		var parts []string
		for _, k := range sortedKeys(ev.Signals) {
			parts = append(parts, fmt.Sprintf("%s x%d", k, ev.Signals[k]))
		}
		add("core log: %s", strings.Join(parts, ", "))
	}
	if ev.UnitExits > 0 {
		line := fmt.Sprintf("core exited %d times lately", ev.UnitExits)
		if ev.UnitErr != "" {
			line += " (" + ev.UnitErr + ")"
		}
		out = append(out, line)
	}
	return out
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

func uniq(ss []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range ss {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func sortedKeys(m map[string]int) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}
