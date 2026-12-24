package diag

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"kudzu/internal/router"
)

// Volume cut-off: a middlebox that cannot classify a flow lets a few
// kilobytes through, then drops everything. Flows that froze like that got
// between cutoffMin and cutoffMax bytes back, were still sending, and went
// quiet for cutoffIdle before closing.
const (
	cutoffMin   = 4 << 10
	cutoffMax   = 64 << 10
	cutoffIdle  = 2 * time.Second
	cutoffFlows = 3
	// cutoffBand is how far apart (max/min) the frozen flows' downlinks
	// may be: a cut-off is a fixed budget.
	cutoffBand = 1.5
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

	if frozen := frozenFlows(ev.Flows); len(frozen) >= cutoffFlows {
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

// frozenFlows are the recent flows that froze after a small answer, when at
// least cutoffFlows of them got about the same amount: a cut-off budget.
func frozenFlows(fl []router.Flow) []int64 {
	var downs []int64
	for _, f := range fl {
		if !f.Failed && f.Down >= cutoffMin && f.Down <= cutoffMax && f.Unanswered > 0 && f.Idle >= cutoffIdle {
			downs = append(downs, f.Down)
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
		line := fmt.Sprintf("recent flows: %d ended, %d got nothing back", len(ev.Flows), silentCount(ev.Flows))
		if fr := frozenFlows(ev.Flows); len(fr) >= cutoffFlows {
			line += fmt.Sprintf(", %d froze after %d-%d KB", len(fr), fr[0]>>10, fr[len(fr)-1]>>10)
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
