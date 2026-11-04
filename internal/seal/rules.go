package seal

import (
	"strconv"
	"strings"
)

// ruleArgs builds `ip -4 rule <verb> iif <bridge> <action...> priority <prio>`.
// action is "prohibit" or "lookup <table>".
func ruleArgs(verb string, prio int, bridge, action string) []string {
	args := []string{"-4", "rule", verb, "iif", bridge}
	args = append(args, strings.Fields(action)...)
	return append(args, "priority", strconv.Itoa(prio))
}

// countRules counts rules in `ip -4 rule show` output that sit at priority prio,
// match `iif <bridge>` and carry the given action. A rule whose bridge does not
// exist yet prints `iif <bridge> [detached]`, which still matches.
func countRules(out string, prio int, bridge, action string) int {
	want := strings.Fields(action)
	n := 0
	for _, line := range strings.Split(out, "\n") {
		colon := strings.Index(line, ":")
		if colon < 0 {
			continue
		}
		p, err := strconv.Atoi(strings.TrimSpace(line[:colon]))
		if err != nil || p != prio {
			continue
		}
		fields := strings.Fields(line[colon+1:])
		if containsSeq(fields, []string{"iif", bridge}) && containsSeq(fields, want) {
			n++
		}
	}
	return n
}

// routeVia reports whether `ip route show table N default` output has a default
// route out of dev.
func routeVia(out, dev string) bool {
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 && fields[0] == "default" && containsSeq(fields, []string{"dev", dev}) {
			return true
		}
	}
	return false
}

func containsSeq(fields, seq []string) bool {
	if len(seq) == 0 {
		return false
	}
	for i := 0; i+len(seq) <= len(fields); i++ {
		match := true
		for j, s := range seq {
			if fields[i+j] != s {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

// dockerRules are the DOCKER-USER accepts that let Docker's FORWARD DROP policy
// pass the bridge <-> tunnel traffic that the nft table already vetted.
func dockerRules(s Spec) [][]string {
	return [][]string{
		{"-i", s.Bridge, "-o", s.Tun, "-j", "ACCEPT"},
		{"-i", s.Tun, "-o", s.Bridge, "-j", "ACCEPT"},
	}
}
