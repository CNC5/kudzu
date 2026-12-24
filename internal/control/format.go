package control

import (
	"fmt"
	"strings"
	"time"
)

// BytesHuman renders n in binary units.
func BytesHuman(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

// OrOff renders an empty setting as "off".
func OrOff(v string) string {
	if v == "" {
		return "off"
	}
	return v
}

// BridgeLine renders a bridge listener and its lease count.
func BridgeLine(b BridgeStatus) string {
	state := "sealed, tunnel down (no connectivity)"
	if b.Attached {
		state = "sealed into " + OrOff(b.Tun)
	}
	return fmt.Sprintf("%s %s (%d dhcp leases)", b.Device, state, len(b.Leases))
}

// ProbeLine renders a chain's liveness probe state.
func ProbeLine(enabled bool, p ProbeStatus) string {
	if !enabled {
		return "disabled"
	}
	if p.Time.IsZero() {
		return "pending"
	}
	age := fmt.Sprintf(" (%s ago)", time.Since(p.Time).Round(time.Second))
	if p.OK {
		return fmt.Sprintf("ok via %s%s", p.Dest, age)
	}
	how := ""
	if p.Stage != "" {
		how = fmt.Sprintf(" at %s (%s)", p.Stage, p.Outcome)
	}
	return fmt.Sprintf("failing %d via %s%s%s", p.FailStreak, p.Dest, how, age)
}

// ListenerLine renders one listener: its address, route and bytes.
func ListenerLine(l ListenerStatus) string {
	if !l.Running {
		return fmt.Sprintf("%s %s -> %s (not running)", l.Type, l.Addr, l.Route)
	}
	return fmt.Sprintf("%s %s -> %s, %s up / %s down", l.Type, l.Addr, l.Route, BytesHuman(l.Bytes.Up), BytesHuman(l.Bytes.Down))
}

// HopLine renders one hop: its link, position in the pool, core and bytes.
func HopLine(h HopStatus) string {
	if !h.Up {
		return fmt.Sprintf("down (pool %s, %d links)", h.Pool, h.Size)
	}
	return fmt.Sprintf("%s (%d of %d in %s) via %s, %s up / %s down", OrOff(h.Link), h.Index+1, h.Size, h.Pool, h.Core, BytesHuman(h.Bytes.Up), BytesHuman(h.Bytes.Down))
}

// FaultLine renders a diagnosis: its cause, where, how sure and how long
// ago.
func FaultLine(f *Fault) string {
	where := fmt.Sprintf("hop %d", f.Hop)
	if f.Hop < 0 {
		where = "this host"
	}
	line := fmt.Sprintf("%s at %s (%s confidence): %s", f.Cause, where, f.Confidence, f.Summary)
	if !f.Time.IsZero() {
		line += fmt.Sprintf(" (%s ago)", time.Since(f.Time).Round(time.Second))
	}
	return line
}

// LocalLine renders the host's own network.
func LocalLine(l *LocalHealth) string {
	if l == nil || !l.Checked {
		return "unknown"
	}
	if l.NoRoute {
		return "no route towards the servers"
	}
	line := l.Iface
	if l.Wireless {
		line += " (wifi"
		if l.Quality >= 0 {
			line += fmt.Sprintf(" %d%%", l.Quality)
		}
		line += ")"
	}
	if l.Oper != "" {
		line += " " + l.Oper
	}
	if l.Gateway != "" {
		line += ", gateway " + l.Gateway
		if l.Neigh != "" {
			line += " " + strings.ToLower(l.Neigh)
		}
		if l.GatewayRTT > 0 {
			line += fmt.Sprintf(" %s", l.GatewayRTT.Round(100*time.Microsecond))
		}
	}
	return line
}

// HoldLine renders a failover hold, or "" when there is none.
func HoldLine(l *LocalHealth) string {
	if l == nil || !l.Held || l.Hold == nil {
		return ""
	}
	return fmt.Sprintf("failover held since %s: %s (%s)", l.Hold.Time.Format(time.TimeOnly), l.Hold.Cause, l.Hold.Summary)
}

// VisibilityLine renders the network visibility profile.
func VisibilityLine(v string) string {
	if v == "" {
		return "not chosen (diagnosis sends nothing); choose with `kudzu diag profile`"
	}
	return v
}
