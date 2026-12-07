package control

import (
	"fmt"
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

// BridgeLine renders the bridge listener and its lease count.
func BridgeLine(s *Status) string {
	if s.Bridge == "" {
		return "off"
	}
	state := "sealed, tunnel down (no connectivity)"
	if s.BridgeAttached {
		state = "sealed into " + OrOff(s.ListenTUN)
	}
	return fmt.Sprintf("%s %s (%d dhcp leases)", s.Bridge, state, len(s.DHCPLeases))
}

// ProbeLine renders the active liveness probe state.
func ProbeLine(s *Status) string {
	if !s.ProbeEnabled {
		return "disabled"
	}
	if s.LastProbeTime.IsZero() {
		return "pending"
	}
	age := fmt.Sprintf(" (%s ago)", time.Since(s.LastProbeTime).Round(time.Second))
	if s.LastProbeOK {
		return fmt.Sprintf("ok via %s%s", s.LastProbeDest, age)
	}
	return fmt.Sprintf("failing %d via %s%s", s.ProbeFailStreak, s.LastProbeDest, age)
}

// HopLine renders one hop: its link, position in the pool, core and bytes.
func HopLine(h HopStatus) string {
	if !h.Up {
		return fmt.Sprintf("down (pool %s, %d links)", h.Pool, h.Size)
	}
	return fmt.Sprintf("%s (%d of %d in %s) via %s, %s up / %s down", OrOff(h.Link), h.Index+1, h.Size, h.Pool, h.Core, BytesHuman(h.Bytes.Up), BytesHuman(h.Bytes.Down))
}
