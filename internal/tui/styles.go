package tui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

var (
	titleStyle     = lipgloss.NewStyle().Bold(true)
	dimStyle       = lipgloss.NewStyle().Faint(true)
	hintStyle      = lipgloss.NewStyle().Faint(true)
	okStyle        = lipgloss.NewStyle().Foreground(lipgloss.Color("42"))
	warnStyle      = lipgloss.NewStyle().Foreground(lipgloss.Color("214"))
	errStyle       = lipgloss.NewStyle().Foreground(lipgloss.Color("203"))
	accentStyle    = lipgloss.NewStyle().Foreground(lipgloss.Color("39"))
	selStyle       = lipgloss.NewStyle().Reverse(true)
	tabStyle       = lipgloss.NewStyle().Faint(true)
	activeTabStyle = lipgloss.NewStyle().Bold(true).Reverse(true)
	addStyle       = lipgloss.NewStyle().Foreground(lipgloss.Color("42"))
	delStyle       = lipgloss.NewStyle().Foreground(lipgloss.Color("203"))
	boxStyle       = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).Padding(0, 1)
)

// truncate cuts s (which may carry styles) to w cells.
func truncate(s string, w int) string {
	if w <= 0 {
		return ""
	}
	return ansi.Truncate(s, w, "…")
}

// fit cuts body to w columns and pads or cuts it to exactly h lines, so the
// footer stays put.
func fit(body string, w, h int) string {
	lines := strings.Split(strings.TrimRight(body, "\n"), "\n")
	if len(lines) > h {
		lines = lines[:h]
	}
	for i, l := range lines {
		lines[i] = truncate(l, w)
	}
	for len(lines) < h {
		lines = append(lines, "")
	}
	return strings.Join(lines, "\n")
}

// pad fills s (unstyled) to w cells, or cuts it.
func pad(s string, w int) string {
	s = truncate(s, w)
	return s + strings.Repeat(" ", max(w-ansi.StringWidth(s), 0))
}

// rateHuman renders bytes per second.
func rateHuman(r float64) string {
	const unit = 1024.0
	if r < unit {
		return fmt.Sprintf("%.0f B/s", r)
	}
	exp := 0
	for r >= unit && exp < 5 {
		r /= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB/s", r, "KMGTP"[exp-1])
}

var sparks = []rune("▁▂▃▄▅▆▇█")

// sparkline renders the last w values of h scaled to their maximum.
func sparkline(h []float64, w int) string {
	if len(h) > w {
		h = h[len(h)-w:]
	}
	peak := 0.0
	for _, v := range h {
		peak = max(peak, v)
	}
	var b strings.Builder
	b.WriteString(strings.Repeat(" ", w-len(h)))
	for _, v := range h {
		i := 0
		if peak > 0 {
			i = int(v / peak * float64(len(sparks)-1))
		}
		b.WriteRune(sparks[i])
	}
	return b.String()
}
