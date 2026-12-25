package tui

import (
	"fmt"
	"sort"
	"strings"

	tea "github.com/charmbracelet/bubbletea"

	"kudzu/internal/control"
)

// keepLogs is how many records the Logs tab holds.
const keepLogs = 5000

var levels = []string{"DEBUG", "INFO", "WARN", "ERROR"}

// logView is the Logs tab: the daemon's records, followed live, filtered by
// minimum level and a search text.
type logView struct {
	recs    []control.LogRecord
	lastSeq uint64
	level   int // index into levels: records below it are hidden
	follow  bool
	// off is the first shown row of the filtered records when not following.
	off    int
	filter filterBox
}

func newLogView() logView {
	return logView{follow: true, filter: newFilterBox()}
}

func (l *logView) add(recs []control.LogRecord) {
	for _, r := range recs {
		if r.Seq <= l.lastSeq {
			if r.Seq < l.lastSeq && len(l.recs) > 0 {
				// The daemon restarted: its sequence began again.
				l.recs = nil
			} else {
				continue
			}
		}
		l.recs = append(l.recs, r)
		l.lastSeq = r.Seq
	}
	if len(l.recs) > keepLogs {
		l.recs = l.recs[len(l.recs)-keepLogs:]
	}
}

func levelIndex(s string) int {
	for i, l := range levels {
		if strings.HasPrefix(s, l) {
			return i
		}
	}
	return 1
}

func (l *logView) shown() []control.LogRecord {
	var out []control.LogRecord
	for _, r := range l.recs {
		if levelIndex(r.Level) < l.level {
			continue
		}
		if !l.filter.match(formatRecord(r)) {
			continue
		}
		out = append(out, r)
	}
	return out
}

func (l *logView) key(k tea.KeyMsg, h int) tea.Cmd {
	if l.filter.active {
		return l.filter.key(k)
	}
	rows := max(h, 1)
	n := len(l.shown())
	if l.follow {
		l.off = max(n-rows, 0)
	}
	switch k.String() {
	case "/":
		return l.filter.start()
	case "esc":
		l.filter.clear()
	case "l":
		l.level = (l.level + 1) % len(levels)
	case "F", "f":
		l.follow = !l.follow
	case "up", "k":
		l.off--
		l.follow = false
	case "down", "j":
		l.off++
	case "pgup":
		l.off -= rows
		l.follow = false
	case "pgdown", " ":
		l.off += rows
	case "g", "home":
		l.off, l.follow = 0, false
	case "G", "end":
		l.follow = true
	}
	l.off = min(max(l.off, 0), max(n-rows, 0))
	// Scrolling down to the end resumes following.
	switch k.String() {
	case "down", "j", "pgdown", " ":
		l.follow = l.follow || l.off == max(n-rows, 0)
	}
	return nil
}

func (l *logView) bindings() []binding {
	if l.filter.active {
		return []binding{{"enter", "keep filter"}, {"esc", "cancel"}}
	}
	f := binding{"F", "follow"}
	if l.follow {
		f = binding{"F", "pause"}
	}
	return []binding{{"↑/↓", "scroll"}, f, {"l", "level ≥" + levels[l.level]}, {"/", "filter"}, {"esc", "clear filter"}}
}

func (l *logView) title() string {
	t := "logs(≥" + strings.ToLower(levels[l.level]) + ")[" + fmt.Sprint(len(l.shown())) + "]" + l.filter.label()
	if !l.follow {
		t += " paused"
	}
	return t
}

func (l *logView) view(w, h int) string {
	var b strings.Builder
	if l.filter.active {
		b.WriteString(" " + l.filter.in.View() + "\n")
		h--
	}
	rows := max(h, 1)
	recs := l.shown()
	if len(recs) == 0 {
		b.WriteString(dimStyle.Render("  no log records"))
		return b.String()
	}
	off := l.off
	if l.follow {
		off = max(len(recs)-rows, 0)
	}
	off = min(off, max(len(recs)-rows, 0))
	for _, r := range recs[off:min(off+rows, len(recs))] {
		b.WriteString(" " + renderRecord(r) + "\n")
	}
	return b.String()
}

// highlighted are the attrs that say where in the chain a record is from.
var highlighted = map[string]bool{"hop": true, "pool": true, "core": true, "link": true}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if highlighted[keys[i]] != highlighted[keys[j]] {
			return highlighted[keys[i]]
		}
		return keys[i] < keys[j]
	})
	return keys
}

func formatRecord(r control.LogRecord) string {
	parts := []string{r.Time.Format("15:04:05"), r.Level, r.Msg}
	for _, k := range sortedKeys(r.Attrs) {
		parts = append(parts, k+"="+r.Attrs[k])
	}
	return strings.Join(parts, " ")
}

func renderRecord(r control.LogRecord) string {
	lv := pad(r.Level, 5)
	switch levelIndex(r.Level) {
	case 0:
		lv = dimStyle.Render(lv)
	case 1:
		lv = okStyle.Render(lv)
	case 2:
		lv = warnStyle.Render(lv)
	default:
		lv = errStyle.Render(lv)
	}
	parts := []string{dimStyle.Render(r.Time.Format("15:04:05")), lv, r.Msg}
	for _, k := range sortedKeys(r.Attrs) {
		kv := k + "=" + r.Attrs[k]
		if highlighted[k] {
			parts = append(parts, accentStyle.Render(kv))
		} else {
			parts = append(parts, dimStyle.Render(kv))
		}
	}
	return strings.Join(parts, " ")
}
