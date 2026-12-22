package tui

import (
	"sort"
	"strings"

	"github.com/charmbracelet/bubbles/cursor"
	"github.com/charmbracelet/bubbles/textinput"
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
	query   string
	follow  bool
	// off is the first shown row of the filtered records when not following.
	off       int
	searching bool
	search    textinput.Model
}

func newLogView() logView {
	ti := textinput.New()
	ti.Prompt = "/"
	ti.Placeholder = "search"
	ti.CharLimit = 128
	ti.Cursor.SetMode(cursor.CursorStatic)
	return logView{follow: true, search: ti}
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
	q := strings.ToLower(l.query)
	for _, r := range l.recs {
		if levelIndex(r.Level) < l.level {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(formatRecord(r)), q) {
			continue
		}
		out = append(out, r)
	}
	return out
}

func (l *logView) key(k tea.KeyMsg, h int) tea.Cmd {
	if l.searching {
		switch k.String() {
		case "enter":
			l.query, l.searching = l.search.Value(), false
			l.search.Blur()
		case "esc":
			l.searching = false
			l.search.Blur()
			l.search.SetValue(l.query)
		default:
			var cmd tea.Cmd
			l.search, cmd = l.search.Update(k)
			return cmd
		}
		return nil
	}
	rows := max(h-1, 1)
	n := len(l.shown())
	if l.follow {
		l.off = max(n-rows, 0)
	}
	switch k.String() {
	case "/":
		l.searching = true
		l.search.SetValue(l.query)
		return l.search.Focus()
	case "esc":
		l.query = ""
		l.search.SetValue("")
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

func (l *logView) hints() string {
	if l.searching {
		return "enter apply · esc cancel"
	}
	f := "F follow"
	if l.follow {
		f = "F pause"
	}
	return "↑/↓ scroll · " + f + " · l level ≥" + levels[l.level] + " · / search · esc clear"
}

func (l *logView) view(w, h int) string {
	var b strings.Builder
	head := dimStyle.Render("level ≥ " + levels[l.level])
	if l.query != "" {
		head += dimStyle.Render(" · matching ") + accentStyle.Render(l.query)
	}
	if !l.follow {
		head += warnStyle.Render(" · paused")
	}
	if l.searching {
		head = l.search.View()
	}
	b.WriteString(" " + head + "\n")
	rows := max(h-1, 1)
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

func leasesView(m *Model) string {
	s := m.status
	if s == nil {
		return ""
	}
	if len(s.Bridges) == 0 {
		return dimStyle.Render("\n  no bridge listener running: no DHCP leases")
	}
	var b strings.Builder
	for _, br := range s.Bridges {
		b.WriteString("\n  " + titleStyle.Render(br.Name) + "  " + control.BridgeLine(br) + "\n\n")
		if len(br.Leases) == 0 {
			b.WriteString(dimStyle.Render("  no leases") + "\n")
			continue
		}
		b.WriteString("  " + titleStyle.Render(pad("MAC", 19)+pad("IP", 17)+pad("HOSTNAME", 24)+"EXPIRES") + "\n")
		ls := append([]control.DHCPLease(nil), br.Leases...)
		sort.Slice(ls, func(i, j int) bool { return ls[i].IP < ls[j].IP })
		for _, l := range ls {
			b.WriteString("  " + pad(l.MAC, 19) + pad(l.IP, 17) + pad(l.Hostname, 24) + l.Expires.Local().Format("2006-01-02 15:04:05") + "\n")
		}
	}
	return b.String()
}
