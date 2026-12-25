package tui

import (
	"strconv"
	"strings"

	"github.com/charmbracelet/lipgloss"
)

// column is one column of a table: a fixed width, or flex to take the
// width the fixed ones leave.
type column struct {
	title string
	width int
	flex  bool
}

// table is a scrolling list of rows under a header, with a cursor: every
// tab's lists are one.
type table struct {
	cols []column
	rows [][]string
	// styles colour whole rows (the zero style: plain); the cursor row is
	// reversed instead.
	styles   []lipgloss.Style
	cur, top int
	// page is how many rows the last view showed, for pgup/pgdown.
	page int
	// focused is whether the table's level has the focus (else the cursor
	// row is only underlined); name and z mark rows as mouse zones
	// row/<name>/<i>.
	focused bool
	name    string
	z       *zones
}

// set replaces the rows, keeping the cursor in them.
func (t *table) set(rows [][]string, styles []lipgloss.Style) {
	t.rows, t.styles = rows, styles
	t.clamp()
}

func (t *table) clamp() {
	t.cur = min(max(t.cur, 0), max(len(t.rows)-1, 0))
}

// key moves the cursor; it reports whether k was a movement key.
func (t *table) key(k string) bool {
	page := max(t.page, 1)
	switch k {
	case "up", "k":
		t.cur--
	case "down", "j":
		t.cur++
	case "pgup", "ctrl+b":
		t.cur -= page
	case "pgdown", "ctrl+f":
		t.cur += page
	case "home", "g":
		t.cur = 0
	case "end", "G":
		t.cur = len(t.rows) - 1
	default:
		return false
	}
	t.clamp()
	return true
}

// minFlex is the least width a flex column keeps: the fixed ones shrink
// first.
const minFlex = 12

// widths gives each column its width in w cells (one between columns).
func (t *table) widths(w int) []int {
	ws := make([]int, len(t.cols))
	fixed, flex := 0, -1
	for i, c := range t.cols {
		if c.flex {
			flex = i
			continue
		}
		fixed += c.width
	}
	avail := w - len(t.cols)
	room := avail
	if flex >= 0 {
		room -= minFlex
	}
	used := 0
	for i, c := range t.cols {
		if c.flex {
			continue
		}
		ws[i] = c.width
		if fixed > room {
			ws[i] = max(c.width*room/fixed, 3)
		}
		used += ws[i]
	}
	if flex >= 0 {
		ws[flex] = max(avail-used, minFlex)
	}
	return ws
}

func (t *table) line(cells []string, ws []int) string {
	var b strings.Builder
	b.WriteString(" ")
	for i, w := range ws {
		c := ""
		if i < len(cells) {
			c = cells[i]
		}
		b.WriteString(pad(c, w))
		if i < len(ws)-1 {
			b.WriteString(" ")
		}
	}
	return b.String()
}

// view draws the header and the rows that fit in h lines, scrolled to keep
// the cursor in view; empty is shown when there are no rows.
func (t *table) view(w, h int, empty string) string {
	ws := t.widths(w - 1)
	var head []string
	for _, c := range t.cols {
		head = append(head, strings.ToUpper(c.title))
	}
	var b strings.Builder
	b.WriteString(titleStyle.Render(t.line(head, ws)) + "\n")
	t.page = max(h-1, 1)
	if len(t.rows) == 0 {
		b.WriteString(dimStyle.Render("  "+empty) + "\n")
		return b.String()
	}
	if t.cur < t.top {
		t.top = t.cur
	}
	if t.cur >= t.top+t.page {
		t.top = t.cur - t.page + 1
	}
	t.top = min(t.top, max(len(t.rows)-t.page, 0))
	for i := t.top; i < len(t.rows) && i < t.top+t.page; i++ {
		l := pad(t.line(t.rows[i], ws), w)
		st := lipgloss.NewStyle()
		if i < len(t.styles) {
			st = t.styles[i]
		}
		switch {
		case i == t.cur && t.focused:
			st = selStyle
		case i == t.cur:
			st = st.Inherit(curStyle).Underline(true)
		}
		l = st.Render(l)
		if t.z != nil && t.name != "" {
			l = t.z.mark("row/"+t.name+"/"+strconv.Itoa(i), l)
		}
		b.WriteString(l + "\n")
	}
	return b.String()
}

// count is the title's "[cursor/rows]".
func (t *table) count() string {
	if len(t.rows) == 0 {
		return "[0]"
	}
	return "[" + strconv.Itoa(t.cur+1) + "/" + strconv.Itoa(len(t.rows)) + "]"
}
