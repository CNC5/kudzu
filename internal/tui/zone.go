package tui

import (
	"strconv"
	"strings"

	"github.com/charmbracelet/x/ansi"
)

// Mouse zones: a view wraps what can be clicked in zero-width markers
// (CSI <n>;1z before, <n>;2z after), and View, once the screen is built,
// strips them and keeps each zone's rectangle for the mouse to hit. A
// marker is an escape sequence, so widths and truncation ignore it; a zone
// whose end was cut off ends at the end of its line.

// zone is a clickable rectangle of the last frame, in cells.
type zone struct {
	id             string
	x0, y0, x1, y1 int // inclusive
}

// zones are the last frame's zones and the marker numbers handed out for
// the frame being drawn.
type zones struct {
	ids  []string
	byID map[string]int
	last []zone
}

// mark wraps s as the zone id.
func (z *zones) mark(id, s string) string {
	if z.byID == nil {
		z.byID = map[string]int{}
	}
	n, ok := z.byID[id]
	if !ok {
		n = len(z.ids)
		z.byID[id] = n
		z.ids = append(z.ids, id)
	}
	tag := "\x1b[" + strconv.Itoa(n)
	return tag + ";1z" + s + tag + ";2z"
}

// scan strips the markers from screen, keeping their zones for hit.
func (z *zones) scan(screen string) string {
	type open struct{ x, y int }
	starts := map[int]open{}
	var found []zone
	var out strings.Builder
	out.Grow(len(screen))
	x, y := 0, 0
	var widths []int // each line's width, for zones left open
	closeAt := func(n int, ex, ey int) {
		st, ok := starts[n]
		if !ok || n >= len(z.ids) {
			return
		}
		delete(starts, n)
		found = append(found, zone{id: z.ids[n], x0: st.x, y0: st.y, x1: max(ex, st.x), y1: ey})
	}
	for i := 0; i < len(screen); {
		c := screen[i]
		switch {
		case c == '\n':
			widths = append(widths, x)
			out.WriteByte(c)
			x, y = 0, y+1
			i++
		case c == 0x1b && i+1 < len(screen) && screen[i+1] == '[':
			j := i + 2
			for j < len(screen) && (screen[j] < 0x40 || screen[j] > 0x7e) {
				j++
			}
			if j >= len(screen) {
				out.WriteString(screen[i:])
				i = len(screen)
				continue
			}
			seq := screen[i : j+1]
			if screen[j] == 'z' {
				params := screen[i+2 : j]
				if num, kind, ok := strings.Cut(params, ";"); ok {
					if n, err := strconv.Atoi(num); err == nil {
						switch kind {
						case "1":
							starts[n] = open{x, y}
						case "2":
							closeAt(n, x-1, y)
						}
						i = j + 1
						continue
					}
				}
			}
			out.WriteString(seq)
			i = j + 1
		default:
			// One printable grapheme (or the start of another escape).
			j := i + 1
			for j < len(screen) && screen[j] != '\n' && screen[j] != 0x1b && screen[j]&0xc0 == 0x80 {
				j++
			}
			out.WriteString(screen[i:j])
			x += ansi.StringWidth(screen[i:j])
			i = j
		}
	}
	widths = append(widths, x)
	// A zone whose end was cut off ends with its first line.
	for n, st := range starts {
		closeAt(n, widths[st.y]-1, st.y)
	}
	z.last = found
	z.ids, z.byID = z.ids[:0], map[string]int{}
	return out.String()
}

// hit is the innermost zone at (x, y), "" when none.
func (z *zones) hit(x, y int) string {
	best, area := "", -1
	for _, zn := range z.last {
		if x < zn.x0 || x > zn.x1 || y < zn.y0 || y > zn.y1 {
			continue
		}
		if a := (zn.x1 - zn.x0 + 1) * (zn.y1 - zn.y0 + 1); area < 0 || a < area {
			best, area = zn.id, a
		}
	}
	return best
}
