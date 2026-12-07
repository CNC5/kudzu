package tui

import (
	"strings"

	"github.com/charmbracelet/bubbles/cursor"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
)

// form is a column of labelled text inputs; submit gets their values and
// returns an error to show, or nil to close the form.
type form struct {
	title  string
	labels []string
	inputs []textinput.Model
	focus  int
	err    string
	submit func(vals []string) error
}

// field is one input of a form: its label, starting value and placeholder.
type field struct {
	label, value, placeholder string
}

func newForm(title string, fields []field, submit func([]string) error) *form {
	f := &form{title: title, submit: submit}
	for _, fl := range fields {
		ti := textinput.New()
		ti.Prompt = ""
		ti.Cursor.SetMode(cursor.CursorStatic)
		ti.CharLimit = 4096
		ti.SetValue(fl.value)
		ti.Placeholder = fl.placeholder
		f.labels = append(f.labels, fl.label)
		f.inputs = append(f.inputs, ti)
	}
	f.inputs[0].Focus()
	return f
}

// key handles a key; done is true when the form closed (submitted or
// cancelled).
func (f *form) key(k tea.KeyMsg) (done bool, cmd tea.Cmd) {
	switch k.String() {
	case "esc":
		return true, nil
	case "enter":
		vals := make([]string, len(f.inputs))
		for i, in := range f.inputs {
			vals[i] = strings.TrimSpace(in.Value())
		}
		if err := f.submit(vals); err != nil {
			f.err = err.Error()
			return false, nil
		}
		return true, nil
	case "tab", "down":
		return false, f.move(1)
	case "shift+tab", "up":
		return false, f.move(-1)
	}
	f.inputs[f.focus], cmd = f.inputs[f.focus].Update(k)
	return false, cmd
}

func (f *form) move(d int) tea.Cmd {
	f.inputs[f.focus].Blur()
	f.focus = (f.focus + d + len(f.inputs)) % len(f.inputs)
	return f.inputs[f.focus].Focus()
}

func (f *form) view(w int) string {
	var b strings.Builder
	b.WriteString("\n  " + titleStyle.Render(f.title) + "\n\n")
	lw := 0
	for _, l := range f.labels {
		lw = max(lw, len(l))
	}
	for i, in := range f.inputs {
		in.Width = max(w-lw-8, 10)
		label := dimStyle.Render(pad(f.labels[i], lw))
		if i == f.focus {
			label = accentStyle.Render(pad(f.labels[i], lw))
		}
		b.WriteString("  " + label + "  " + in.View() + "\n")
	}
	if f.err != "" {
		b.WriteString("\n  " + errStyle.Render(f.err) + "\n")
	}
	return b.String()
}
