// Package logring keeps the daemon's most recent log records in memory, so
// the control socket can serve them to `kudzu tui`.
package logring

import (
	"context"
	"log/slog"
	"sync"

	"kudzu/internal/control"
)

// Ring is a fixed-size buffer of log records, numbered from 1.
type Ring struct {
	mu   sync.Mutex
	buf  []control.LogRecord
	next uint64 // seq of the next record
}

// New returns a ring holding the last size records.
func New(size int) *Ring {
	return &Ring{buf: make([]control.LogRecord, size), next: 1}
}

func (r *Ring) add(rec control.LogRecord) {
	r.mu.Lock()
	rec.Seq = r.next
	r.buf[r.next%uint64(len(r.buf))] = rec
	r.next++
	r.mu.Unlock()
}

// After returns up to max records with a seq above after, oldest first. When
// after has already been overwritten, it starts at the oldest still held.
func (r *Ring) After(after uint64, max int) []control.LogRecord {
	r.mu.Lock()
	defer r.mu.Unlock()
	first := after + 1
	if n := uint64(len(r.buf)); r.next > n && first < r.next-n {
		first = r.next - n
	}
	if first < 1 {
		first = 1
	}
	var out []control.LogRecord
	for s := first; s < r.next && len(out) < max; s++ {
		out = append(out, r.buf[s%uint64(len(r.buf))])
	}
	return out
}

// Handler tees records at or above its level to next and into ring.
type Handler struct {
	next  slog.Handler
	ring  *Ring
	level slog.Leveler
	// attrs are those added by WithAttrs, keyed with the group they were
	// added under.
	attrs map[string]string
	group string
}

// NewHandler wraps next; level gates both the ring and next.
func NewHandler(next slog.Handler, ring *Ring, level slog.Leveler) *Handler {
	return &Handler{next: next, ring: ring, level: level}
}

func (h *Handler) Enabled(_ context.Context, l slog.Level) bool { return l >= h.level.Level() }

func (h *Handler) Handle(ctx context.Context, rec slog.Record) error {
	attrs := make(map[string]string, len(h.attrs))
	for k, v := range h.attrs {
		attrs[k] = v
	}
	rec.Attrs(func(a slog.Attr) bool {
		addAttr(attrs, h.group, a)
		return true
	})
	if len(attrs) == 0 {
		attrs = nil
	}
	h.ring.add(control.LogRecord{Time: rec.Time, Level: rec.Level.String(), Msg: rec.Message, Attrs: attrs})
	return h.next.Handle(ctx, rec)
}

func addAttr(m map[string]string, prefix string, a slog.Attr) {
	a.Value = a.Value.Resolve()
	if a.Equal(slog.Attr{}) {
		return
	}
	key := a.Key
	if prefix != "" {
		key = prefix + "." + key
	}
	if a.Value.Kind() == slog.KindGroup {
		for _, g := range a.Value.Group() {
			addAttr(m, key, g)
		}
		return
	}
	m[key] = a.Value.String()
}

func (h *Handler) WithAttrs(as []slog.Attr) slog.Handler {
	c := *h
	c.next = h.next.WithAttrs(as)
	c.attrs = make(map[string]string, len(h.attrs)+len(as))
	for k, v := range h.attrs {
		c.attrs[k] = v
	}
	for _, a := range as {
		addAttr(c.attrs, h.group, a)
	}
	return &c
}

func (h *Handler) WithGroup(name string) slog.Handler {
	c := *h
	c.next = h.next.WithGroup(name)
	if h.group != "" {
		name = h.group + "." + name
	}
	c.group = name
	return &c
}
