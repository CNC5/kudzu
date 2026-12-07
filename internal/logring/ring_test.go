package logring

import (
	"io"
	"log/slog"
	"testing"
)

func TestRingWrapsAndPages(t *testing.T) {
	r := New(3)
	lv := &slog.LevelVar{}
	l := slog.New(NewHandler(slog.NewTextHandler(io.Discard, nil), r, lv))
	l.Debug("hidden")
	for _, m := range []string{"a", "b", "c", "d"} {
		l.Info(m)
	}
	got := r.After(0, 10)
	if len(got) != 3 || got[0].Msg != "b" || got[0].Seq != 2 || got[2].Msg != "d" {
		t.Fatalf("after 0: %+v", got)
	}
	if got := r.After(3, 10); len(got) != 1 || got[0].Msg != "d" {
		t.Fatalf("after 3: %+v", got)
	}
	if got := r.After(4, 10); len(got) != 0 {
		t.Fatalf("after 4: %+v", got)
	}
	if got := r.After(0, 2); len(got) != 2 || got[1].Msg != "c" {
		t.Fatalf("max 2: %+v", got)
	}
	lv.Set(slog.LevelDebug)
	l.Debug("shown")
	if got := r.After(4, 10); len(got) != 1 || got[0].Level != "DEBUG" {
		t.Fatalf("after level change: %+v", got)
	}
}

func TestHandlerAttrsAndGroups(t *testing.T) {
	r := New(4)
	l := slog.New(NewHandler(slog.NewTextHandler(io.Discard, nil), r, slog.LevelInfo))
	l.With("hop", 1).WithGroup("g").With("a", "x").Info("m", "b", 2)
	got := r.After(0, 1)[0].Attrs
	if got["hop"] != "1" || got["g.a"] != "x" || got["g.b"] != "2" || len(got) != 3 {
		t.Fatalf("attrs: %v", got)
	}
}
