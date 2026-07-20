package main

import (
	"testing"

	"kudzu/internal/link"
)

func links() []*link.ProxyLink {
	return []*link.ProxyLink{
		{Name: "US-01", Protocol: "vless"},
		{Name: "JP-01", Protocol: "trojan"},
		{Name: "US-02", Protocol: "vless"},
	}
}

func TestSelectFilter(t *testing.T) {
	ls := links()

	// none selected -> keep all (nil)
	if f := selectFilter(ls, map[int]bool{}); f != nil {
		t.Errorf("empty selection should yield nil filter, got %+v", f)
	}
	// all selected -> keep all (nil)
	if f := selectFilter(ls, map[int]bool{0: true, 1: true, 2: true}); f != nil {
		t.Errorf("full selection should yield nil filter, got %+v", f)
	}
	// subset -> or of equals-name, and only those match
	f := selectFilter(ls, map[int]bool{0: true, 2: true})
	if f == nil || len(f.Or) != 2 {
		t.Fatalf("subset should yield Or of 2, got %+v", f)
	}
	got := 0
	for _, l := range ls {
		if f.Match(l) {
			got++
		}
	}
	if got != 2 {
		t.Errorf("filter matched %d links, want 2", got)
	}
	// single selected -> bare leaf, not an Or wrapper
	single := selectFilter(ls, map[int]bool{1: true})
	if single == nil || len(single.Or) != 0 || single.Field != "name" {
		t.Errorf("single selection should be a bare leaf, got %+v", single)
	}
}

func TestBuildExprFilter(t *testing.T) {
	if f := buildExprFilter(nil, "or"); f != nil {
		t.Errorf("no rules should yield nil, got %+v", f)
	}
	// single rule -> bare leaf
	one := buildExprFilter([]exprRule{{field: "name", op: "contains", value: "US"}}, "and")
	if one == nil || one.Field != "name" || len(one.And) != 0 {
		t.Errorf("single rule should be a bare leaf, got %+v", one)
	}
	// multiple + and
	multi := buildExprFilter([]exprRule{
		{field: "name", op: "contains", value: "US"},
		{field: "protocol", op: "equals", value: "vless"},
	}, "and")
	if multi == nil || len(multi.And) != 2 {
		t.Fatalf("expected And of 2, got %+v", multi)
	}
	ls := links()
	got := 0
	for _, l := range ls {
		if multi.Match(l) {
			got++
		}
	}
	if got != 2 { // US-01, US-02 are vless
		t.Errorf("AND filter matched %d, want 2", got)
	}
}
