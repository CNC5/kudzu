package filter

import (
	"testing"

	"kudzu/internal/link"
)

func mk(name, proto, host string, port int) *link.ProxyLink {
	return &link.ProxyLink{Name: name, Protocol: proto, Host: host, Port: port}
}

func TestMatchLeafOps(t *testing.T) {
	l := mk("🇺🇸 US-West 01", "vless", "us1.example.com", 443)
	l.Outbound = &link.Outbound{Settings: map[string]any{"network": "ws"}}

	cases := []struct {
		name string
		f    *Filter
		want bool
	}{
		{"nil matches all", nil, true},
		{"contains default op", &Filter{Field: "name", Value: "us-west"}, true},
		{"contains miss", &Filter{Field: "name", Value: "japan"}, false},
		{"equals case-insensitive", &Filter{Field: "protocol", Op: "equals", Value: "VLESS"}, true},
		{"equals miss", &Filter{Field: "protocol", Op: "equals", Value: "trojan"}, false},
		{"prefix", &Filter{Field: "host", Op: "prefix", Value: "us1"}, true},
		{"suffix", &Filter{Field: "host", Op: "suffix", Value: ".example.com"}, true},
		{"port stringified", &Filter{Field: "port", Op: "equals", Value: "443"}, true},
		{"network param", &Filter{Field: "network", Op: "equals", Value: "ws"}, true},
		{"regex", &Filter{Field: "name", Op: "regex", Value: `US-\w+ \d+`}, true},
		{"regex miss", &Filter{Field: "name", Op: "regex", Value: `^JP`}, false},
		{"unknown field never matches", &Filter{Field: "bogus", Value: "x"}, false},
		{"not negates", &Filter{Field: "name", Value: "japan", Not: true}, true},
	}
	for _, c := range cases {
		if got := c.f.Match(l); got != c.want {
			t.Errorf("%s: Match=%v want %v", c.name, got, c.want)
		}
	}
}

func TestMatchBranches(t *testing.T) {
	us := mk("US 01", "vless", "us1.example.com", 443)
	jp := mk("JP 01", "trojan", "jp1.example.com", 8443)

	and := &Filter{And: []*Filter{
		{Field: "name", Value: "US"},
		{Field: "protocol", Op: "equals", Value: "vless"},
	}}
	if !and.Match(us) {
		t.Error("and should match us")
	}
	if and.Match(jp) {
		t.Error("and should not match jp")
	}

	or := &Filter{Or: []*Filter{
		{Field: "name", Value: "US"},
		{Field: "name", Value: "JP"},
	}}
	if !or.Match(us) || !or.Match(jp) {
		t.Error("or should match both")
	}

	// not around a branch: exclude anything that is US-vless
	notBranch := &Filter{Not: true, And: []*Filter{
		{Field: "name", Value: "US"},
		{Field: "protocol", Op: "equals", Value: "vless"},
	}}
	if notBranch.Match(us) {
		t.Error("not-branch should exclude us")
	}
	if !notBranch.Match(jp) {
		t.Error("not-branch should keep jp")
	}
}

func TestValidate(t *testing.T) {
	good := []*Filter{
		nil,
		{Field: "name", Value: "x"},
		{Field: "name", Op: "regex", Value: `^US`},
		{Or: []*Filter{{Field: "name", Value: "a"}, {Field: "host", Value: "b"}}},
		{Not: true, And: []*Filter{{Field: "protocol", Op: "equals", Value: "vless"}}},
	}
	for i, f := range good {
		if err := f.Validate(); err != nil {
			t.Errorf("good[%d]: unexpected error: %v", i, err)
		}
	}

	bad := []*Filter{
		{},                                       // empty
		{Field: "bogus", Value: "x"},             // unknown field
		{Field: "name", Op: "wat", Value: "x"},   // unknown op
		{Field: "name", Op: "regex", Value: "("}, // bad regex
		{Field: "name", Value: "x", And: []*Filter{{Field: "host", Value: "y"}}}, // leaf+branch
		{And: []*Filter{{Field: "name"}}, Or: []*Filter{{Field: "host"}}},        // and+or
	}
	for i, f := range bad {
		if err := f.Validate(); err == nil {
			t.Errorf("bad[%d]: expected error, got nil", i)
		}
	}
}
