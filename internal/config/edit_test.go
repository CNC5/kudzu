package config

import (
	"strings"
	"testing"
)

const editSrc = `apiVersion: kudzu/v1alpha1
kind: NodeConfig
metadata:
  name: node
spec:
  # where users connect
  listeners:
    - name: http
      type: http
      listen: 127.0.0.1:8080 # local only
  subscriptions:
    - name: a
      url: https://a/sub
  refreshInterval: 6h
---
apiVersion: kudzu/v1alpha1
kind: Core
metadata:
  name: mycore
spec:
  x: 1
`

func TestEditableKeepsWhatItDoesNotTouch(t *testing.T) {
	ed, err := ParseEditable([]byte(editSrc))
	if err != nil {
		t.Fatal(err)
	}
	var subs []SubscriptionConfig
	if ok, err := ed.Get("subscriptions", &subs); !ok || err != nil || len(subs) != 1 {
		t.Fatalf("get: %v %v %+v", ok, err, subs)
	}
	subs = append(subs, SubscriptionConfig{Name: "b", URL: "https://b/sub"})
	must(t, ed.Set("subscriptions", subs))
	must(t, ed.Set("pools", map[string]PoolConfig{"p": {Subscriptions: []string{"a", "b"}}}))
	must(t, ed.Set("chains", map[string][]string{"main": {"p"}}))
	must(t, ed.Set("refreshInterval", ""))
	out, err := ed.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	for _, want := range []string{"# where users connect", "# local only", "kind: Core", "name: mycore", "url: https://b/sub", "chains:\n    main:\n      - p"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in:\n%s", want, s)
		}
	}
	if strings.Contains(s, "refreshInterval") {
		t.Errorf("unset key kept:\n%s", s)
	}
	cfg, err := Parse(out)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Defaults()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if cfg.Name != "node" || len(cfg.Chains["main"]) != 1 || len(cfg.Pools["p"].Subscriptions) != 2 {
		t.Fatalf("parsed: %+v", cfg)
	}
}

func TestEditableRefusesWithoutNodeConfig(t *testing.T) {
	if _, err := ParseEditable([]byte("apiVersion: kudzu/v1alpha1\nkind: Core\n")); err != ErrNoNodeConfig {
		t.Fatalf("err %v", err)
	}
}

func TestNewEditableParses(t *testing.T) {
	ed := NewEditable("fresh")
	must(t, ed.Set("links", []string{"vless://11111111-2222-3333-4444-555555555555@h:443#h"}))
	out, _ := ed.Marshal()
	cfg, err := Parse(out)
	if err != nil || cfg.Name != "fresh" || len(cfg.Links) != 1 {
		t.Fatalf("%v %+v\n%s", err, cfg, out)
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
