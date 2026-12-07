package config

import (
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
)

// yamlPaths walks t and returns every yaml key path, following pointers, slices,
// map values and nested structs (a map key, like a list index, adds no path
// segment). Types already on the walk stack (filter.Filter's and/or)
// are not re-entered.
func yamlPaths(t reflect.Type, prefix string, stack map[reflect.Type]bool, out *[]string) {
	for t.Kind() == reflect.Ptr || t.Kind() == reflect.Slice || t.Kind() == reflect.Map {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct || t == reflect.TypeOf(time.Time{}) || stack[t] {
		return
	}
	stack[t] = true
	defer delete(stack, t)
	for i := 0; i < t.NumField(); i++ {
		name, _, _ := strings.Cut(t.Field(i).Tag.Get("yaml"), ",")
		if name == "" || name == "-" {
			continue
		}
		p := prefix + name
		*out = append(*out, p)
		yamlPaths(t.Field(i).Type, p+".", stack, out)
	}
}

func TestDocsCoverConfig(t *testing.T) {
	var want []string
	yamlPaths(reflect.TypeOf(Config{}), "", map[reflect.Type]bool{}, &want)

	have := map[string]bool{}
	for _, d := range Docs {
		if have[d.Path] {
			t.Errorf("duplicate doc for %s", d.Path)
		}
		have[d.Path] = true
	}
	for _, p := range want {
		if !have[p] {
			t.Errorf("config key %s has no entry in Docs", p)
		}
		delete(have, p)
	}
	var stale []string
	for p := range have {
		stale = append(stale, p)
	}
	sort.Strings(stale)
	for _, p := range stale {
		t.Errorf("Docs entry %s matches no config field", p)
	}
}

func TestExplain(t *testing.T) {
	doc, kids, err := Explain("listeners.tun", false)
	if err != nil || doc.Path != "listeners.tun" || len(kids) != 5 {
		t.Fatalf("listeners.tun: doc=%v kids=%d err=%v", doc, len(kids), err)
	}
	if _, rec, _ := Explain("listeners.bridge", true); len(rec) <= 6 {
		t.Errorf("recursive should include dhcp descendants, got %d", len(rec))
	}
	if d, kids, _ := Explain("subscriptions[].filter", false); d == nil || len(kids) != 6 {
		t.Errorf("bracket path: doc=%v kids=%d", d, len(kids))
	}
	if d, kids, err := Explain("", false); err != nil || d != nil || len(kids) != 4 {
		t.Errorf("root: doc=%v kids=%d err=%v", d, len(kids), err)
	}
	if d, kids, err := Explain("spec", false); err != nil || d == nil || d.Path != "spec" || len(kids) < 10 {
		t.Errorf("spec: doc=%v kids=%d err=%v", d, len(kids), err)
	}
	if d, _, err := Explain("spec.listeners.tun", false); err != nil || d.Path != "listeners.tun" {
		t.Errorf("spec.listeners.tun: doc=%v err=%v", d, err)
	}
	if d, kids, err := Explain("metadata", false); err != nil || d.Path != "metadata" || len(kids) != 1 {
		t.Errorf("metadata: doc=%v kids=%d err=%v", d, len(kids), err)
	}
	if _, _, err := Explain("tun", false); err == nil || !strings.Contains(err.Error(), "listeners.tun") {
		t.Errorf("want suggestion for tun, got %v", err)
	}
}
