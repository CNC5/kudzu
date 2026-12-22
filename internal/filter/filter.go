// Package filter provides a recursive, config-driven predicate for selecting
// proxy links by their fields. A filter is either a leaf (match one field
// against a value with an operator) or a branch (and/or of sub-filters). Any
// node can be negated with Not.
package filter

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"kudzu/internal/link"
)

// Filter is one node of a filter tree. A node is a leaf when Field is set, or a
// branch when And or Or is non-empty; exactly one form is allowed per node.
type Filter struct {
	// Leaf: match Field against Value using Op.
	Field string `yaml:"field,omitempty"`
	Op    string `yaml:"op,omitempty"` // contains(default)|equals|prefix|suffix|regex
	Value string `yaml:"value,omitempty"`

	// Branch: combine children.
	And []*Filter `yaml:"and,omitempty"`
	Or  []*Filter `yaml:"or,omitempty"`

	// Not negates this node's result (applies to leaf or branch).
	Not bool `yaml:"not,omitempty"`
}

// knownFields maps a filter field name to an extractor over a ProxyLink. New
// filterable fields are added here.
var knownFields = map[string]func(l *link.ProxyLink) string{
	"name":     func(l *link.ProxyLink) string { return l.Name },
	"protocol": func(l *link.ProxyLink) string { return l.Protocol },
	"host":     func(l *link.ProxyLink) string { return l.Host },
	"port":     func(l *link.ProxyLink) string { return strconv.Itoa(l.Port) },
	"user":     func(l *link.ProxyLink) string { return l.User },
	"network":  func(l *link.ProxyLink) string { return l.Field("network") },
	"security": func(l *link.ProxyLink) string { return l.Field("security") },
	"sni":      func(l *link.ProxyLink) string { return l.Field("sni") },
	"alpn":     func(l *link.ProxyLink) string { return l.Field("alpn") },
	"flow":     func(l *link.ProxyLink) string { return l.Field("flow") },
	"path":     func(l *link.ProxyLink) string { return l.Field("path") },
}

var knownOps = map[string]bool{
	"":         true, // defaults to contains
	"contains": true,
	"equals":   true,
	"prefix":   true,
	"suffix":   true,
	"regex":    true,
}

// Fields returns the sorted-ish list of filterable field names, for UI/help.
func Fields() []string {
	return []string{"name", "protocol", "host", "port", "user", "network", "security", "sni", "alpn", "flow", "path"}
}

// Ops returns the supported leaf operators, for UI/help.
func Ops() []string {
	return []string{"contains", "equals", "prefix", "suffix", "regex"}
}

// Match reports whether the link satisfies the filter. A nil filter matches
// everything.
func (f *Filter) Match(l *link.ProxyLink) bool {
	if f == nil {
		return true
	}
	var res bool
	switch {
	case len(f.And) > 0:
		res = true
		for _, sub := range f.And {
			if !sub.Match(l) {
				res = false
				break
			}
		}
	case len(f.Or) > 0:
		res = false
		for _, sub := range f.Or {
			if sub.Match(l) {
				res = true
				break
			}
		}
	default:
		res = f.matchLeaf(l)
	}
	if f.Not {
		return !res
	}
	return res
}

func (f *Filter) matchLeaf(l *link.ProxyLink) bool {
	extract, ok := knownFields[f.Field]
	if !ok {
		return false
	}
	got := extract(l)
	switch f.Op {
	case "equals":
		return strings.EqualFold(got, f.Value)
	case "prefix":
		return strings.HasPrefix(strings.ToLower(got), strings.ToLower(f.Value))
	case "suffix":
		return strings.HasSuffix(strings.ToLower(got), strings.ToLower(f.Value))
	case "regex":
		re, err := regexp.Compile(f.Value)
		if err != nil {
			return false
		}
		return re.MatchString(got)
	default: // "" and "contains"
		return strings.Contains(strings.ToLower(got), strings.ToLower(f.Value))
	}
}

// Validate checks that the filter tree is well-formed: each node is either a
// leaf or a branch (not both), fields and ops are known, and regex values
// compile.
func (f *Filter) Validate() error {
	if f == nil {
		return nil
	}
	isBranch := len(f.And) > 0 || len(f.Or) > 0
	isLeaf := f.Field != ""

	if isBranch && isLeaf {
		return fmt.Errorf("filter node mixes a leaf (field %q) with and/or branches", f.Field)
	}
	if len(f.And) > 0 && len(f.Or) > 0 {
		return fmt.Errorf("filter node sets both and and or; use nested nodes instead")
	}
	if isBranch {
		for _, sub := range f.And {
			if err := sub.Validate(); err != nil {
				return err
			}
		}
		for _, sub := range f.Or {
			if err := sub.Validate(); err != nil {
				return err
			}
		}
		return nil
	}
	if !isLeaf {
		return fmt.Errorf("empty filter node: set field/op/value or and/or")
	}
	if _, ok := knownFields[f.Field]; !ok {
		return fmt.Errorf("unknown filter field %q (known: %s)", f.Field, strings.Join(Fields(), ", "))
	}
	if !knownOps[f.Op] {
		return fmt.Errorf("unknown filter op %q (known: %s)", f.Op, strings.Join(Ops(), ", "))
	}
	if f.Op == "regex" {
		if _, err := regexp.Compile(f.Value); err != nil {
			return fmt.Errorf("invalid regex %q: %w", f.Value, err)
		}
	}
	return nil
}
