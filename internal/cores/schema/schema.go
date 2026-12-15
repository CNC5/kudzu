// Package schema is the JSON-schema subset core manifests describe outbound
// and security settings with: enough to validate a link's settings before a
// core sees them, to fill defaults, and to find the settings that play a role
// kudzu rewrites (where the outbound dials, the TLS server name).
package schema

import (
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"slices"
	"sort"
	"strings"
)

// Roles a top-level property can play, named by x-kudzu-role.
const (
	// RoleDialAddress is the host the outbound dials.
	RoleDialAddress = "dialAddress"
	// RoleDialPort is the port the outbound dials.
	RoleDialPort = "dialPort"
	// RoleServerName is the TLS server name, which falls back to the dial
	// address when unset.
	RoleServerName = "serverName"
)

// FormatPEMCertificate is a string of PEM CERTIFICATE blocks.
const FormatPEMCertificate = "pemCertificate"

// FormatText is a string that may span lines (a client profile, say); every
// other string without a format must be one line.
const FormatText = "text"

// ExampleCertPEM is the example value of a pemCertificate string.
const ExampleCertPEM = "-----BEGIN CERTIFICATE-----\nZml4dHVyZS1jZXJ0aWZpY2F0ZQ==\n-----END CERTIFICATE-----\n"

// Schema is one node of a settings schema.
type Schema struct {
	Type        string             `yaml:"type"`
	Description string             `yaml:"description,omitempty"`
	Properties  map[string]*Schema `yaml:"properties,omitempty"`
	Required    []string           `yaml:"required,omitempty"`
	Items       *Schema            `yaml:"items,omitempty"`
	Enum        []any              `yaml:"enum,omitempty"`
	Minimum     *float64           `yaml:"minimum,omitempty"`
	Maximum     *float64           `yaml:"maximum,omitempty"`
	MinLength   *int               `yaml:"minLength,omitempty"`
	Default     any                `yaml:"default,omitempty"`
	Format      string             `yaml:"format,omitempty"`
	// Role is the property's x-kudzu-role (top-level properties only).
	Role string `yaml:"x-kudzu-role,omitempty"`
	// Secret marks a value never to log.
	Secret bool `yaml:"x-kudzu-secret,omitempty"`
}

var types = []string{"object", "string", "integer", "number", "boolean", "array"}

// Check reports what is wrong with a settings schema: its root must be an
// object, every node well formed, every role on a top-level property of the
// right type and held at most once, and a dialPort bounded to 1..65535.
func Check(s *Schema) error {
	if s == nil {
		return errors.New("no schema")
	}
	if s.Type != "object" {
		return errors.New("the root must be type: object")
	}
	if err := check(s, ""); err != nil {
		return err
	}
	seen := map[string]string{}
	for _, name := range sortedKeys(s.Properties) {
		p := s.Properties[name]
		if p.Role == "" {
			continue
		}
		if prev, ok := seen[p.Role]; ok {
			return fmt.Errorf("properties %s and %s both play role %q", prev, name, p.Role)
		}
		seen[p.Role] = name
		switch p.Role {
		case RoleDialAddress, RoleServerName:
			if p.Type != "string" {
				return fmt.Errorf("%s: role %q must be a string", name, p.Role)
			}
		case RoleDialPort:
			if p.Type != "integer" {
				return fmt.Errorf("%s: role %q must be an integer", name, p.Role)
			}
			if p.Minimum == nil || p.Maximum == nil || *p.Minimum < 1 || *p.Maximum > 65535 {
				return fmt.Errorf("%s: role %q must declare minimum >= 1 and maximum <= 65535", name, p.Role)
			}
		default:
			return fmt.Errorf("%s: unknown role %q", name, p.Role)
		}
	}
	return nil
}

func check(s *Schema, at string) error {
	where := func() string {
		if at == "" {
			return "schema"
		}
		return at
	}
	if !slices.Contains(types, s.Type) {
		return fmt.Errorf("%s: type %q: want one of %s", where(), s.Type, strings.Join(types, ", "))
	}
	if at != "" && strings.Contains(at, ".") && s.Role != "" {
		return fmt.Errorf("%s: a role belongs on a top-level property", at)
	}
	if (s.Properties != nil || s.Required != nil) && s.Type != "object" {
		return fmt.Errorf("%s: properties on a non-object", where())
	}
	if s.Items != nil && s.Type != "array" {
		return fmt.Errorf("%s: items on a non-array", where())
	}
	if s.Type == "array" && s.Items == nil {
		return fmt.Errorf("%s: an array needs items", where())
	}
	if (s.Minimum != nil || s.Maximum != nil) && s.Type != "integer" && s.Type != "number" {
		return fmt.Errorf("%s: minimum/maximum on a non-number", where())
	}
	if s.MinLength != nil && s.Type != "string" {
		return fmt.Errorf("%s: minLength on a non-string", where())
	}
	switch s.Format {
	case "":
	case FormatPEMCertificate, FormatText:
		if s.Type != "string" {
			return fmt.Errorf("%s: format %q on a non-string", where(), s.Format)
		}
	default:
		return fmt.Errorf("%s: unknown format %q", where(), s.Format)
	}
	for _, r := range s.Required {
		if s.Properties[r] == nil {
			return fmt.Errorf("%s: required %q is not a property", where(), r)
		}
	}
	for _, name := range sortedKeys(s.Properties) {
		if err := check(s.Properties[name], join(at, name)); err != nil {
			return err
		}
	}
	if s.Items != nil {
		if err := check(s.Items, at+"[]"); err != nil {
			return err
		}
	}
	if s.Default != nil {
		if ps := validate(s, normalize(s, s.Default), join(at, "default")); len(ps) > 0 {
			return ps
		}
	}
	for _, e := range s.Enum {
		if ps := validate(&Schema{Type: s.Type}, normalize(s, e), join(at, "enum")); len(ps) > 0 {
			return ps
		}
	}
	return nil
}

// Normalize returns a copy of v with defaults filled for absent properties,
// numbers coerced to int where the schema says integer, and string lists made
// JSON-shaped ([]any). It never fails; Validate judges the result.
func Normalize(s *Schema, v map[string]any) map[string]any {
	out, _ := normalize(s, v).(map[string]any)
	if out == nil {
		out = map[string]any{}
	}
	return out
}

func normalize(s *Schema, v any) any {
	switch s.Type {
	case "object":
		m, ok := v.(map[string]any)
		if !ok {
			if v != nil {
				return v
			}
			m = map[string]any{}
		}
		out := make(map[string]any, len(m))
		for k, x := range m {
			if p := s.Properties[k]; p != nil {
				out[k] = normalize(p, x)
			} else {
				out[k] = x
			}
		}
		for k, p := range s.Properties {
			if _, ok := out[k]; !ok && p.Default != nil {
				out[k] = normalize(p, p.Default)
			}
		}
		return out
	case "integer":
		if f, ok := number(v); ok && f == math.Trunc(f) {
			return int(f)
		}
	case "number":
		if f, ok := number(v); ok {
			return f
		}
	case "array":
		switch l := v.(type) {
		case []string:
			out := make([]any, len(l))
			for i, x := range l {
				out[i] = normalize(s.Items, x)
			}
			return out
		case []any:
			out := make([]any, len(l))
			for i, x := range l {
				out[i] = normalize(s.Items, x)
			}
			return out
		}
	}
	return v
}

func number(v any) (float64, bool) {
	switch n := v.(type) {
	case int:
		return float64(n), true
	case int8:
		return float64(n), true
	case int16:
		return float64(n), true
	case int32:
		return float64(n), true
	case int64:
		return float64(n), true
	case uint:
		return float64(n), true
	case uint8:
		return float64(n), true
	case uint16:
		return float64(n), true
	case uint32:
		return float64(n), true
	case uint64:
		return float64(n), true
	case float32:
		return float64(n), true
	case float64:
		return n, true
	}
	return 0, false
}

// Problems are a value's validation failures.
type Problems []string

func (p Problems) Error() string { return strings.Join(p, "; ") }

// Validate checks normalized settings against s. Properties the schema does
// not declare are refused: a core that does not know a link's parameter must
// not silently drop it.
func Validate(s *Schema, v map[string]any) error {
	if ps := validate(s, v, ""); len(ps) > 0 {
		return ps
	}
	return nil
}

func validate(s *Schema, v any, at string) Problems {
	where := at
	if where == "" {
		where = "settings"
	}
	bad := func(f string, a ...any) Problems { return Problems{where + ": " + fmt.Sprintf(f, a...)} }
	if v == nil {
		return bad("missing")
	}
	var ps Problems
	switch s.Type {
	case "object":
		m, ok := v.(map[string]any)
		if !ok {
			return bad("want an object")
		}
		for _, r := range s.Required {
			if _, ok := m[r]; !ok {
				ps = append(ps, join(at, r)+": required")
			}
		}
		for _, k := range sortedKeys(m) {
			p := s.Properties[k]
			if p == nil {
				ps = append(ps, join(at, k)+": not a setting this core takes")
				continue
			}
			ps = append(ps, validate(p, m[k], join(at, k))...)
		}
		return ps
	case "string":
		str, ok := v.(string)
		if !ok {
			return bad("want a string")
		}
		if s.MinLength != nil && len(str) < *s.MinLength {
			return bad("shorter than %d", *s.MinLength)
		}
		if strings.ContainsFunc(str, func(r rune) bool { return r < 0x20 && r != '\n' && r != '\t' && r != '\r' || r == 0x7f }) {
			return bad("must not contain control characters")
		}
		if s.Format == FormatPEMCertificate && str != "" {
			if err := pemCertificates(str); err != nil {
				return bad("%v", err)
			}
		}
		if s.Format == "" && strings.ContainsAny(str, "\n\r") {
			return bad("must be a single line")
		}
	case "integer":
		if _, ok := v.(int); !ok {
			return bad("want an integer")
		}
	case "number":
		if _, ok := number(v); !ok {
			return bad("want a number")
		}
	case "boolean":
		if _, ok := v.(bool); !ok {
			return bad("want a boolean")
		}
	case "array":
		l, ok := v.([]any)
		if !ok {
			return bad("want a list")
		}
		for i, x := range l {
			ps = append(ps, validate(s.Items, x, fmt.Sprintf("%s[%d]", where, i))...)
		}
		return ps
	}
	if f, ok := number(v); ok {
		if s.Minimum != nil && f < *s.Minimum {
			return bad("below %v", *s.Minimum)
		}
		if s.Maximum != nil && f > *s.Maximum {
			return bad("above %v", *s.Maximum)
		}
	}
	if len(s.Enum) > 0 && !slices.ContainsFunc(s.Enum, func(e any) bool { return fmt.Sprint(e) == fmt.Sprint(v) }) {
		return bad("%v is not one of %v", v, s.Enum)
	}
	return nil
}

// pemCertificates checks s is one or more PEM CERTIFICATE blocks and nothing
// else.
func pemCertificates(s string) error {
	rest := []byte(s)
	n := 0
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			return fmt.Errorf("PEM block %q, want CERTIFICATE", b.Type)
		}
		n++
	}
	if n == 0 || strings.TrimSpace(string(rest)) != "" {
		return errors.New("want PEM CERTIFICATE blocks")
	}
	return nil
}

// Example is a valid value of s, for dry-running templates: defaults where
// given, else a plausible value per type.
func Example(s *Schema) map[string]any {
	out, _ := example(s).(map[string]any)
	return out
}

func example(s *Schema) any {
	if s.Default != nil {
		return normalize(s, s.Default)
	}
	if len(s.Enum) > 0 {
		return normalize(s, s.Enum[0])
	}
	switch s.Type {
	case "object":
		m := map[string]any{}
		for k, p := range s.Properties {
			m[k] = example(p)
		}
		return m
	case "string":
		switch {
		case s.Format == FormatPEMCertificate:
			return ExampleCertPEM
		case s.Role == RoleDialAddress || s.Role == RoleServerName:
			return "example.com"
		}
		return "example"
	case "integer":
		if s.Role == RoleDialPort {
			return 443
		}
		if s.Minimum != nil {
			return int(*s.Minimum)
		}
		return 1
	case "number":
		if s.Minimum != nil {
			return *s.Minimum
		}
		return 1.0
	case "boolean":
		return false
	case "array":
		return []any{example(s.Items)}
	}
	return nil
}

// RoleString is the string value of the property playing role, or "".
func RoleString(s *Schema, v map[string]any, role string) string {
	if k := roleKey(s, role); k != "" {
		str, _ := v[k].(string)
		return str
	}
	return ""
}

// RoleInt is the integer value of the property playing role, or 0.
func RoleInt(s *Schema, v map[string]any, role string) int {
	if k := roleKey(s, role); k != "" {
		f, _ := number(v[k])
		return int(f)
	}
	return 0
}

// SetRole sets the property playing role to x; it reports false when no
// property plays it.
func SetRole(s *Schema, v map[string]any, role string, x any) bool {
	k := roleKey(s, role)
	if k == "" {
		return false
	}
	v[k] = x
	return true
}

func roleKey(s *Schema, role string) string {
	if s == nil {
		return ""
	}
	for k, p := range s.Properties {
		if p.Role == role {
			return k
		}
	}
	return ""
}

func join(at, k string) string {
	if at == "" {
		return k
	}
	return at + "." + k
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
