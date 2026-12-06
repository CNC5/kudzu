package schema

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func parse(t *testing.T, src string) *Schema {
	t.Helper()
	var s Schema
	if err := yaml.Unmarshal([]byte(src), &s); err != nil {
		t.Fatal(err)
	}
	return &s
}

const server = `
type: object
required: [address, port]
properties:
  address: {type: string, minLength: 1, x-kudzu-role: dialAddress}
  port: {type: integer, minimum: 1, maximum: 65535, x-kudzu-role: dialPort}
  sni: {type: string, x-kudzu-role: serverName}
  alterId: {type: integer, minimum: 0, default: 0}
  proto: {type: string, enum: [http2, http3], default: http2}
  alpn: {type: array, items: {type: string}}
  cert: {type: string, format: pemCertificate}
`

func TestNormalizeAndValidate(t *testing.T) {
	s := parse(t, server)
	if err := Check(s); err != nil {
		t.Fatal(err)
	}
	v := Normalize(s, map[string]any{"address": "h", "port": uint16(443), "alpn": []string{"h2"}})
	if v["port"] != 443 || v["alterId"] != 0 || v["proto"] != "http2" {
		t.Fatalf("normalized %v", v)
	}
	if _, ok := v["alpn"].([]any); !ok {
		t.Fatalf("alpn %T", v["alpn"])
	}
	if err := Validate(s, v); err != nil {
		t.Fatal(err)
	}
	if RoleString(s, v, RoleDialAddress) != "h" || RoleInt(s, v, RoleDialPort) != 443 {
		t.Fatal("roles")
	}
	SetRole(s, v, RoleServerName, "name")
	if v["sni"] != "name" {
		t.Fatal("SetRole")
	}

	for name, bad := range map[string]map[string]any{
		"missing required": {"address": "h"},
		"empty address":    {"address": "", "port": 1},
		"port range":       {"address": "h", "port": 70000},
		"enum":             {"address": "h", "port": 1, "proto": "quic"},
		"unknown setting":  {"address": "h", "port": 1, "flow": "x"},
		"wrong type":       {"address": "h", "port": "443"},
		"control chars":    {"address": "h\x01", "port": 1},
		"multi-line":       {"address": "h\nx", "port": 1},
		"not a cert":       {"address": "h", "port": 1, "cert": "hello"},
	} {
		if err := Validate(s, Normalize(s, bad)); err == nil {
			t.Errorf("%s: validated", name)
		}
	}
	if err := Validate(s, Normalize(s, map[string]any{"address": "h", "port": 1, "cert": ExampleCertPEM})); err != nil {
		t.Errorf("example cert: %v", err)
	}
	if err := Validate(s, Normalize(s, Example(s))); err != nil {
		t.Errorf("Example does not validate: %v", err)
	}
}

func TestCheckRefuses(t *testing.T) {
	for name, src := range map[string]string{
		"non-object root":    `{type: string}`,
		"unknown type":       `{type: object, properties: {a: {type: str}}}`,
		"unknown role":       `{type: object, properties: {a: {type: string, x-kudzu-role: host}}}`,
		"unbounded dialPort": `{type: object, properties: {a: {type: integer, x-kudzu-role: dialPort}}}`,
		"string dialPort":    `{type: object, properties: {a: {type: string, x-kudzu-role: dialPort}}}`,
		"role twice":         `{type: object, properties: {a: {type: string, x-kudzu-role: dialAddress}, b: {type: string, x-kudzu-role: dialAddress}}}`,
		"nested role":        `{type: object, properties: {a: {type: object, properties: {b: {type: string, x-kudzu-role: serverName}}}}}`,
		"required not prop":  `{type: object, required: [a]}`,
		"bad default":        `{type: object, properties: {a: {type: integer, default: x}}}`,
		"unknown format":     `{type: object, properties: {a: {type: string, format: email}}}`,
		"array no items":     `{type: object, properties: {a: {type: array}}}`,
	} {
		if err := Check(parse(t, src)); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.TrimSpace(err.Error()) == "" {
			t.Errorf("%s: empty error", name)
		}
	}
}
