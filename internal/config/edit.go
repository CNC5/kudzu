package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"

	"gopkg.in/yaml.v3"
)

// ErrNoNodeConfig is returned by ParseEditable for a file without a
// NodeConfig document.
var ErrNoNodeConfig = fmt.Errorf("no %s document", KindNodeConfig)

// Editable is a config file opened for editing: every document is kept as a
// YAML node tree, so changing some spec keys writes the rest back as it was
// (the envelope, inline Core/CoreConfig documents, other keys, comments).
type Editable struct {
	docs []*yaml.Node
	node *yaml.Node // the NodeConfig document among docs
}

// NewEditable starts a config holding only a NodeConfig named name.
func NewEditable(name string) *Editable {
	m := &yaml.Node{Kind: yaml.MappingNode}
	for _, kv := range [][2]string{{"apiVersion", APIVersion}, {"kind", KindNodeConfig}} {
		m.Content = append(m.Content, scalar(kv[0]), scalar(kv[1]))
	}
	meta := &yaml.Node{Kind: yaml.MappingNode, Content: []*yaml.Node{scalar("name"), scalar(name)}}
	m.Content = append(m.Content, scalar("metadata"), meta, scalar("spec"), &yaml.Node{Kind: yaml.MappingNode})
	doc := &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{m}}
	return &Editable{docs: []*yaml.Node{doc}, node: doc}
}

// ParseEditable opens raw for editing. It does not validate: Parse does.
func ParseEditable(raw []byte) (*Editable, error) {
	var docs []*yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	for {
		n := &yaml.Node{}
		if err := dec.Decode(n); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return nil, err
		}
		docs = append(docs, n)
	}
	for _, d := range docs {
		if kind, _ := Field(d, "kind"); kind != nil && kind.Value == KindNodeConfig {
			return &Editable{docs: docs, node: d}, nil
		}
	}
	return nil, ErrNoNodeConfig
}

func scalar(v string) *yaml.Node { return &yaml.Node{Kind: yaml.ScalarNode, Value: v} }

// Field returns the value node of key in a document's top-level mapping, and
// the mapping.
func Field(doc *yaml.Node, key string) (*yaml.Node, *yaml.Node) {
	m := doc
	if m.Kind == yaml.DocumentNode && len(m.Content) == 1 {
		m = m.Content[0]
	}
	if m.Kind != yaml.MappingNode {
		return nil, nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1], m
		}
	}
	return nil, m
}

// Spec returns the NodeConfig's spec mapping, adding an empty one if absent.
func (e *Editable) Spec() *yaml.Node {
	spec, _ := Field(e.node, "spec")
	if spec == nil || spec.Kind != yaml.MappingNode {
		n := &yaml.Node{Kind: yaml.MappingNode}
		e.SetSpec(n)
		return n
	}
	return spec
}

// SetSpec replaces the NodeConfig's spec.
func (e *Editable) SetSpec(spec *yaml.Node) {
	if old, m := Field(e.node, "spec"); old != nil {
		*old = *spec
	} else if m != nil {
		m.Content = append(m.Content, scalar("spec"), spec)
	}
}

// Get decodes spec key into v and reports whether the key is set.
func (e *Editable) Get(key string, v any) (bool, error) {
	n, _ := Field(e.Spec(), key)
	if n == nil {
		return false, nil
	}
	return true, n.Decode(v)
}

// Set encodes v as spec key, in place when it is set already, else at the
// end; a nil or zero v removes the key.
func (e *Editable) Set(key string, v any) error {
	spec := e.Spec()
	if v == nil || isEmpty(v) {
		for i := 0; i+1 < len(spec.Content); i += 2 {
			if spec.Content[i].Value == key {
				spec.Content = append(spec.Content[:i], spec.Content[i+2:]...)
				return nil
			}
		}
		return nil
	}
	n := &yaml.Node{}
	if err := n.Encode(v); err != nil {
		return err
	}
	if old, _ := Field(spec, key); old != nil {
		// Keep a comment written above or beside the value.
		n.HeadComment, n.LineComment = old.HeadComment, old.LineComment
		*old = *n
		return nil
	}
	spec.Content = append(spec.Content, scalar(key), n)
	return nil
}

// isEmpty reports a zero value or an empty slice or map, which Set treats
// as unset.
func isEmpty(v any) bool {
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Slice, reflect.Map:
		return rv.Len() == 0
	}
	return rv.IsZero()
}

// Marshal writes every document back, two-space indented.
func (e *Editable) Marshal() ([]byte, error) {
	var parts []string
	for _, d := range e.docs {
		out, err := MarshalYAML(d)
		if err != nil {
			return nil, err
		}
		parts = append(parts, string(out))
	}
	return []byte(strings.Join(parts, "---\n")), nil
}

// MarshalYAML encodes v with two-space indentation, as configs are written by
// hand.
func MarshalYAML(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := yaml.NewEncoder(&b)
	enc.SetIndent(2)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}
