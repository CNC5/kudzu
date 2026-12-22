package cores

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"kudzu/internal/link"
)

// schemeRef is the CoreConfig links entry that parses a scheme.
type schemeRef struct {
	entry *Entry
	key   string
}

// resolveSchemes maps every scheme (and alias) to the core that parses it:
// the only one declaring it, else the declarer that hosts its outbound type
// (cores.prefer decides among several). A scheme still ambiguous is an error
// for its links alone, as an ambiguous outbound type is for placing.
func (c *Catalog) resolveSchemes() {
	declared := map[string][]schemeRef{}
	for _, n := range c.Names() {
		e := c.entries[n]
		for key, ls := range e.Config.Links {
			for _, sc := range append([]string{key}, ls.Aliases...) {
				declared[sc] = append(declared[sc], schemeRef{entry: e, key: key})
			}
		}
	}
	c.schemes = map[string]schemeRef{}
	c.ambiguous = map[string]error{}
	for sc, refs := range declared {
		if len(refs) == 1 {
			c.schemes[sc] = refs[0]
			continue
		}
		var picked []schemeRef
		for _, r := range refs {
			if host, err := c.Outbound(r.entry.Config.Links[r.key].OutboundType); err == nil && host == r.entry {
				picked = append(picked, r)
			}
		}
		if len(picked) != 1 {
			var names []string
			for _, r := range refs {
				names = append(names, r.entry.Name)
			}
			c.ambiguous[sc] = fmt.Errorf("link scheme %q is parsed by %s; choose the core hosting its outbound type with cores.prefer", sc, strings.Join(names, " and "))
			continue
		}
		c.schemes[sc] = picked[0]
	}
}

// Schemes lists the link schemes the catalog parses, sorted.
func (c *Catalog) Schemes() []string { return sortedKeys(c.schemes) }

// ParseLink parses one proxy link with the links template of the core that
// declares its scheme. A link may expand to several (a TrustTunnel deep link
// listing several addresses, an OpenVPN profile several remotes). Every link
// is checked against its core's settings schema.
func (c *Catalog) ParseLink(raw string) ([]*link.ProxyLink, error) {
	u, ok := link.ParseURI(raw)
	switch {
	case u.Raw == "":
		return nil, errors.New("empty link")
	case !ok:
		return nil, fmt.Errorf("no scheme in %q", truncate(u.Raw, 80))
	}
	ref, found := c.schemes[u.Scheme]
	if err := c.ambiguous[u.Scheme]; err != nil {
		return nil, err
	}
	if !found {
		return nil, fmt.Errorf("unsupported scheme %q", u.Scheme)
	}
	return ref.entry.parseLink(ref.key, u)
}

// ParseLinks parses one link per line, skipping blank and # lines and (with
// a debug log line) those that do not parse.
func (c *Catalog) ParseLinks(lines []string) []*link.ProxyLink {
	out := make([]*link.ProxyLink, 0, len(lines))
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		links, err := c.ParseLink(line)
		if err != nil {
			slog.Debug("skip unparseable link", "err", err, "raw", truncate(line, 80))
			continue
		}
		out = append(out, links...)
	}
	return out
}

// linkItem is one link a links template prints.
type linkItem struct {
	Name             string            `yaml:"name"`
	User             string            `yaml:"user"`
	Settings         map[string]any    `yaml:"settings"`
	Security         string            `yaml:"security"`
	SecuritySettings map[string]any    `yaml:"securitySettings"`
	Fields           map[string]string `yaml:"fields"`
	Raw              string            `yaml:"raw"`
}

func (e *Entry) parseLink(key string, u *link.URI) ([]*link.ProxyLink, error) {
	ls := e.Config.Links[key]
	var b bytes.Buffer
	if err := e.tmpl.ExecuteTemplate(&b, ls.Template, struct{ URI *link.URI }{u}); err != nil {
		var fe linkFuncError
		if errors.As(err, &fe) {
			return nil, fmt.Errorf("%s link: %w", key, fe.error)
		}
		return nil, fmt.Errorf("%s link: %w", key, err)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(b.Bytes(), &doc); err != nil {
		return nil, fmt.Errorf("%s link: template %s printed bad YAML: %w", key, ls.Template, err)
	}
	var nodes []*yaml.Node
	if len(doc.Content) == 1 {
		switch n := doc.Content[0]; n.Kind {
		case yaml.SequenceNode:
			nodes = n.Content
		case yaml.MappingNode:
			nodes = []*yaml.Node{n}
		default:
			return nil, fmt.Errorf("%s link: template %s printed neither a link nor a list of them", key, ls.Template)
		}
	}
	if len(nodes) == 0 {
		return nil, fmt.Errorf("%s link: template %s printed no link", key, ls.Template)
	}
	out := make([]*link.ProxyLink, 0, len(nodes))
	for _, n := range nodes {
		var it linkItem
		if err := decodeStrict(n, &it); err != nil {
			return nil, fmt.Errorf("%s link: template %s: %w", key, ls.Template, err)
		}
		ob := &link.Outbound{Type: ls.OutboundType, Settings: dropEmpty(it.Settings), Security: it.Security}
		if it.Security != "" {
			ob.SecuritySettings = dropEmpty(it.SecuritySettings)
		}
		p, err := e.place(ob.Type, ob.Settings, ob.Security, ob.SecuritySettings)
		if err != nil {
			return nil, fmt.Errorf("%s link: %w", key, err)
		}
		host, port := p.Server()
		l := &link.ProxyLink{
			Protocol: key, User: it.User, Host: host, Port: int(port),
			Name: it.Name, Outbound: ob, Fields: it.Fields, Raw: it.Raw,
		}
		if l.Name == "" {
			l.Name = u.Name
		}
		if l.Raw == "" {
			l.Raw = u.Raw
		}
		out = append(out, l)
	}
	return out, nil
}

// dropEmpty leaves out nulls, empty strings and empty lists and maps, so the
// schema's defaults apply to what a link does not say.
func dropEmpty(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		if v == nil {
			continue
		}
		switch rv := reflect.ValueOf(v); rv.Kind() {
		case reflect.String, reflect.Slice, reflect.Map:
			if rv.Len() == 0 {
				continue
			}
		}
		out[k] = v
	}
	return out
}

// dryRunLinks parses each links entry's example.
func (e *Entry) dryRunLinks() error {
	for _, key := range sortedKeys(e.Config.Links) {
		ls := e.Config.Links[key]
		u, _ := link.ParseURI(ls.Example)
		if u.Scheme != key && !slices.Contains(ls.Aliases, u.Scheme) {
			return fmt.Errorf("links.%s.example: scheme %q is not %s's", key, u.Scheme, key)
		}
		if _, err := e.parseLink(key, u); err != nil {
			return fmt.Errorf("links.%s.example: %w", key, err)
		}
	}
	return nil
}

// linkFuncError is an error a links template function raised, reported
// without the template's position.
type linkFuncError struct{ error }

func funcErr(err error) error {
	if err == nil {
		return nil
	}
	return linkFuncError{err}
}

// The functions below are for links templates (and available to every
// template).

func b64decode(s any) (string, error) {
	b, err := link.Base64DecodeLoose(str(s))
	if err != nil {
		return "", funcErr(fmt.Errorf("base64: %w", err))
	}
	return string(b), nil
}

// b64decodeOr is s decoded, or fallback when s is not base64.
func b64decodeOr(fallback, s any) string {
	b, err := link.Base64DecodeLoose(str(s))
	if err != nil {
		return str(fallback)
	}
	return string(b)
}

func fromJSON(s any) (any, error) {
	var v any
	if err := json.Unmarshal([]byte(str(s)), &v); err != nil {
		return nil, funcErr(fmt.Errorf("json: %w", err))
	}
	return v, nil
}

// atoi is v as an int: a number, or a string of digits; 0 for anything
// else (so a schema's minimum refuses it).
func atoi(v any) int {
	switch x := v.(type) {
	case int:
		return x
	case float64:
		return int(x)
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(x))
		return n
	}
	return 0
}

func split(sep, s any) []string { return strings.Split(str(s), str(sep)) }

// cut is s split at the first sep, as [before, after]; an error without one.
func cut(sep, s any) ([]string, error) {
	before, after, ok := strings.Cut(str(s), str(sep))
	if !ok {
		return nil, funcErr(fmt.Errorf("%q has no %q", truncate(str(s), 40), str(sep)))
	}
	return []string{before, after}, nil
}

func contains(substr, s any) bool { return strings.Contains(str(s), str(substr)) }
func trim(cutset, s any) string   { return strings.Trim(str(s), str(cutset)) }
func lower(s any) string          { return strings.ToLower(str(s)) }
func isIP(s any) bool             { return net.ParseIP(str(s)) != nil }

// fail refuses the link with msg.
func fail(msg any) (string, error) { return "", funcErr(errors.New(str(msg))) }

func parseURI(s any) (*link.URI, error) {
	u, ok := link.ParseURI(str(s))
	if !ok {
		return nil, funcErr(fmt.Errorf("no scheme in %q", truncate(u.Raw, 40)))
	}
	return u, nil
}

func ttDecode(body, name any) ([]map[string]any, error) {
	out, err := link.DecodeTrustTunnel(str(body), str(name))
	return out, funcErr(err)
}

func openvpnDecode(body, name any) ([]map[string]any, error) {
	out, err := link.DecodeOpenVPN(str(body), str(name))
	return out, funcErr(err)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
