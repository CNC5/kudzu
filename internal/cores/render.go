package cores

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"reflect"
	"sort"
	"strings"
	"syscall"
	"text/template"
	"unicode/utf8"

	"kudzu/internal/cores/schema"
)

// Context is what a CoreConfig's templates see. A fragment template (an
// outbound, security, ingress or routing template) sees the one thing it
// renders in .Outbound, .Ingress or .Route; the document sees the rendered
// fragments in .Fragments. The launch templates see the document's context
// with the outbound in .Outbound too.
type Context struct {
	Version   string
	Address   string
	Paths     Paths
	Outbound  *OutboundView
	Ingress   *IngressView
	Route     *RouteView
	Fragments Fragments
	// Hook is the command a tunnel core runs when its TUN device comes up
	// (and on its other events): kudzu's own executable with the unit's hook
	// socket. Empty for other cores.
	Hook string
}

// Paths are the unit's files.
type Paths struct {
	// ConfigPath is the rendered document's path, in ConfigDir.
	ConfigPath string
	// ConfigDir is the unit's private directory.
	ConfigDir string
	// AssetDir is the core's directory that outlives units.
	AssetDir string
	// Kudzu is kudzu's own executable.
	Kudzu string
}

// OutboundView is the outbound a unit hosts.
type OutboundView struct {
	Tag      string
	Type     string
	Settings map[string]any
	// DialAddress and DialPort are where it dials (its role properties).
	DialAddress string
	DialPort    int
	Security    SecurityView

	template string
}

// SecurityView is the outbound's security layer; empty Type for none.
type SecurityView struct {
	Type     string
	Settings map[string]any
	// Fragment is the security template's output, for the outbound
	// template to embed.
	Fragment string

	template string
}

// IngressView is the SOCKS5 listener kudzu dials the unit on.
type IngressView struct {
	Tag      string
	Port     int
	User     string
	Password string
}

// RouteView sends the ingress to the outbound.
type RouteView struct {
	InboundTags []string
	OutboundTag string
}

// Fragments are the rendered fragment templates.
type Fragments struct {
	Ingress, Outbounds, Routes string
}

// Unit is one core process's worth of config: one outbound behind one
// ingress.
type Unit struct {
	Address  string
	Paths    Paths
	Outbound *OutboundView
	Ingress  IngressView
	Route    RouteView
	Hook     string
}

// Rendered is a unit ready to start.
type Rendered struct {
	Document []byte
	Args     []string
	Env      []string
	// Stdin is fed to the core's standard input (nil: none).
	Stdin []byte
}

var errTemplateCall = errors.New("include and its kin only work inside a render")

// funcs are the template functions; include is rebound per render.
var funcs = template.FuncMap{
	"include":      func(string, any) (string, error) { return "", errTemplateCall },
	"quote":        quote,
	"str":          str,
	"toJson":       toJSON,
	"commaJoin":    commaJoin,
	"dict":         dict,
	"default":      dflt,
	"joinHostPort": joinHostPort,
	// links templates (links.go)
	"b64decode":     b64decode,
	"b64decodeOr":   b64decodeOr,
	"fromJson":      fromJSON,
	"atoi":          atoi,
	"split":         split,
	"cut":           cut,
	"contains":      contains,
	"trim":          trim,
	"lower":         lower,
	"isIP":          isIP,
	"fail":          fail,
	"parseURI":      parseURI,
	"ttDecode":      ttDecode,
	"openvpnDecode": openvpnDecode,
}

func parseTemplates(src string) (*template.Template, error) {
	return template.New("").Funcs(funcs).Option("missingkey=zero").Parse(src)
}

// Render renders u with e's templates.
func (e *Entry) Render(u *Unit) (*Rendered, error) {
	t, err := e.tmpl.Clone()
	if err != nil {
		return nil, err
	}
	exec := func(name string, data any) (string, error) {
		var b strings.Builder
		if err := t.ExecuteTemplate(&b, name, data); err != nil {
			return "", err
		}
		return b.String(), nil
	}
	t.Funcs(template.FuncMap{"include": exec})

	base := Context{Version: e.Spec.Version, Address: u.Address, Paths: u.Paths, Hook: u.Hook}
	ob := *u.Outbound
	if ob.Security.Type != "" {
		ctx := base
		ctx.Outbound = &ob
		if ob.Security.Fragment, err = exec(ob.Security.template, &ctx); err != nil {
			return nil, fmt.Errorf("security %s: %w", ob.Security.Type, err)
		}
	}
	// Fragments are trimmed, so templates may lay themselves out freely.
	frag := func(set func(*Context)) func(name string) (string, error) {
		return func(name string) (string, error) {
			ctx := base
			set(&ctx)
			s, err := exec(name, &ctx)
			return strings.TrimSpace(s), err
		}
	}
	ig, rt := u.Ingress, u.Route
	doc := base
	if doc.Fragments.Outbounds, err = frag(func(c *Context) { c.Outbound = &ob })(ob.template); err != nil {
		return nil, fmt.Errorf("outbound %s: %w", ob.Type, err)
	}
	// A tunnel core has no ingress or route of its own.
	if n := e.Config.Ingress.Template; n != "" {
		if doc.Fragments.Ingress, err = frag(func(c *Context) { c.Ingress = &ig })(n); err != nil {
			return nil, fmt.Errorf("ingress: %w", err)
		}
	}
	if n := e.Config.Routing.Template; n != "" {
		if doc.Fragments.Routes, err = frag(func(c *Context) { c.Route = &rt })(n); err != nil {
			return nil, fmt.Errorf("route: %w", err)
		}
	}
	text, err := exec("document", &doc)
	if err != nil {
		return nil, fmt.Errorf("document: %w", err)
	}
	r := &Rendered{}
	if r.Document, err = normalizeDocument([]byte(text), e.Spec.Boot.Config.Format); err != nil {
		return nil, fmt.Errorf("document: %w", err)
	}
	boot := struct {
		Version string
		Paths   Paths
	}{e.Spec.Version, u.Paths}
	for i, a := range e.Spec.Boot.Args {
		s, err := renderString(a, boot)
		if err != nil {
			return nil, fmt.Errorf("boot.args[%d]: %w", i, err)
		}
		r.Args = append(r.Args, s)
	}
	keys := make([]string, 0, len(e.Spec.Boot.Env))
	for k := range e.Spec.Boot.Env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		s, err := renderString(e.Spec.Boot.Env[k], boot)
		if err != nil {
			return nil, fmt.Errorf("boot.env.%s: %w", k, err)
		}
		r.Env = append(r.Env, k+"="+s)
	}
	if l := e.Config.Launch; l != nil {
		launch := doc
		launch.Outbound = &ob
		if l.Args != "" {
			s, err := exec(l.Args, &launch)
			if err != nil {
				return nil, fmt.Errorf("launch args: %w", err)
			}
			for _, a := range strings.Split(s, "\n") {
				if a = strings.TrimSpace(a); a != "" {
					r.Args = append(r.Args, a)
				}
			}
		}
		if l.Stdin != "" {
			s, err := exec(l.Stdin, &launch)
			if err != nil {
				return nil, fmt.Errorf("launch stdin: %w", err)
			}
			r.Stdin = []byte(s)
		}
	}
	return r, nil
}

// renderString expands one template string (a URL, an arg).
func renderString(src string, data any) (string, error) {
	t, err := template.New("").Option("missingkey=error").Parse(src)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	if err := t.Execute(&b, data); err != nil {
		return "", err
	}
	return b.String(), nil
}

// normalizeDocument checks a rendered document: valid, indented JSON, or
// UTF-8 text.
func normalizeDocument(doc []byte, format string) ([]byte, error) {
	switch format {
	case "json":
		var out bytes.Buffer
		if err := json.Indent(&out, doc, "", "  "); err != nil {
			return nil, fmt.Errorf("not valid JSON: %w", err)
		}
		out.WriteByte('\n')
		return out.Bytes(), nil
	default:
		if !utf8.Valid(doc) {
			return nil, errors.New("not valid UTF-8")
		}
		if len(doc) > 0 && doc[len(doc)-1] != '\n' {
			doc = append(doc, '\n')
		}
		return doc, nil
	}
}

// dryRun renders every outbound type of e, alone and under each security
// type, with example settings, and parses each links example, so a broken
// template fails at load and not at a failover.
func (e *Entry) dryRun() error {
	if err := e.dryRunLinks(); err != nil {
		return err
	}
	ig := IngressView{Tag: "in", Port: 1080, User: "kudzu", Password: "example"}
	for _, typ := range sortedKeys(e.Config.OutboundTypes) {
		secs := append([]string{""}, sortedKeys(e.Config.SecurityTypes)...)
		for _, sec := range secs {
			var secEx map[string]any
			if sec != "" {
				secEx = schema.Example(e.Config.SecurityTypes[sec].SettingsSchema)
			}
			p, err := e.place(typ, schema.Example(e.Config.OutboundTypes[typ].SettingsSchema), sec, secEx)
			if err != nil {
				return fmt.Errorf("%s: %w", typ, err)
			}
			u := &Unit{
				Address:  "127.0.0.1",
				Paths:    Paths{ConfigPath: "/run/kudzu/units/x/" + e.Spec.Boot.Config.File, ConfigDir: "/run/kudzu/units/x"},
				Outbound: p.View("out"),
				Ingress:  ig,
				Route:    RouteView{InboundTags: []string{ig.Tag}, OutboundTag: "out"},
			}
			if e.Spec.Boot.Tunnel != "" {
				u.Hook = "/usr/bin/kudzu _tunhook /run/kudzu/units/x/hook.sock"
			}
			if _, err := e.Render(u); err != nil {
				if sec != "" {
					return fmt.Errorf("%s with security %s: %w", typ, sec, err)
				}
				return fmt.Errorf("%s: %w", typ, err)
			}
		}
	}
	return nil
}

func quote(v any) (string, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(str(v)); err != nil {
		return "", err
	}
	return strings.TrimSuffix(b.String(), "\n"), nil
}

func str(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	}
	return fmt.Sprint(v)
}

func toJSON(v any) (string, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return "", err
	}
	return strings.TrimSuffix(b.String(), "\n"), nil
}

// commaJoin joins the non-empty parts with ", ", for building JSON lists and
// objects whose members may be left out.
func commaJoin(parts ...string) string {
	var keep []string
	for _, p := range parts {
		if strings.TrimSpace(p) != "" {
			keep = append(keep, p)
		}
	}
	return strings.Join(keep, ", ")
}

func dict(kv ...any) (map[string]any, error) {
	if len(kv)%2 != 0 {
		return nil, errors.New("dict: odd number of arguments")
	}
	m := make(map[string]any, len(kv)/2)
	for i := 0; i < len(kv); i += 2 {
		k, ok := kv[i].(string)
		if !ok {
			return nil, fmt.Errorf("dict: key %v is not a string", kv[i])
		}
		m[k] = kv[i+1]
	}
	return m, nil
}

// dflt is default: v unless it is empty (nil, zero, "", empty list or map),
// else d.
func dflt(d, v any) any {
	if v == nil {
		return d
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Slice, reflect.Map, reflect.String:
		if rv.Len() == 0 {
			return d
		}
	default:
		if rv.IsZero() {
			return d
		}
	}
	return v
}

func joinHostPort(host, port any) string { return net.JoinHostPort(str(host), str(port)) }

// signalByName is a boot.stop.signal; nil for an unknown one, SIGTERM for
// none.
func signalByName(name string) os.Signal {
	switch strings.TrimPrefix(strings.ToUpper(name), "SIG") {
	case "", "TERM":
		return syscall.SIGTERM
	case "INT":
		return syscall.SIGINT
	case "HUP":
		return syscall.SIGHUP
	case "QUIT":
		return syscall.SIGQUIT
	case "KILL":
		return syscall.SIGKILL
	}
	return nil
}

// StopSignal is the signal that stops e's units.
func (e *Entry) StopSignal() os.Signal { return signalByName(e.Spec.Boot.Stop.Signal) }

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
