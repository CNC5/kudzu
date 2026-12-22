// Package cores is kudzu's catalog of proxy cores: Core/CoreConfig manifests
// (the compiled-in defaults plus cores.files) and the executables they run.
// No core is compiled into kudzu itself; a core is any binary whose
// CoreConfig declares the link schemes it parses (into its outbound types)
// and a SOCKS5 ingress kudzu can dial, or (a tunnel core) only brings up a TUN device that
// kudzu fronts with an ingress of its own.
package cores

import (
	"embed"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"text/template"

	"kudzu/internal/config"
	"kudzu/internal/cores/schema"
	"kudzu/internal/link"
)

//go:embed defaults/*.yaml
var defaultsFS embed.FS

// Entry is a Core paired with its CoreConfig.
type Entry struct {
	Name   string
	Spec   *CoreSpec
	Config *CoreConfigSpec
	tmpl   *template.Template
}

// Catalog is the cores kudzu may run.
type Catalog struct {
	entries map[string]*Entry
	// manifests maps a core to the YAML it came from, verbatim.
	manifests map[string]string
	prefer    map[string]string
	binaries  map[string]string
	// schemes maps a link scheme to the links entry that parses it.
	schemes   map[string]schemeRef
	ambiguous map[string]error

	// system caches the resolved executables of system cores.
	mu     sync.Mutex
	system map[string]string
}

// source is one manifest file's cores and configs.
type source struct {
	raw     []byte
	cores   map[string]*CoreSpec
	configs map[string]*CoreConfigSpec
}

// defaults parses the compiled-in manifests.
func defaults() ([]source, error) {
	entries, err := defaultsFS.ReadDir("defaults")
	if err != nil {
		return nil, err
	}
	var out []source
	for _, e := range entries {
		raw, err := defaultsFS.ReadFile("defaults/" + e.Name())
		if err != nil {
			return nil, err
		}
		s, err := parse("default "+e.Name(), raw)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

func parse(name string, raw []byte) (source, error) {
	cs, ccs, err := ParseManifests(raw)
	if err != nil {
		return source{}, fmt.Errorf("%s: %w", name, err)
	}
	return source{raw: raw, cores: cs, configs: ccs}, nil
}

// Load builds the catalog: the defaults, then each of cfg.Files in order, then
// the Core/CoreConfig documents inline in the config. A
// Core named like one loaded before replaces it together with every
// CoreConfig attached to it. Every core must pair with exactly one
// CoreConfig, run on this platform and render its dry run.
func Load(cfg config.CoresConfig) (*Catalog, error) {
	srcs, err := defaults()
	if err != nil {
		return nil, err
	}
	for _, path := range cfg.Files {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("cores.files: %w", err)
		}
		s, err := parse(path, raw)
		if err != nil {
			return nil, fmt.Errorf("cores.files: %w", err)
		}
		srcs = append(srcs, s)
	}
	if len(cfg.Inline) > 0 {
		s, err := parse("the config's inline cores", cfg.Inline)
		if err != nil {
			return nil, err
		}
		srcs = append(srcs, s)
	}

	coreSpecs := map[string]*CoreSpec{}
	configs := map[string]*CoreConfigSpec{}
	manifests := map[string]string{}
	for _, s := range srcs {
		for name, spec := range s.cores {
			for cn, cc := range configs {
				if cc.Core == name {
					delete(configs, cn)
				}
			}
			coreSpecs[name] = spec
			manifests[name] = string(s.raw)
		}
		for cn, cc := range s.configs {
			configs[cn] = cc
		}
	}

	c := &Catalog{entries: map[string]*Entry{}, manifests: manifests, prefer: cfg.Prefer, binaries: cfg.Binaries, system: map[string]string{}}
	for _, cn := range sortedKeys(configs) {
		cc := configs[cn]
		spec := coreSpecs[cc.Core]
		if spec == nil {
			return nil, fmt.Errorf("coreconfig %q: no core %q", cn, cc.Core)
		}
		if prev := c.entries[cc.Core]; prev != nil {
			return nil, fmt.Errorf("core %q has two CoreConfigs", cc.Core)
		}
		// A system core's version is the installed one, checked when its
		// binary is resolved; one it names is checked here too.
		if cc.CoreVersions != "" && spec.Version != "" {
			con, _ := parseConstraint(cc.CoreVersions)
			if !con.admits(spec.Version) {
				return nil, fmt.Errorf("coreconfig %q renders %s %s, not %s", cn, cc.Core, cc.CoreVersions, spec.Version)
			}
		}
		if spec.Boot.Tunnel != "" {
			if cc.Ingress.Template != "" || cc.Routing.Template != "" {
				return nil, fmt.Errorf("coreconfig %q: core %s is a tunnel core (boot.tunnel: %s): kudzu serves its ingress, so it takes no ingress or routing template", cn, cc.Core, spec.Boot.Tunnel)
			}
		} else if cc.Ingress.Template == "" || cc.Routing.Template == "" {
			return nil, fmt.Errorf("coreconfig %q: spec.ingress.template and spec.routing.template are required", cn)
		}
		t, err := parseTemplates(cc.Templates)
		if err != nil {
			return nil, fmt.Errorf("coreconfig %q: %w", cn, err)
		}
		c.entries[cc.Core] = &Entry{Name: cc.Core, Spec: spec, Config: cc, tmpl: t}
	}
	for _, name := range sortedKeys(coreSpecs) {
		e := c.entries[name]
		if e == nil {
			return nil, fmt.Errorf("core %q has no CoreConfig", name)
		}
		if _, ok := e.Spec.Platforms[Platform()]; !ok && e.Spec.Source.System == nil {
			return nil, fmt.Errorf("core %q: no platform entry for %s", name, Platform())
		}
		if err := e.dryRun(); err != nil {
			return nil, fmt.Errorf("core %q: dry run: %w", name, err)
		}
	}
	for typ, name := range cfg.Prefer {
		e, ok := c.Entry(name)
		if !ok {
			return nil, fmt.Errorf("cores.prefer.%s: no core %q", typ, name)
		}
		if e.Config.OutboundTypes[typ] == nil {
			return nil, fmt.Errorf("cores.prefer.%s: core %q declares no outbound type %q", typ, name, typ)
		}
	}
	for name := range cfg.Binaries {
		if _, ok := c.Entry(name); !ok {
			return nil, fmt.Errorf("cores.binaries.%s: no such core", name)
		}
	}
	c.resolveSchemes()
	return c, nil
}

// Platform is this process's GOOS/GOARCH, as Core platforms key it.
func Platform() string { return runtime.GOOS + "/" + runtime.GOARCH }

// Names lists the cores, sorted.
func (c *Catalog) Names() []string { return sortedKeys(c.entries) }

// Entry is core name.
func (c *Catalog) Entry(name string) (*Entry, bool) {
	e, ok := c.entries[name]
	return e, ok
}

// Outbound is the core that hosts outbound type typ: the one cores.prefer
// names, else the single core declaring it. Several declarers without a
// preference are an error.
func (c *Catalog) Outbound(typ string) (*Entry, error) {
	if name := c.prefer[typ]; name != "" {
		return c.entries[name], nil
	}
	var found []*Entry
	for _, n := range c.Names() {
		if e := c.entries[n]; e.Config.OutboundTypes[typ] != nil {
			found = append(found, e)
		}
	}
	switch len(found) {
	case 0:
		return nil, fmt.Errorf("no core hosts outbound type %q", typ)
	case 1:
		return found[0], nil
	}
	var names []string
	for _, e := range found {
		names = append(names, e.Name)
	}
	return nil, fmt.Errorf("outbound type %q is hosted by %s; choose one with cores.prefer", typ, strings.Join(names, " and "))
}

// OutboundTypes lists every outbound type some core declares, sorted.
func (c *Catalog) OutboundTypes() []string {
	seen := map[string]bool{}
	for _, e := range c.entries {
		for t := range e.Config.OutboundTypes {
			seen[t] = true
		}
	}
	return sortedKeys(seen)
}

// Manifest is the YAML core name was loaded from.
func (c *Catalog) Manifest(name string) string { return c.manifests[name] }

// Binary returns the executable to run for core name: the operator's
// (cores.binaries), else for a system core the host's (its version checked
// once), else the verified install under <dataDir>/cores, fetched from kudzu's
// bundle when it carries the asset and downloaded otherwise.
func (c *Catalog) Binary(dataDir, name string) (string, error) {
	if p := c.binaries[name]; p != "" {
		if _, err := os.Stat(p); err != nil {
			return "", fmt.Errorf("cores.binaries.%s: %w", name, err)
		}
		return p, nil
	}
	e, ok := c.Entry(name)
	if !ok {
		return "", fmt.Errorf("no core %q", name)
	}
	if e.Spec.Source.System != nil {
		c.mu.Lock()
		defer c.mu.Unlock()
		if p := c.system[name]; p != "" {
			return p, nil
		}
		p, err := SystemBinary(e)
		if err != nil {
			return "", err
		}
		c.system[name] = p
		return p, nil
	}
	abs, err := filepath.Abs(dataDir)
	if err != nil {
		return "", err
	}
	return EnsureBinary(abs, name, e.Spec)
}

// Describe is a one-line summary of the catalog for logs.
func (c *Catalog) Describe() string {
	var parts []string
	for _, n := range c.Names() {
		e := c.entries[n]
		v := e.Spec.Version
		if e.Spec.Source.System != nil && v == "" {
			v = "system"
		}
		parts = append(parts, fmt.Sprintf("%s %s (%s)", n, v, strings.Join(sortedKeys(e.Config.OutboundTypes), ", ")))
	}
	return strings.Join(parts, "; ")
}

// Placed is a link's outbound placed on its core: its normalized, validated
// settings and security, ready to become the view the core's templates
// render.
type Placed struct {
	Entry    *Entry
	Type     string
	Security string

	schema, secSchema     *schema.Schema
	settings, secSettings map[string]any
}

// Place resolves ob on its core: the settings normalized and validated
// against the core's schema for the type, the security likewise against the
// security type. A link no core can take is an error, so callers skip it.
func (c *Catalog) Place(ob *link.Outbound) (*Placed, error) {
	e, err := c.Outbound(ob.Type)
	if err != nil {
		return nil, err
	}
	return e.place(ob.Type, ob.Settings, ob.Security, ob.SecuritySettings)
}

func (e *Entry) place(typ string, settings map[string]any, sec string, secSettings map[string]any) (*Placed, error) {
	ts := e.Config.OutboundTypes[typ]
	if ts == nil {
		return nil, fmt.Errorf("core %s hosts no outbound type %q", e.Name, typ)
	}
	p := &Placed{Entry: e, Type: typ, Security: sec, schema: ts.SettingsSchema}
	p.settings = schema.Normalize(ts.SettingsSchema, settings)
	if err := schema.Validate(ts.SettingsSchema, p.settings); err != nil {
		return nil, fmt.Errorf("%s outbound on core %s: %w", typ, e.Name, err)
	}
	if sec != "" {
		st := e.Config.SecurityTypes[sec]
		if st == nil {
			return nil, fmt.Errorf("core %s cannot dial security %q", e.Name, sec)
		}
		p.secSchema = st.SettingsSchema
		p.secSettings = schema.Normalize(st.SettingsSchema, secSettings)
		if err := schema.Validate(st.SettingsSchema, p.secSettings); err != nil {
			return nil, fmt.Errorf("%s security on core %s: %w", sec, e.Name, err)
		}
	}
	return p, nil
}

// Server is where the outbound dials: its dialAddress and dialPort roles.
func (p *Placed) Server() (string, uint16) {
	return schema.RoleString(p.schema, p.settings, schema.RoleDialAddress),
		uint16(schema.RoleInt(p.schema, p.settings, schema.RoleDialPort))
}

// Relayed returns p dialling 127.0.0.1:port instead of its server, for a
// chained hop whose relay carries the connection on. The server's name moves
// where the address used to stand in for it: the security's serverName (TLS
// SNI and verification) and the transport's host, when they were left empty.
func (p *Placed) Relayed(port uint16) *Placed {
	host, _ := p.Server()
	q := *p
	q.settings = clone(p.settings)
	schema.SetRole(q.schema, q.settings, schema.RoleDialAddress, "127.0.0.1")
	schema.SetRole(q.schema, q.settings, schema.RoleDialPort, int(port))
	if _, ok := q.schema.Properties["host"]; ok && str(q.settings["host"]) == "" {
		q.settings["host"] = host
	}
	if q.secSchema != nil {
		q.secSettings = clone(p.secSettings)
		if schema.RoleString(q.secSchema, q.secSettings, schema.RoleServerName) == "" {
			schema.SetRole(q.secSchema, q.secSettings, schema.RoleServerName, host)
		}
	}
	return &q
}

// View is the outbound view tagged tag that the core's templates render.
func (p *Placed) View(tag string) *OutboundView {
	host, port := p.Server()
	v := &OutboundView{
		Tag: tag, Type: p.Type, Settings: p.settings,
		DialAddress: host, DialPort: int(port),
		template: p.Entry.Config.OutboundTypes[p.Type].Template,
	}
	if p.Security != "" {
		v.Security = SecurityView{Type: p.Security, Settings: p.secSettings, template: p.Entry.Config.SecurityTypes[p.Security].Template}
	}
	return v
}

func clone(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}
