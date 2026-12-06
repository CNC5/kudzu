package cores

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"strconv"
	"strings"
	"text/template"
	"time"

	"gopkg.in/yaml.v3"

	"kudzu/internal/cores/schema"
)

// APIVersion is the manifest version this kudzu reads.
const APIVersion = "kudzu/v1alpha1"

// Manifest kinds. A Core says how to get and boot a binary; a CoreConfig
// says how its config renders and which outbound types it hosts.
const (
	KindCore       = "Core"
	KindCoreConfig = "CoreConfig"
)

// CoreSpec is a Core manifest's spec.
type CoreSpec struct {
	Version string `yaml:"version"`
	// Platforms maps GOOS/GOARCH to the release's name for the arch and,
	// optionally, the asset's pinned sha256.
	Platforms map[string]PlatformAsset `yaml:"platforms"`
	Source    Source                   `yaml:"source"`
	Boot      Boot                     `yaml:"boot"`
}

// PlatformAsset is one platform's asset.
type PlatformAsset struct {
	Arch   string `yaml:"arch"`
	SHA256 string `yaml:"sha256,omitempty"`
}

// Source is where the release asset comes from. URL and Archive.Member are
// templates over .Version, .OS and .Arch; Digest.URL also gets .URL (the
// asset's).
type Source struct {
	URL     string  `yaml:"url"`
	Digest  *Digest `yaml:"digest,omitempty"`
	Archive Archive `yaml:"archive"`
}

// Digest is a published digest file for the asset.
type Digest struct {
	URL string `yaml:"url"`
	// Format is xray-dgst ("SHA2-256= <hex>" lines) or sha256sum
	// ("<hex>  <name>" lines).
	Format string `yaml:"format"`
}

// Archive is how the binary sits in the asset.
type Archive struct {
	// Format is zip, tar.gz or raw (the asset is the binary).
	Format string `yaml:"format"`
	// Member is the binary's path inside a zip or tar.gz.
	Member string `yaml:"member,omitempty"`
}

// Boot is how a unit runs the binary.
type Boot struct {
	// Args and Env values are templates over .Version and .Paths.
	Args   []string          `yaml:"args"`
	Env    map[string]string `yaml:"env,omitempty"`
	Config BootConfig        `yaml:"config"`
	Stop   Stop              `yaml:"stop,omitempty"`
}

// BootConfig is the rendered config file.
type BootConfig struct {
	File string `yaml:"file"`
	// Format is json (checked and indented) or text.
	Format string `yaml:"format"`
}

// Stop is how a unit stops the binary: Signal, then SIGKILL after Timeout.
type Stop struct {
	Signal  string `yaml:"signal,omitempty"`
	Timeout string `yaml:"timeout,omitempty"`
}

// CoreConfigSpec is a CoreConfig manifest's spec.
type CoreConfigSpec struct {
	Core string `yaml:"core"`
	// CoreVersions is the Core versions this config renders for: ">=X.Y".
	CoreVersions  string               `yaml:"coreVersions,omitempty"`
	SecurityTypes map[string]*TypeSpec `yaml:"securityTypes,omitempty"`
	OutboundTypes map[string]*TypeSpec `yaml:"outboundTypes"`
	// Routing renders the one route from the ingress to the outbound.
	Routing TemplateRef `yaml:"routing"`
	// Ingress renders the SOCKS5 listener (username/password, CONNECT and
	// UDP ASSOCIATE) kudzu hands the unit its flows on.
	Ingress TemplateRef `yaml:"ingress"`
	// Templates define "document" and every template named above.
	Templates string `yaml:"templates"`
}

// TypeSpec is an outbound or security type the core hosts.
type TypeSpec struct {
	Description    string         `yaml:"description,omitempty"`
	SettingsSchema *schema.Schema `yaml:"settingsSchema"`
	Template       string         `yaml:"template"`
}

// TemplateRef names a template.
type TemplateRef struct {
	Template string `yaml:"template"`
}

// header is a manifest document's envelope.
type header struct {
	APIVersion string `yaml:"apiVersion"`
	Kind       string `yaml:"kind"`
	Metadata   struct {
		Name string `yaml:"name"`
	} `yaml:"metadata"`
	Spec yaml.Node `yaml:"spec"`
}

var nameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ParseManifests reads every Core and CoreConfig in a multi-document YAML
// stream, keyed by metadata.name. Unknown fields are errors.
func ParseManifests(raw []byte) (map[string]*CoreSpec, map[string]*CoreConfigSpec, error) {
	cs := map[string]*CoreSpec{}
	ccs := map[string]*CoreConfigSpec{}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	for i := 1; ; i++ {
		var h header
		err := dec.Decode(&h)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, nil, fmt.Errorf("document %d: %w", i, err)
		}
		if h.APIVersion == "" && h.Kind == "" {
			continue // an empty document
		}
		if h.APIVersion != APIVersion {
			return nil, nil, fmt.Errorf("document %d: apiVersion %q, want %s", i, h.APIVersion, APIVersion)
		}
		name := h.Metadata.Name
		if !nameRE.MatchString(name) {
			return nil, nil, fmt.Errorf("document %d: metadata.name %q: want a lowercase DNS label", i, name)
		}
		switch h.Kind {
		case KindCore:
			var s CoreSpec
			if err := decodeStrict(&h.Spec, &s); err != nil {
				return nil, nil, fmt.Errorf("core %q: spec: %w", name, err)
			}
			if err := s.validate(); err != nil {
				return nil, nil, fmt.Errorf("core %q: %w", name, err)
			}
			if cs[name] != nil {
				return nil, nil, fmt.Errorf("core %q defined twice", name)
			}
			cs[name] = &s
		case KindCoreConfig:
			var s CoreConfigSpec
			if err := decodeStrict(&h.Spec, &s); err != nil {
				return nil, nil, fmt.Errorf("coreconfig %q: spec: %w", name, err)
			}
			if err := s.validate(); err != nil {
				return nil, nil, fmt.Errorf("coreconfig %q: %w", name, err)
			}
			if ccs[name] != nil {
				return nil, nil, fmt.Errorf("coreconfig %q defined twice", name)
			}
			ccs[name] = &s
		default:
			return nil, nil, fmt.Errorf("document %d: kind %q, want %s or %s", i, h.Kind, KindCore, KindCoreConfig)
		}
	}
	return cs, ccs, nil
}

// decodeStrict decodes n into v refusing unknown fields, which
// yaml.Node.Decode alone does not.
func decodeStrict(n *yaml.Node, v any) error {
	b, err := yaml.Marshal(n)
	if err != nil {
		return err
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(v); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

var (
	platformRE = regexp.MustCompile(`^[a-z0-9]+/[a-z0-9]+$`)
	sha256RE   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func (s *CoreSpec) validate() error {
	if s.Version == "" {
		return errors.New("spec.version: required")
	}
	if len(s.Platforms) == 0 {
		return errors.New("spec.platforms: at least one platform")
	}
	for p, pl := range s.Platforms {
		if !platformRE.MatchString(p) {
			return fmt.Errorf("spec.platforms.%s: want GOOS/GOARCH", p)
		}
		if pl.Arch == "" {
			return fmt.Errorf("spec.platforms.%s.arch: required", p)
		}
		if pl.SHA256 != "" && !sha256RE.MatchString(pl.SHA256) {
			return fmt.Errorf("spec.platforms.%s.sha256: want 64 lowercase hex digits", p)
		}
	}
	if !strings.HasPrefix(s.Source.URL, "https://") {
		return errors.New("spec.source.url: must be an https:// URL")
	}
	if _, err := template.New("").Option("missingkey=error").Parse(s.Source.URL); err != nil {
		return fmt.Errorf("spec.source.url: %w", err)
	}
	if d := s.Source.Digest; d != nil {
		if !strings.HasPrefix(d.URL, "https://") && !strings.HasPrefix(d.URL, "{{") {
			return errors.New("spec.source.digest.url: must be an https:// URL")
		}
		if d.Format != "xray-dgst" && d.Format != "sha256sum" {
			return fmt.Errorf("spec.source.digest.format %q: want xray-dgst or sha256sum", d.Format)
		}
	}
	switch a := s.Source.Archive; a.Format {
	case "zip", "tar.gz":
		if a.Member == "" {
			return fmt.Errorf("spec.source.archive.member: required for %s", a.Format)
		}
	case "raw":
		if a.Member != "" {
			return errors.New("spec.source.archive.member: a raw asset has no members")
		}
	default:
		return fmt.Errorf("spec.source.archive.format %q: want zip, tar.gz or raw", a.Format)
	}
	b := s.Boot
	f := b.Config.File
	if f == "" || f != path.Base(f) || f == "." || f == ".." {
		return fmt.Errorf("spec.boot.config.file %q: want a plain file name", f)
	}
	if b.Config.Format != "json" && b.Config.Format != "text" {
		return fmt.Errorf("spec.boot.config.format %q: want json or text", b.Config.Format)
	}
	for i, a := range b.Args {
		if _, err := template.New("").Parse(a); err != nil {
			return fmt.Errorf("spec.boot.args[%d]: %w", i, err)
		}
	}
	for k, v := range b.Env {
		if k == "" || strings.ContainsAny(k, "=\x00") {
			return fmt.Errorf("spec.boot.env: bad name %q", k)
		}
		if _, err := template.New("").Parse(v); err != nil {
			return fmt.Errorf("spec.boot.env.%s: %w", k, err)
		}
	}
	if b.Stop.Signal != "" && signalByName(b.Stop.Signal) == nil {
		return fmt.Errorf("spec.boot.stop.signal %q: want TERM, INT, HUP, QUIT or KILL", b.Stop.Signal)
	}
	if b.Stop.Timeout != "" {
		if d, err := time.ParseDuration(b.Stop.Timeout); err != nil || d <= 0 {
			return fmt.Errorf("spec.boot.stop.timeout %q: want a positive duration", b.Stop.Timeout)
		}
	}
	return nil
}

func (s *CoreConfigSpec) validate() error {
	if !nameRE.MatchString(s.Core) {
		return fmt.Errorf("spec.core %q: want a core name", s.Core)
	}
	if s.CoreVersions != "" {
		if _, err := parseConstraint(s.CoreVersions); err != nil {
			return fmt.Errorf("spec.coreVersions: %w", err)
		}
	}
	if len(s.OutboundTypes) == 0 {
		return errors.New("spec.outboundTypes: at least one type")
	}
	for kind, types := range map[string]map[string]*TypeSpec{"outboundTypes": s.OutboundTypes, "securityTypes": s.SecurityTypes} {
		for name, t := range types {
			if t == nil {
				return fmt.Errorf("spec.%s.%s: empty", kind, name)
			}
			if err := schema.Check(t.SettingsSchema); err != nil {
				return fmt.Errorf("spec.%s.%s.settingsSchema: %w", kind, name, err)
			}
			if t.Template == "" {
				return fmt.Errorf("spec.%s.%s.template: required", kind, name)
			}
		}
	}
	for name, t := range s.OutboundTypes {
		ps := t.SettingsSchema.Properties
		if !hasRole(ps, schema.RoleDialAddress) || !hasRole(ps, schema.RoleDialPort) {
			return fmt.Errorf("spec.outboundTypes.%s: the schema must give the dialAddress and dialPort roles, which a chained hop rewrites", name)
		}
	}
	if s.Routing.Template == "" {
		return errors.New("spec.routing.template: required")
	}
	if s.Ingress.Template == "" {
		return errors.New("spec.ingress.template: required")
	}
	t, err := parseTemplates(s.Templates)
	if err != nil {
		return fmt.Errorf("spec.templates: %w", err)
	}
	need := []string{"document", s.Routing.Template, s.Ingress.Template}
	for _, ts := range []map[string]*TypeSpec{s.OutboundTypes, s.SecurityTypes} {
		for _, x := range ts {
			need = append(need, x.Template)
		}
	}
	for _, n := range need {
		if t.Lookup(n) == nil {
			return fmt.Errorf("spec.templates: no template %q", n)
		}
	}
	return nil
}

func hasRole(ps map[string]*schema.Schema, role string) bool {
	for _, p := range ps {
		if p.Role == role {
			return true
		}
	}
	return false
}

// constraint is a minimum version.
type constraint [3]int

// parseConstraint reads ">=X[.Y[.Z]]".
func parseConstraint(s string) (constraint, error) {
	v, ok := strings.CutPrefix(strings.TrimSpace(s), ">=")
	if !ok {
		return constraint{}, fmt.Errorf("%q: want >=X.Y", s)
	}
	c, err := parseVersion(strings.TrimSpace(v))
	if err != nil {
		return constraint{}, fmt.Errorf("%q: %w", s, err)
	}
	return c, nil
}

// parseVersion reads [v]X[.Y[.Z]], ignoring any -pre or +build suffix.
func parseVersion(s string) (constraint, error) {
	s = strings.TrimPrefix(s, "v")
	if i := strings.IndexAny(s, "-+"); i >= 0 {
		s = s[:i]
	}
	parts := strings.Split(s, ".")
	if len(parts) > 3 || s == "" {
		return constraint{}, fmt.Errorf("version %q: want X.Y.Z", s)
	}
	var c constraint
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return constraint{}, fmt.Errorf("version %q: want X.Y.Z", s)
		}
		c[i] = n
	}
	return c, nil
}

// admits reports whether version satisfies c.
func (c constraint) admits(version string) bool {
	v, err := parseVersion(version)
	if err != nil {
		return false
	}
	for i := range c {
		if v[i] != c[i] {
			return v[i] > c[i]
		}
	}
	return true
}
