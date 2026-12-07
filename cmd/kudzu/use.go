package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"kudzu/internal/config"
	"kudzu/internal/link"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/mattn/go-isatty"
	"gopkg.in/yaml.v3"
)

const (
	etcConfigPath  = "/etc/kudzu/config.yaml"
	userConfigPath = ".config/kudzu/config.yaml" // relative to $HOME
)

func useCmd(args []string) {
	fs := flag.NewFlagSet("use", flag.ExitOnError)
	output := fs.String("output", "", "config file to write (default: /etc/kudzu/config.yaml if root, ~/.config/kudzu/config.yaml otherwise)")
	noTUI := fs.Bool("no-tui", false, "skip the interactive picker and write a config that uses every link")
	fs.Parse(args)

	if fs.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "usage: kudzu use [--output <path>] [--no-tui] <subscription-url|proxy-link>")
		fmt.Fprintln(os.Stderr, "")
		fmt.Fprintln(os.Stderr, "  subscription URL:  https://example.com/sub")
		fmt.Fprintln(os.Stderr, "  proxy link:        vless://uuid@host:443?security=tls")
		fmt.Fprintln(os.Stderr, "                     (vless, vmess, trojan, ss, tt)")
		os.Exit(1)
	}

	input := fs.Arg(0)
	outPath := resolveOutputPath(*output)

	isSub := strings.HasPrefix(input, "http://") || strings.HasPrefix(input, "https://")
	if !isSub {
		if _, err := link.ParseLink(input); err != nil {
			fmt.Fprintf(os.Stderr, "error: not a valid subscription URL or proxy link: %v\n", err)
			os.Exit(1)
		}
	}

	// Interactive path: fetch the subscription live and let the user pick which
	// links to keep, then merge the subscription + filter into config.
	if isSub && outPath != "-" && !*noTUI && isatty.IsTerminal(os.Stdout.Fd()) {
		useInteractive(input, outPath)
		return
	}

	// Build the new entry to add.
	var sub *config.SubscriptionConfig
	if isSub {
		s := defaultSubscription(input)
		sub = &s
	}

	// Stdout: always emit a fresh, standalone config (never merge a file).
	if outPath == "-" {
		cfg := &useConfigFile{}
		cfg.backfillDefaults(etcConfigPath)
		addEntry(cfg, sub, input, isSub)
		content, err := marshalUseConfig(cfg)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: build config: %v\n", err)
			os.Exit(1)
		}
		fmt.Print(content)
		return
	}

	// File path: merge into an existing config, preserving its settings.
	cfg := loadForMerge(outPath)
	refuseWithPools(cfg, outPath)
	cfg.backfillDefaults(outPath)
	addEntry(cfg, sub, input, isSub)

	content, err := marshalUseConfig(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: build config: %v\n", err)
		os.Exit(1)
	}
	if err := writeConfigAtomic(outPath, content); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	reportWritten(outPath)
}

// useInteractive fetches the subscription, runs the affinity picker, and merges
// the resulting subscription (with its filter) into outPath.
func useInteractive(url, outPath string) {
	sub := defaultSubscription(url)

	filt, confirmed, err := runUseTUI(sub)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	if !confirmed {
		fmt.Fprintln(os.Stderr, "aborted")
		os.Exit(0)
	}
	sub.Filter = filt

	cfg := loadForMerge(outPath)
	refuseWithPools(cfg, outPath)
	cfg.backfillDefaults(outPath)
	mergeSubscription(cfg, sub)

	content, err := marshalUseConfig(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: build config: %v\n", err)
		os.Exit(1)
	}
	if err := writeConfigAtomic(outPath, content); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	reportWritten(outPath)
}

func reportWritten(outPath string) {
	fmt.Println("wrote", outPath)
	fmt.Println("")
	fmt.Println("Run kudzu:")
	fmt.Println("  kudzu run")
}

// defaultSubscription builds the subscription entry used by the interactive
// path, mirroring the header defaults baked into the generated config.
func defaultSubscription(url string) config.SubscriptionConfig {
	return config.SubscriptionConfig{
		Name:      "default",
		URL:       url,
		UserAgent: "Happ/3.13.0",
		Headers: map[string]string{
			"X-Device-Os":     "Android",
			"X-Device-Locale": "en",
			"X-Device-Model":  "ELP-NX1",
			"X-Ver-Os":        "15",
			"X-Hwid":          generateHWID(),
			"X-Real-Ip":       "101.202.303.404",
			"X-Forwarded-For": "101.202.303.404",
		},
	}
}

// useConfigFile is a read/write view of the NodeConfig spec used by the `use` command. It
// carries every config field with omitempty on optionals so merged output stays
// clean, and round-trips refreshInterval as a string to sidestep time.Duration
// YAML handling. Blocks `use` never edits (probe) are kept as raw YAML nodes so
// a merge writes them back exactly as the user wrote them (pools and chain
// too: `use` refuses to merge into a config that has pools, see
// refuseWithPools).
type useConfigFile struct {
	Cores                yaml.Node                   `yaml:"cores,omitempty"`
	Listeners            yaml.Node                   `yaml:"listeners,omitempty"`
	Subscriptions        []config.SubscriptionConfig `yaml:"subscriptions,omitempty"`
	Links                []string                    `yaml:"links,omitempty"`
	Pools                yaml.Node                   `yaml:"pools,omitempty"`
	Chain                yaml.Node                   `yaml:"chain,omitempty"`
	RefreshInterval      string                      `yaml:"refreshInterval,omitempty"`
	CacheFile            string                      `yaml:"cacheFile,omitempty"`
	StallDetectionWindow int                         `yaml:"stallDetectionWindow,omitempty"`
	LogLevel             string                      `yaml:"logLevel,omitempty"`
	DataDir              string                      `yaml:"dataDir,omitempty"`
	ControlSocket        string                      `yaml:"controlSocket,omitempty"`
	Probe                yaml.Node                   `yaml:"probe,omitempty"`

	// docs are the file's manifest documents and node the NodeConfig among
	// them, written back around the merged spec so the envelope and any
	// inline Core/CoreConfig documents survive; nil for a new file.
	docs []*yaml.Node
	node *yaml.Node
}

// backfillDefaults fills only the settings the user hasn't set, so an existing
// config's listens and other tuning are preserved during a merge while a fresh
// config still gets sensible values.
func (cfg *useConfigFile) backfillDefaults(outPath string) {
	dir := filepath.Dir(outPath)
	// An existing listeners block is left alone.
	if cfg.Listeners.IsZero() {
		_ = cfg.Listeners.Encode(config.ListenersConfig{
			HTTP:  &config.ListenerConfig{Listen: "127.0.0.1:8080"},
			SOCKS: &config.ListenerConfig{Listen: "0.0.0.0:1080"},
		})
	}
	if cfg.RefreshInterval == "" {
		cfg.RefreshInterval = "6h"
	}
	if cfg.CacheFile == "" {
		cfg.CacheFile = filepath.Join(dir, "cache.json")
	}
	if cfg.DataDir == "" {
		cfg.DataDir = dir
	}
	if cfg.LogLevel == "" {
		cfg.LogLevel = "info"
	}
}

// loadForMerge reads outPath's NodeConfig spec into a write-view for
// merging. A missing or unparseable file yields an empty config (the caller
// starts fresh); a flat config from before manifests is refused, since a fresh
// one would lose its settings.
func loadForMerge(outPath string) *useConfigFile {
	data, err := os.ReadFile(outPath)
	if err != nil {
		return &useConfigFile{}
	}
	fresh := func(err error) *useConfigFile {
		fmt.Fprintf(os.Stderr, "warning: could not parse existing config %s (%v); writing a fresh config\n", outPath, err)
		return &useConfigFile{}
	}
	var docs []*yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader(data))
	for {
		n := &yaml.Node{}
		if err := dec.Decode(n); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return fresh(err)
		}
		docs = append(docs, n)
	}
	for _, d := range docs {
		if kind, _ := field(d, "kind"); kind == nil || kind.Value != config.KindNodeConfig {
			continue
		}
		var cfg useConfigFile
		if spec, _ := field(d, "spec"); spec != nil {
			if err := spec.Decode(&cfg); err != nil {
				return fresh(err)
			}
		}
		cfg.docs, cfg.node = docs, d
		return &cfg
	}
	if _, err := config.Parse(data); err != nil {
		fmt.Fprintf(os.Stderr, "error: %s: %v\n", outPath, err)
		os.Exit(1)
	}
	return fresh(fmt.Errorf("no %s document", config.KindNodeConfig))
}

// field returns the value node of key in a document's top-level mapping, and
// the mapping.
func field(doc *yaml.Node, key string) (*yaml.Node, *yaml.Node) {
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

// refuseWithPools exits when the config defines pools: `use` adds to the
// implicit default pool (top-level subscriptions and links), which a config
// with pools does not have, and which pool a new entry belongs in is the
// operator's call.
func refuseWithPools(cfg *useConfigFile, outPath string) {
	if cfg.Pools.IsZero() {
		return
	}
	fmt.Fprintf(os.Stderr, "error: %s defines pools; add the subscription or link to a pool by hand (see `kudzu explain spec.pools`)\n", outPath)
	os.Exit(1)
}

func addEntry(cfg *useConfigFile, sub *config.SubscriptionConfig, rawLink string, isSub bool) {
	if isSub {
		mergeSubscription(cfg, *sub)
	} else {
		mergeLink(cfg, rawLink)
	}
}

// mergeSubscription adds sub, matching an existing entry by URL. An identical
// entry is a no-op; a differing one prompts for replacement (defaulting to
// replace).
func mergeSubscription(cfg *useConfigFile, sub config.SubscriptionConfig) {
	for i, existing := range cfg.Subscriptions {
		if existing.URL != sub.URL {
			continue
		}
		if reflect.DeepEqual(existing, sub) {
			fmt.Fprintf(os.Stderr, "subscription %s already present; no change\n", sub.URL)
			return
		}
		if confirmReplace(fmt.Sprintf("subscription %s already exists with different settings. replace?", sub.URL)) {
			cfg.Subscriptions[i] = sub
		} else {
			fmt.Fprintln(os.Stderr, "keeping existing subscription", sub.URL)
		}
		return
	}
	cfg.Subscriptions = append(cfg.Subscriptions, sub)
}

// mergeLink appends a bare proxy link, deduplicating by exact string.
func mergeLink(cfg *useConfigFile, rawLink string) {
	for _, l := range cfg.Links {
		if l == rawLink {
			fmt.Fprintln(os.Stderr, "link already present; no change")
			return
		}
	}
	cfg.Links = append(cfg.Links, rawLink)
}

// confirmReplace prompts for a yes/no decision defaulting to yes. With no TTY it
// returns true so non-interactive merges resolve conflicts by replacing.
func confirmReplace(prompt string) bool {
	if !isatty.IsTerminal(os.Stdin.Fd()) {
		return true
	}
	fmt.Fprintf(os.Stderr, "%s [Y/n]: ", prompt)
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	ans := strings.ToLower(strings.TrimSpace(line))
	return ans == "" || ans == "y" || ans == "yes"
}

// marshalUseConfig writes cfg as the NodeConfig's spec: into the documents it
// was read from, or as a new manifest.
func marshalUseConfig(cfg *useConfigFile) (string, error) {
	if cfg.node == nil {
		out, err := marshalYAML(struct {
			APIVersion string `yaml:"apiVersion"`
			Kind       string `yaml:"kind"`
			Metadata   struct {
				Name string `yaml:"name"`
			} `yaml:"metadata"`
			Spec *useConfigFile `yaml:"spec"`
		}{APIVersion: config.APIVersion, Kind: config.KindNodeConfig, Metadata: struct {
			Name string `yaml:"name"`
		}{Name: "kudzu"}, Spec: cfg})
		return string(out), err
	}
	spec := &yaml.Node{}
	if err := spec.Encode(cfg); err != nil {
		return "", err
	}
	if old, m := field(cfg.node, "spec"); old != nil {
		*old = *spec
	} else if m != nil {
		m.Content = append(m.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: "spec"}, spec)
	}
	var parts []string
	for _, d := range cfg.docs {
		out, err := marshalYAML(d)
		if err != nil {
			return "", err
		}
		parts = append(parts, string(out))
	}
	return strings.Join(parts, "---\n"), nil
}

// marshalYAML encodes v with two-space indentation, as configs are written by
// hand.
func marshalYAML(v any) ([]byte, error) {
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

func writeConfigAtomic(outPath, content string) error {
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		return fmt.Errorf("create dir: %w", err)
	}
	tmp := outPath + ".kudzu.tmp"
	if err := os.WriteFile(tmp, []byte(content), 0o600); err != nil {
		return fmt.Errorf("write config: %w", err)
	}
	if err := os.Rename(tmp, outPath); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("install config: %w", err)
	}
	return nil
}

func resolveOutputPath(flag string) string {
	if flag != "" {
		return flag
	}
	if os.Getuid() == 0 {
		return etcConfigPath
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return etcConfigPath
	}
	return filepath.Join(home, userConfigPath)
}

func generateHWID() string {
	b := make([]byte, 8)
	rand.Read(b)
	return hex.EncodeToString(b)
}
