package main

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"kudzu/internal/config"
	"kudzu/internal/cores"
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
	visibility := fs.String("visibility", "", "network visibility profile for a new config (asked on a terminal otherwise): "+visibilityNames())
	fs.Parse(args)

	if fs.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "usage: kudzu use [--output <path>] [--no-tui] [--visibility <profile>] <subscription-url|proxy-link>")
		fmt.Fprintln(os.Stderr, "")
		fmt.Fprintln(os.Stderr, "  subscription URL:  https://example.com/sub")
		fmt.Fprintln(os.Stderr, "  proxy link:        vless://uuid@host:443?security=tls")
		if cat, err := cores.Load(config.CoresConfig{}); err == nil {
			fmt.Fprintf(os.Stderr, "                     (%s)\n", strings.Join(cat.Schemes(), ", "))
		}
		os.Exit(1)
	}

	input := fs.Arg(0)
	outPath := resolveOutputPath(*output)
	cat := useCatalog(outPath)

	isSub := strings.HasPrefix(input, "http://") || strings.HasPrefix(input, "https://")
	if !isSub {
		if _, err := cat.ParseLink(input); err != nil {
			fmt.Fprintf(os.Stderr, "error: not a valid subscription URL or proxy link: %v\n", err)
			os.Exit(1)
		}
	}

	// Interactive path: fetch the subscription live and let the user pick which
	// links to keep, then merge the subscription + filter into config.
	if isSub && outPath != "-" && !*noTUI && isatty.IsTerminal(os.Stdout.Fd()) {
		useInteractive(input, outPath, cat, *visibility)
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
		pickVisibility(cfg, *visibility)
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
	pickVisibility(cfg, *visibility)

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
func useInteractive(url, outPath string, cat *cores.Catalog, visibility string) {
	sub := defaultSubscription(url)

	filt, confirmed, err := runUseTUI(sub, cat)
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
	pickVisibility(cfg, visibility)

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

// pickVisibility sets the network visibility profile of a new config (one
// not read from a file) from flagValue or the operator's answer; an existing
// config only changes with the flag.
func pickVisibility(cfg *useConfigFile, flagValue string) {
	if cfg.ed != nil && flagValue == "" {
		return
	}
	v, err := chooseVisibility(flagValue)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	if v != "" {
		setVisibility(&cfg.Diagnostics, v)
	}
}

// useCatalog is the core catalog that parses links for the config at
// outPath: its cores, else (no such file, or "-") the compiled-in ones.
func useCatalog(outPath string) *cores.Catalog {
	cc := config.CoresConfig{}
	if outPath != "-" {
		if cfg, err := config.LoadRaw(outPath); err == nil {
			cc = cfg.Cores
		}
	}
	cat, err := cores.Load(cc)
	if err != nil && (len(cc.Files) > 0 || len(cc.Inline) > 0) {
		fmt.Fprintf(os.Stderr, "warning: %s: cores: %v; parsing links with the built-in cores\n", outPath, err)
		cat, err = cores.Load(config.CoresConfig{})
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: cores: %v\n", err)
		os.Exit(1)
	}
	return cat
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
// a merge writes them back exactly as the user wrote them (pools and chains
// too: `use` refuses to merge into a config that has pools, see
// refuseWithPools).
type useConfigFile struct {
	Cores                yaml.Node                   `yaml:"cores,omitempty"`
	Listeners            yaml.Node                   `yaml:"listeners,omitempty"`
	Subscriptions        []config.SubscriptionConfig `yaml:"subscriptions,omitempty"`
	Links                []string                    `yaml:"links,omitempty"`
	Pools                yaml.Node                   `yaml:"pools,omitempty"`
	Chains               yaml.Node                   `yaml:"chains,omitempty"`
	RefreshInterval      string                      `yaml:"refreshInterval,omitempty"`
	CacheFile            string                      `yaml:"cacheFile,omitempty"`
	StallDetectionWindow int                         `yaml:"stallDetectionWindow,omitempty"`
	LogLevel             string                      `yaml:"logLevel,omitempty"`
	DataDir              string                      `yaml:"dataDir,omitempty"`
	ControlSocket        string                      `yaml:"controlSocket,omitempty"`
	Probe                yaml.Node                   `yaml:"probe,omitempty"`
	Diagnostics          yaml.Node                   `yaml:"diagnostics,omitempty"`

	// ed is the file the spec was read from, written back around the merged
	// spec so the envelope and any inline Core/CoreConfig documents survive;
	// nil for a new file.
	ed *config.Editable
}

// backfillDefaults fills only the settings the user hasn't set, so an existing
// config's listens and other tuning are preserved during a merge while a fresh
// config still gets sensible values.
func (cfg *useConfigFile) backfillDefaults(outPath string) {
	dir := filepath.Dir(outPath)
	// An existing listeners block is left alone. A new one spells out the
	// listeners the daemon defaults to, minus the route an implicit chain gets.
	if cfg.Listeners.IsZero() {
		var d config.Config
		d.Defaults()
		for i := range d.Listeners {
			d.Listeners[i].Route = ""
		}
		_ = cfg.Listeners.Encode(d.Listeners)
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
// starts fresh); a file without a NodeConfig is refused, since a fresh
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
	ed, err := config.ParseEditable(data)
	if errors.Is(err, config.ErrNoNodeConfig) {
		if _, err := config.Parse(data); err != nil {
			fmt.Fprintf(os.Stderr, "error: %s: %v\n", outPath, err)
			os.Exit(1)
		}
		return fresh(err)
	} else if err != nil {
		return fresh(err)
	}
	var cfg useConfigFile
	if err := ed.Spec().Decode(&cfg); err != nil {
		return fresh(err)
	}
	cfg.ed = ed
	return &cfg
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
	ed := cfg.ed
	if ed == nil {
		ed = config.NewEditable("kudzu")
	}
	spec := &yaml.Node{}
	if err := spec.Encode(cfg); err != nil {
		return "", err
	}
	ed.SetSpec(spec)
	out, err := ed.Marshal()
	return string(out), err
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
