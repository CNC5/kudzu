package main

import (
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"kudzu/internal/config"
	"kudzu/internal/link"
	"os"
	"path/filepath"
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
	// links to keep, then write the subscription + filter to config.
	if isSub && outPath != "-" && !*noTUI && isatty.IsTerminal(os.Stdout.Fd()) {
		useInteractive(input, outPath)
		return
	}

	if outPath == "-" {
		fmt.Print(buildUseConfig(input, isSub, ""))
		return
	}

	if fileHasEntries(outPath) {
		fmt.Fprintf(os.Stderr, "config at %s already has entries. overwrite? [y/N]: ", outPath)
		var ans string
		fmt.Fscan(os.Stdin, &ans)
		if strings.ToLower(strings.TrimSpace(ans)) != "y" {
			fmt.Fprintln(os.Stderr, "aborted")
			os.Exit(0)
		}
	}

	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "error: create dir: %v\n", err)
		os.Exit(1)
	}

	content := buildUseConfig(input, isSub, outPath)
	tmp := outPath + ".kudzu.tmp"
	if err := os.WriteFile(tmp, []byte(content), 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "error: write config: %v\n", err)
		os.Exit(1)
	}
	if err := os.Rename(tmp, outPath); err != nil {
		os.Remove(tmp)
		fmt.Fprintf(os.Stderr, "error: install config: %v\n", err)
		os.Exit(1)
	}

	fmt.Println("wrote", outPath)
	fmt.Println("")
	fmt.Println("Run kudzu:")
	fmt.Println("  kudzu run")
}

// useInteractive fetches the subscription, runs the affinity picker, and writes
// the resulting subscription (with its filter) to outPath.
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

	if fileHasEntries(outPath) {
		fmt.Fprintf(os.Stderr, "config at %s already has entries. overwrite? [y/N]: ", outPath)
		var ans string
		fmt.Fscan(os.Stdin, &ans)
		if strings.ToLower(strings.TrimSpace(ans)) != "y" {
			fmt.Fprintln(os.Stderr, "aborted")
			os.Exit(0)
		}
	}

	content, err := marshalUseConfig(sub, outPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: build config: %v\n", err)
		os.Exit(1)
	}
	if err := writeConfigAtomic(outPath, content); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	fmt.Println("wrote", outPath)
	fmt.Println("")
	fmt.Println("Run kudzu:")
	fmt.Println("  kudzu run")
}

// defaultSubscription builds the subscription entry used by the interactive
// path, mirroring the header defaults baked into subConfigTemplate.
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

// useConfigFile is a write-only view of the config used by the interactive path.
// It has omitempty on optional fields so the emitted YAML stays clean, and
// serializes the subscription's nested filter via config.SubscriptionConfig.
type useConfigFile struct {
	XrayBinary      string                      `yaml:"xray_binary,omitempty"`
	Listen          config.ListenConfig         `yaml:"listen"`
	Subscriptions   []config.SubscriptionConfig `yaml:"subscriptions"`
	RefreshInterval string                      `yaml:"refresh_interval,omitempty"`
	CacheFile       string                      `yaml:"cache_file,omitempty"`
	DataDir         string                      `yaml:"data_dir,omitempty"`
	LogLevel        string                      `yaml:"log_level,omitempty"`
}

func marshalUseConfig(sub config.SubscriptionConfig, outPath string) (string, error) {
	dir := filepath.Dir(outPath)
	cfg := useConfigFile{
		Listen:          config.ListenConfig{HTTP: "127.0.0.1:8080", SOCKS5: "0.0.0.0:1080"},
		Subscriptions:   []config.SubscriptionConfig{sub},
		RefreshInterval: "6h",
		CacheFile:       filepath.Join(dir, "cache.json"),
		DataDir:         dir,
		LogLevel:        "info",
	}
	if os.Getuid() == 0 {
		cfg.XrayBinary = "/usr/local/bin/xray"
	}
	out, err := yaml.Marshal(cfg)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func writeConfigAtomic(outPath, content string) error {
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		return fmt.Errorf("create dir: %w", err)
	}
	tmp := outPath + ".kudzu.tmp"
	if err := os.WriteFile(tmp, []byte(content), 0o644); err != nil {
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

func fileHasEntries(path string) bool {
	cfg, err := config.Load(path)
	if err != nil {
		return false
	}
	return len(cfg.Subscriptions) > 0 || len(cfg.Links) > 0
}

const subConfigTemplate = `listen:
  http: "127.0.0.1:8080"
  socks5: "0.0.0.0:1080"

subscriptions:
  - name: default
    url: "%s"
    user_agent: "Happ/3.13.0"
    headers:
      X-Device-Os: Android
      X-Device-Locale: en
      X-Device-Model: ELP-NX1
      X-Ver-Os: "15"
      X-Hwid: %s
      X-Real-Ip: 101.202.303.404
      X-Forwarded-For: 101.202.303.404

refresh_interval: 6h
cache_file: %s
data_dir: %s
log_level: info
`

const linkConfigTemplate = `listen:
  http: "127.0.0.1:8080"
  socks5: "0.0.0.0:1080"

links:
  - "%s"

cache_file: %s
data_dir: %s
log_level: info
`

func generateHWID() string {
	b := make([]byte, 8)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func buildUseConfig(input string, isSub bool, outPath string) string {
	dir := filepath.Dir(outPath)
	if outPath == "" {
		dir = "/etc/kudzu"
	}
	cacheFile := filepath.Join(dir, "cache.json")
	dataDir := dir

	var prefix string
	if os.Getuid() == 0 {
		prefix = "xray_binary: /usr/local/bin/xray\n\n"
	}

	if isSub {
		return prefix + fmt.Sprintf(subConfigTemplate, input, generateHWID(), cacheFile, dataDir)
	}
	return prefix + fmt.Sprintf(linkConfigTemplate, input, cacheFile, dataDir)
}
