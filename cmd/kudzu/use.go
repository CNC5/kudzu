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
)

const (
	etcConfigPath  = "/etc/kudzu/config.yaml"
	userConfigPath = ".config/kudzu/config.yaml" // relative to $HOME
)

func useCmd(args []string) {
	fs := flag.NewFlagSet("use", flag.ExitOnError)
	output := fs.String("output", "", "config file to write (default: /etc/kudzu/config.yaml if root, ~/.config/kudzu/config.yaml otherwise)")
	fs.Parse(args)

	if fs.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "usage: kudzu use [--output <path>] <subscription-url|proxy-link>")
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
