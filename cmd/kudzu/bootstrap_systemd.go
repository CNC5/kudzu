package main

import (
	"flag"
	"fmt"
	"io"
	"kudzu/internal/config"
	"os"
	"path/filepath"
	"strings"

	"github.com/mattn/go-isatty"
)

const (
	systemdUnitPath   = "/etc/systemd/system/kudzu.service"
	systemdConfigDest = "/etc/kudzu/config.yaml"
	systemdBinPath    = "/usr/local/bin/kudzu"
)

const skeletonConfig = `xray_binary: /usr/local/bin/xray
trusttunnel_binary: /usr/local/bin/trusttunnel_client

listeners:
  http:
    listen: "127.0.0.1:8080"
  socks:
    listen: "127.0.0.1:1080"

subscriptions:
  - name: my-provider
    url: "https://example.com/your-subscription-url"

refresh_interval: 6h
cache_file: /etc/kudzu/cache.json
data_dir: /etc/kudzu
log_level: info
`

const unitTemplate = `[Unit]
Description=kudzu xray-core failover proxy client
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%s run --config %s
Restart=on-failure
RestartSec=5s
WorkingDirectory=%s
RuntimeDirectory=kudzu

[Install]
WantedBy=multi-user.target
`

func bootstrapSystemdCmd(args []string) {
	fs := flag.NewFlagSet("bootstrap systemd", flag.ExitOnError)
	root       := fs.String("root", "", "host root prefix (for installer container use: --root /host)")
	configPath := fs.String("config", "", "source config to install (omit to write a skeleton)")
	configDest := fs.String("config-dest", systemdConfigDest, "canonical config destination path")
	binPath    := fs.String("bin-path", systemdBinPath, "canonical binary install path")
	unitPath   := fs.String("unit-path", systemdUnitPath, "canonical unit file path")
	force      := fs.Bool("force", false, "overwrite an existing config without prompting")
	fs.Parse(args)

	if err := runBootstrapSystemd(*root, *configPath, *binPath, *configDest, *unitPath, *force); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}

	fmt.Println("Done. Next steps:")
	fmt.Println("")
	fmt.Println("  1. Enable and start kudzu:")
	fmt.Println("     sudo systemctl daemon-reload && sudo systemctl enable --now kudzu")
	fmt.Println("")
	if *configPath == "" {
		fmt.Println("  2. Edit", *configDest, "and add your subscription URLs, then restart:")
		fmt.Println("     sudo systemctl restart kudzu")
		fmt.Println("")
	}
	fmt.Println("  3. Check status:")
	fmt.Println("     sudo systemctl status kudzu")
	fmt.Println("     sudo journalctl -u kudzu -f")
}

// runBootstrapSystemd installs the binary, config, and systemd unit.
// root is prepended to all write paths; canonical paths (used in unit content) are unaffected.
// An existing config at the destination is preserved unless force is set or the
// user confirms an overwrite on an interactive terminal.
func runBootstrapSystemd(root, configSrc, binCanon, configCanon, unitCanon string, force bool) error {
	writeBin    := root + binCanon
	writeConfig := root + configCanon
	writeUnit   := root + unitCanon

	if configSrc != "" {
		cfg, err := config.Load(configSrc)
		if err != nil {
			return fmt.Errorf("load config %q: %w", configSrc, err)
		}
		if !filepath.IsAbs(cfg.XrayBinary) {
			fmt.Fprintf(os.Stderr, "warning: xray_binary is a relative path (%q).\n", cfg.XrayBinary)
			fmt.Fprintf(os.Stderr, "         When running as a systemd service it resolves relative to WorkingDirectory=%s.\n", filepath.Dir(configCanon))
			fmt.Fprintf(os.Stderr, "         Consider using an absolute path, e.g. /usr/local/bin/xray\n\n")
		}
		if confirmConfigWrite(writeConfig, force) {
			if err := installConfig(configSrc, writeConfig); err != nil {
				return fmt.Errorf("install config: %w", err)
			}
		}
	} else if confirmConfigWrite(writeConfig, force) {
		if err := writeSkeletonConfig(writeConfig); err != nil {
			return fmt.Errorf("write skeleton config: %w", err)
		}
	}

	if err := installBinary(writeBin); err != nil {
		return fmt.Errorf("install binary: %w", err)
	}

	// Unit content uses canonical (non-root-prefixed) paths — systemd reads
	// the unit on the host where these are the real paths.
	unit := fmt.Sprintf(unitTemplate, binCanon, configCanon, filepath.Dir(configCanon))
	if err := writeSystemdUnit(writeUnit, unit); err != nil {
		return fmt.Errorf("write unit file: %w", err)
	}
	return nil
}

func installBinary(destPath string) error {
	self, err := os.Executable()
	if err != nil {
		return fmt.Errorf("find self: %w", err)
	}
	src, err := os.Open(self)
	if err != nil {
		return fmt.Errorf("open self: %w", err)
	}
	defer src.Close()

	if err := os.MkdirAll(filepath.Dir(destPath), 0o755); err != nil {
		return fmt.Errorf("creating %s: %w", filepath.Dir(destPath), err)
	}
	tmp := destPath + ".kudzu.tmp"
	dst, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o755)
	if err != nil {
		return fmt.Errorf("create temp: %w", err)
	}
	if _, err := io.Copy(dst, src); err != nil {
		dst.Close()
		os.Remove(tmp)
		return fmt.Errorf("copy: %w", err)
	}
	if err := dst.Close(); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("close: %w", err)
	}
	if err := os.Rename(tmp, destPath); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("rename: %w", err)
	}
	fmt.Println("installed", destPath)
	return nil
}

// confirmConfigWrite decides whether an existing config at destPath may be
// overwritten. A missing file or --force allows the write outright. Otherwise,
// on an interactive terminal the user is prompted; with no TTY (e.g. the
// installer container) the existing config is kept.
func confirmConfigWrite(destPath string, force bool) bool {
	if _, err := os.Stat(destPath); err != nil {
		return true // does not exist (or unreadable) — safe to write
	}
	if force {
		return true
	}
	if !isatty.IsTerminal(os.Stdin.Fd()) {
		fmt.Printf("keeping existing config %s (use --force to overwrite)\n", destPath)
		return false
	}
	fmt.Fprintf(os.Stderr, "config %s already exists. overwrite? [y/N]: ", destPath)
	var ans string
	fmt.Fscan(os.Stdin, &ans)
	if strings.ToLower(strings.TrimSpace(ans)) != "y" {
		fmt.Println("keeping existing config", destPath)
		return false
	}
	return true
}

func installConfig(srcPath, destPath string) error {
	data, err := os.ReadFile(srcPath)
	if err != nil {
		return fmt.Errorf("read %s: %w", srcPath, err)
	}
	if err := os.MkdirAll(filepath.Dir(destPath), 0o755); err != nil {
		return fmt.Errorf("creating %s: %w", filepath.Dir(destPath), err)
	}
	tmp := destPath + ".kudzu.tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, destPath); err != nil {
		os.Remove(tmp)
		return err
	}
	fmt.Println("installed", destPath)
	return nil
}

func writeSkeletonConfig(destPath string) error {
	if err := os.MkdirAll(filepath.Dir(destPath), 0o755); err != nil {
		return fmt.Errorf("creating %s: %w", filepath.Dir(destPath), err)
	}
	tmp := destPath + ".kudzu.tmp"
	if err := os.WriteFile(tmp, []byte(skeletonConfig), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, destPath); err != nil {
		os.Remove(tmp)
		return err
	}
	fmt.Println("wrote skeleton config", destPath)
	return nil
}

func writeSystemdUnit(path, content string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("creating %s: %w", filepath.Dir(path), err)
	}
	tmp := path + ".kudzu.tmp"
	if err := os.WriteFile(tmp, []byte(content), 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	fmt.Println("wrote", path)
	return nil
}
