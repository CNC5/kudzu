package main

import (
	"flag"
	"fmt"
	"io"
	"kudzu/internal/config"
	"os"
	"path/filepath"
)

const (
	systemdUnitPath   = "/etc/systemd/system/kudzu.service"
	systemdConfigDest = "/etc/kudzu/config.yaml"
	systemdBinPath    = "/usr/local/bin/kudzu"
)

const skeletonConfig = `xray_binary: /usr/local/bin/xray

listen:
  http: "127.0.0.1:8080"
  socks5: "0.0.0.0:1080"

subscriptions:
  - name: my-provider
    url: "https://example.com/your-subscription-url"

refresh_interval: 6h
cache_file: /etc/kudzu/cache.json
data_dir: /etc/kudzu
log_level: info
`

const unitTemplate = `[Unit]
Description=kudzu xray-core load-balancing proxy client
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%s run --config %s
Restart=on-failure
RestartSec=5s
WorkingDirectory=%s

[Install]
WantedBy=multi-user.target
`

func bootstrapSystemdCmd(args []string) {
	fs := flag.NewFlagSet("bootstrap systemd", flag.ExitOnError)
	configPath := fs.String("config", "", "source config to install (omit to write a skeleton)")
	configDest := fs.String("config-dest", systemdConfigDest, "where to install the config")
	binPath := fs.String("bin-path", systemdBinPath, "where to install the kudzu binary")
	unitPath := fs.String("unit-path", systemdUnitPath, "where to write the systemd unit file")
	fs.Parse(args)

	if *configPath != "" {
		cfg, err := config.Load(*configPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: load config %q: %v\n", *configPath, err)
			os.Exit(1)
		}
		if !filepath.IsAbs(cfg.XrayBinary) {
			fmt.Fprintf(os.Stderr, "warning: xray_binary is a relative path (%q).\n", cfg.XrayBinary)
			fmt.Fprintf(os.Stderr, "         When running as a systemd service it resolves relative to WorkingDirectory=%s.\n", filepath.Dir(*configDest))
			fmt.Fprintf(os.Stderr, "         Consider using an absolute path, e.g. /usr/local/bin/xray\n\n")
		}
		if err := installConfig(*configPath, *configDest); err != nil {
			fmt.Fprintf(os.Stderr, "error: install config: %v\n", err)
			os.Exit(1)
		}
	} else {
		if err := writeSkeletonConfig(*configDest); err != nil {
			fmt.Fprintf(os.Stderr, "error: write skeleton config: %v\n", err)
			os.Exit(1)
		}
	}

	if err := installBinary(*binPath); err != nil {
		fmt.Fprintf(os.Stderr, "error: install binary: %v\n", err)
		os.Exit(1)
	}

	unit := fmt.Sprintf(unitTemplate, *binPath, *configDest, filepath.Dir(*configDest))
	if err := writeSystemdUnit(*unitPath, unit); err != nil {
		fmt.Fprintf(os.Stderr, "error: write unit file: %v\n", err)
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

func installConfig(srcPath, destPath string) error {
	data, err := os.ReadFile(srcPath)
	if err != nil {
		return fmt.Errorf("read %s: %w", srcPath, err)
	}
	if err := os.MkdirAll(filepath.Dir(destPath), 0o755); err != nil {
		return fmt.Errorf("creating %s: %w", filepath.Dir(destPath), err)
	}
	tmp := destPath + ".kudzu.tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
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
	if err := os.WriteFile(tmp, []byte(skeletonConfig), 0o644); err != nil {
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
