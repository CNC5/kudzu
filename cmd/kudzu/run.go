package main

import (
	"context"
	"flag"
	"fmt"
	"kudzu/internal/config"
	"kudzu/internal/cores"
	"kudzu/internal/daemon"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
)

func runCmd(args []string) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	configPath := fs.String("config", "", "path to config file")
	fs.Parse(args)

	if *configPath == "" {
		*configPath = discoverConfig()
	}
	if *configPath == "" {
		fmt.Fprintln(os.Stderr, "error: no config file found; use --config or run: kudzu use <subscription-url>")
		os.Exit(1)
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		slog.Error("failed to load config", "path", *configPath, "err", err)
		os.Exit(1)
	}

	setupLogging(cfg.LogLevel)

	if err := cfg.Validate(); err != nil {
		slog.Error("invalid config", "err", err)
		os.Exit(1)
	}
	if err := useOwnBundle(); err != nil {
		slog.Error("bundle", "err", err)
		os.Exit(1)
	}
	cat, err := cores.Load(cfg.Cores)
	if err != nil {
		slog.Error("invalid cores", "err", err)
		os.Exit(1)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		sig := <-sigs
		slog.Info("shutdown signal received", "signal", sig)
		cancel()
	}()

	d := daemon.New(cfg, *configPath, cfg.ControlSocketPath(), cat)
	if err := d.Run(ctx); err != nil {
		slog.Error("daemon error", "err", err)
		os.Exit(1)
	}
}

func discoverConfig() string {
	candidates := []string{"/etc/kudzu/config.yaml"}
	if home, err := os.UserHomeDir(); err == nil {
		candidates = append(candidates, filepath.Join(home, ".config", "kudzu", "config.yaml"))
	}
	for _, p := range candidates {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

func setupLogging(level string) {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: config.ParseLevel(level)})))
}
