package main

import (
	"context"
	"flag"
	"fmt"
	"kudzu/internal/config"
	"kudzu/internal/cores"
	"kudzu/internal/daemon"
	"kudzu/internal/logring"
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

	ring, level := setupDaemonLogging(cfg.LogLevel)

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
	d.SetLogs(ring, level)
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

// logRecords is how many log records the daemon keeps for `kudzu tui`.
const logRecords = 2000

// setupDaemonLogging logs to stderr and into a ring the control socket
// serves, both at a level a reload can change.
func setupDaemonLogging(level string) (*logring.Ring, *slog.LevelVar) {
	lv := &slog.LevelVar{}
	lv.Set(config.ParseLevel(level))
	ring := logring.New(logRecords)
	slog.SetDefault(slog.New(logring.NewHandler(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}), ring, lv)))
	return ring, lv
}

func setupLogging(level string) {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: config.ParseLevel(level)})))
}
