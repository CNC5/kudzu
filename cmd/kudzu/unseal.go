package main

import (
	"context"
	"flag"
	"fmt"
	"kudzu/internal/config"
	"kudzu/internal/seal"
	"net"
	"os"
	"time"
)

// unsealCmd removes the seal(s) a previous `kudzu run` left behind: the bridge is
// closed first (address flushed, device down, deleted if kudzu created it), then
// its ip rules, routing table, DOCKER-USER accepts and nft table go away.
func unsealCmd(args []string) {
	fs := flag.NewFlagSet("unseal", flag.ExitOnError)
	configPath := fs.String("config", "", "path to config file (used to find data_dir and the control socket)")
	dataDir := fs.String("data-dir", "", "directory holding seal-state.json (default: data_dir from the config, else .)")
	force := fs.Bool("force", false, "unseal even if a daemon answers on the control socket")
	fs.Parse(args)

	dir, socket := ".", config.DefaultControlSocket()
	path := *configPath
	if path == "" {
		path = discoverConfig()
	}
	if path != "" {
		cfg, err := config.Load(path)
		switch {
		case err == nil:
			dir, socket = cfg.DataDir, cfg.ControlSocketPath()
		case *configPath != "":
			fmt.Fprintf(os.Stderr, "error: load config %s: %v\n", path, err)
			os.Exit(1)
		}
	}
	if *dataDir != "" {
		dir = *dataDir
	}

	if !*force && daemonRunning(socket) {
		fmt.Fprintf(os.Stderr, "error: a kudzu daemon is running (control socket %s); stop it first, or pass --force\n", socket)
		os.Exit(1)
	}

	setupLogging("info")
	if err := seal.Unseal(context.Background(), dir); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

// daemonRunning reports whether something accepts connections on the control
// socket. A stale socket file from an unclean exit refuses connections, so it
// does not count.
func daemonRunning(socket string) bool {
	c, err := net.DialTimeout("unix", socket, time.Second)
	if err != nil {
		return false
	}
	c.Close()
	return true
}
