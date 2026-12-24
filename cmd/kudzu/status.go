package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"kudzu/internal/config"
	"kudzu/internal/control"
	"os"
	"time"
)

func statusCmd(args []string) {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	jsonOut := fs.Bool("json", false, "print the raw JSON status")
	socket := fs.String("socket", "", "control socket path (default: from config or per-user convention)")
	fs.Parse(args)

	socketPath := *socket
	if socketPath == "" {
		socketPath = discoverControlSocket()
	}
	client := control.NewClient(socketPath)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if *jsonOut {
		body, err := client.Raw(ctx, "/status")
		if err != nil {
			statusFail(err)
		}
		os.Stdout.Write(body)
		if len(body) > 0 && body[len(body)-1] != '\n' {
			fmt.Println()
		}
		return
	}

	s, err := client.Status(ctx)
	if err != nil {
		statusFail(err)
	}
	printStatus(s)
}

func statusFail(err error) {
	var he *control.HTTPError
	switch {
	case errors.Is(err, control.ErrUnreachable):
		fmt.Fprintf(os.Stderr, "kudzu %v\n", err)
	case errors.As(err, &he):
		fmt.Fprintf(os.Stderr, "daemon returned %d: %s\n", he.Code, he.Body)
	default:
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
	}
	os.Exit(1)
}

func printStatus(s *control.Status) {
	if s.Name != "" {
		fmt.Printf("config:        %s\n", s.Name)
	}
	for _, c := range s.Chains {
		state := "up"
		if !c.Up {
			state = "degraded"
		}
		fmt.Printf("chain %s:  %d hop(s), %s\n", c.Name, len(c.Hops), state)
		for i, h := range c.Hops {
			fmt.Printf("  hop %d:       %s\n", i, control.HopLine(h))
		}
		fmt.Printf("  probe:       %s\n", control.ProbeLine(s.ProbeEnabled, c.Probe))
		if c.Fault != nil {
			fmt.Printf("  fault:       %s\n", control.FaultLine(c.Fault))
		}
	}
	fmt.Printf("local:         %s\n", control.LocalLine(s.Local))
	if h := control.HoldLine(s.Local); h != "" {
		fmt.Printf("               %s\n", h)
	}
	fmt.Printf("visibility:    %s\n", control.VisibilityLine(s.Visibility))
	fmt.Printf("subscriptions: %d\n", s.Subscriptions)
	fmt.Printf("links:         %d\n", s.Links)
	for _, l := range s.Listeners {
		fmt.Printf("listener %s:  %s\n", l.Name, control.ListenerLine(l))
	}
	for _, b := range s.Bridges {
		fmt.Printf("bridge %s:  %s\n", b.Name, control.BridgeLine(b))
	}
	fmt.Printf("uptime:        %s\n", s.Uptime)
	if !s.LastRefresh.IsZero() {
		fmt.Printf("last refresh:  %s\n", s.LastRefresh.Format(time.RFC3339))
	} else {
		fmt.Printf("last refresh:  never\n")
	}
}

// discoverControlSocket resolves the socket path the daemon would use: honoring a
// controlSocket override in a discoverable config, else the per-user default.
func discoverControlSocket() string {
	if path := discoverConfig(); path != "" {
		if cfg, err := config.LoadRaw(path); err == nil {
			return cfg.ControlSocketPath()
		}
	}
	return config.DefaultControlSocket()
}
