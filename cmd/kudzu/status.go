package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"kudzu/internal/config"
	"net"
	"net/http"
	"os"
	"time"
)

// daemonStatus mirrors daemon.Status for decoding. Kept local so the CLI doesn't
// import the daemon package.
type daemonStatus struct {
	Name string `json:"name"`
	Hops []struct {
		Pool  string `json:"pool"`
		Index int    `json:"index"`
		Size  int    `json:"size"`
		Link  string `json:"link"`
		Core  string `json:"core"`
		Up    bool   `json:"up"`
		Bytes struct {
			Up   int64 `json:"up"`
			Down int64 `json:"down"`
		} `json:"bytes"`
	} `json:"hops"`
	Subscriptions  int    `json:"subscriptions"`
	Links          int    `json:"links"`
	ListenHTTP     string `json:"listen_http"`
	ListenSOCKS5   string `json:"listen_socks5"`
	ListenTUN      string `json:"listen_tun"`
	Bridge         string `json:"bridge"`
	BridgeAttached bool   `json:"bridge_attached"`
	DHCPLeases     []struct {
		MAC      string `json:"mac"`
		IP       string `json:"ip"`
		Expires  string `json:"expires"`
		Hostname string `json:"hostname"`
	} `json:"dhcp_leases"`
	StartTime   string `json:"start_time"`
	LastRefresh string `json:"last_refresh"`
	Uptime      string `json:"uptime"`

	ProbeEnabled    bool   `json:"probe_enabled"`
	LastProbeTime   string `json:"last_probe_time"`
	LastProbeOK     bool   `json:"last_probe_ok"`
	LastProbeDest   string `json:"last_probe_dest"`
	ProbeFailStreak int    `json:"probe_fail_streak"`
}

func statusCmd(args []string) {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	jsonOut := fs.Bool("json", false, "print the raw JSON status")
	socket := fs.String("socket", "", "control socket path (default: from config or per-user convention)")
	fs.Parse(args)

	socketPath := *socket
	if socketPath == "" {
		socketPath = discoverControlSocket()
	}

	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", socketPath)
			},
		},
	}

	resp, err := client.Get("http://kudzu/status")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || isConnRefused(err) {
			fmt.Fprintf(os.Stderr, "kudzu daemon not reachable at %s (is `kudzu run` running?)\n", socketPath)
		} else {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
		}
		os.Exit(1)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: read response: %v\n", err)
		os.Exit(1)
	}
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(os.Stderr, "daemon returned %s: %s\n", resp.Status, string(body))
		os.Exit(1)
	}

	if *jsonOut {
		os.Stdout.Write(body)
		if len(body) > 0 && body[len(body)-1] != '\n' {
			fmt.Println()
		}
		return
	}

	var s daemonStatus
	if err := json.Unmarshal(body, &s); err != nil {
		fmt.Fprintf(os.Stderr, "error: decode status: %v\n", err)
		os.Exit(1)
	}
	printStatus(s)
}

func printStatus(s daemonStatus) {
	if s.Name != "" {
		fmt.Printf("config:        %s\n", s.Name)
	}
	fmt.Printf("chain:         %d hop(s)\n", len(s.Hops))
	for i, h := range s.Hops {
		var state string
		if h.Up {
			state = fmt.Sprintf("%s (%d of %d in %s) via %s, %s up / %s down", orOff(h.Link), h.Index+1, h.Size, h.Pool, h.Core, bytesHuman(h.Bytes.Up), bytesHuman(h.Bytes.Down))
		} else {
			state = fmt.Sprintf("down (pool %s, %d links)", h.Pool, h.Size)
		}
		fmt.Printf("  hop %d:       %s\n", i, state)
	}
	fmt.Printf("subscriptions: %d\n", s.Subscriptions)
	fmt.Printf("links:         %d\n", s.Links)
	fmt.Printf("http:          %s\n", orOff(s.ListenHTTP))
	fmt.Printf("socks:         %s\n", orOff(s.ListenSOCKS5))
	fmt.Printf("tun:           %s\n", orOff(s.ListenTUN))
	fmt.Printf("bridge:        %s\n", bridgeLine(s))
	fmt.Printf("uptime:        %s\n", s.Uptime)
	fmt.Printf("probe:         %s\n", probeLine(s))
	if lr := s.LastRefresh; lr != "" && lr != "0001-01-01T00:00:00Z" {
		fmt.Printf("last refresh:  %s\n", lr)
	} else {
		fmt.Printf("last refresh:  never\n")
	}
}

// bridgeLine renders the bridge listener and its lease count.
func bridgeLine(s daemonStatus) string {
	if s.Bridge == "" {
		return "off"
	}
	state := "sealed, tunnel down (no connectivity)"
	if s.BridgeAttached {
		state = "sealed into " + orOff(s.ListenTUN)
	}
	return fmt.Sprintf("%s %s (%d dhcp leases)", s.Bridge, state, len(s.DHCPLeases))
}

// probeLine renders the active liveness probe state for the human-readable status.
func probeLine(s daemonStatus) string {
	if !s.ProbeEnabled {
		return "disabled"
	}
	if s.LastProbeTime == "" || s.LastProbeTime == "0001-01-01T00:00:00Z" {
		return "pending"
	}
	age := ""
	if t, err := time.Parse(time.RFC3339, s.LastProbeTime); err == nil {
		age = fmt.Sprintf(" (%s ago)", time.Since(t).Round(time.Second))
	}
	dest := s.LastProbeDest
	if s.LastProbeOK {
		return fmt.Sprintf("ok via %s%s", dest, age)
	}
	return fmt.Sprintf("failing %d via %s%s", s.ProbeFailStreak, dest, age)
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

func isConnRefused(err error) bool {
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return true
	}
	return false
}

func bytesHuman(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

func orOff(v string) string {
	if v == "" {
		return "off"
	}
	return v
}
