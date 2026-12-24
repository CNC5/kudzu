package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"kudzu/internal/config"
	"kudzu/internal/control"
)

func diagCmd(args []string) {
	if len(args) > 0 && args[0] == "profile" {
		diagProfileCmd(args[1:])
		return
	}
	fs := flag.NewFlagSet("diag", flag.ExitOnError)
	chain := fs.String("chain", "", "chain to diagnose (optional with one chain)")
	hop := fs.Int("hop", -1, "diagnose the route leaving after this hop (default: the whole chain)")
	asJSON := fs.Bool("json", false, "print the diagnosis as JSON")
	socket := fs.String("socket", "", "control socket path (default: discovered)")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: kudzu diag [--chain c] [--hop i] [--json] [--socket path]")
		fmt.Fprintln(os.Stderr, "       kudzu diag profile [passive|inTunnelHeartbeat|directOnFault|directHeartbeat]")
		fmt.Fprintln(os.Stderr, "")
		fmt.Fprintln(os.Stderr, "Diagnoses a chain now, as far as the visibility profile lets it check, and")
		fmt.Fprintln(os.Stderr, "prints which hop fails and why. Nothing is failed over.")
		fs.PrintDefaults()
	}
	fs.Parse(args)
	if *socket == "" {
		*socket = discoverControlSocket()
	}
	res, err := control.NewClient(*socket).Diagnose(context.Background(), *chain, *hop)
	if err != nil {
		statusFail(err)
	}
	if *asJSON {
		json.NewEncoder(os.Stdout).Encode(res)
		return
	}
	fmt.Printf("chain %s: %s\n", res.Chain, control.FaultLine(&res.Fault))
	if res.Fault.Server != "" {
		fmt.Printf("  server:      %s\n", res.Fault.Server)
	}
	for _, e := range res.Fault.Evidence {
		fmt.Printf("  - %s\n", e)
	}
	fmt.Printf("local:         %s\n", control.LocalLine(res.Local))
	if h := control.HoldLine(res.Local); h != "" {
		fmt.Printf("               %s\n", h)
	}
}

// diagProfileCmd prints or sets diagnostics.visibility in the config file;
// a running daemon picks the change up like any edit.
func diagProfileCmd(args []string) {
	fs := flag.NewFlagSet("diag profile", flag.ExitOnError)
	path := fs.String("config", "", "config file (default: discovered)")
	fs.Parse(args)
	if *path == "" {
		*path = discoverConfig()
	}
	if *path == "" {
		fmt.Fprintln(os.Stderr, "error: no config file found; pass --config")
		os.Exit(1)
	}
	data, err := os.ReadFile(*path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	ed, err := config.ParseEditable(data)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %s: %v\n", *path, err)
		os.Exit(1)
	}
	var v config.Visibility
	switch fs.NArg() {
	case 0:
		var dc config.DiagnosticsConfig
		ed.Get("diagnostics", &dc)
		fmt.Printf("visibility: %s\n\n", control.VisibilityLine(string(dc.Visibility)))
		if v, err = chooseVisibility(""); err != nil || v == "" {
			if err != nil {
				fmt.Fprintln(os.Stderr, "error:", err)
				os.Exit(1)
			}
			var names []string
			for _, x := range config.Visibilities {
				names = append(names, string(x))
			}
			fmt.Printf("set one with: kudzu diag profile <%s>\n", strings.Join(names, "|"))
			return
		}
	case 1:
		if v, err = config.ParseVisibility(fs.Arg(0)); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
	default:
		fs.Usage()
		os.Exit(1)
	}
	if err := writeVisibility(*path, ed, v); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	fmt.Printf("visibility set to %s in %s\n", v, *path)
}
