package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/mattn/go-isatty"

	"kudzu/internal/control"
	"kudzu/internal/tui"
)

func tuiCmd(args []string) {
	fs := flag.NewFlagSet("tui", flag.ExitOnError)
	socket := fs.String("socket", "", "control socket path (default: from config or per-user convention)")
	noMouse := fs.Bool("no-mouse", false, "leave the mouse to the terminal (text selection) instead of clicking and scrolling the TUI")
	fs.Parse(args)

	if !isatty.IsTerminal(os.Stdout.Fd()) {
		fmt.Fprintln(os.Stderr, "error: kudzu tui needs a terminal; use `kudzu status` instead")
		os.Exit(1)
	}
	socketPath := *socket
	if socketPath == "" {
		socketPath = discoverControlSocket()
	}
	if err := tui.Run(control.NewClient(socketPath), tui.Options{NoMouse: *noMouse, Version: version()}); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}
