package main

import (
	"fmt"
	"os"

	"kudzu/internal/coreunit"
)

// tunhookCmd is `kudzu _tunhook <socket>`, which a tunnel core (openvpn's up
// script, openconnect's script) runs: it hands the core's environment to the
// unit that started it, which moves the core's TUN device into the unit's
// network namespace. openvpn appends the device's details as arguments,
// which the environment carries too, so they are ignored. Not for people.
func tunhookCmd(args []string) {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "usage: kudzu _tunhook <socket>")
		os.Exit(2)
	}
	if err := coreunit.RunHook(args[0]); err != nil {
		fmt.Fprintln(os.Stderr, "kudzu tunnel hook:", err)
		os.Exit(1)
	}
}
