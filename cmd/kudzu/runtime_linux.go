package main

import (
	"fmt"
	"kudzu/internal/ociruntime"
	"os"
)

func runtimeCmd(args []string) {
	// The sidecar's xray may come from the bundle. A broken bundle must not
	// stop containers: the daemon has normally installed xray already.
	if err := useOwnBundle(); err != nil {
		fmt.Fprintln(os.Stderr, "kudzu runtime:", err)
	}
	os.Exit(ociruntime.Run(args))
}
