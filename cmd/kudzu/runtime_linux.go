package main

import (
	"kudzu/internal/ociruntime"
	"os"
)

func runtimeCmd(args []string) {
	os.Exit(ociruntime.Run(args))
}
