//go:build e2e

// Package e2e runs the built kudzu binary end to end against local xray
// servers: `make e2e`, or `go test -tags e2e ./e2e/...`.
//
// KUDZU_BIN names a prebuilt kudzu (else it is built here); KUDZU_E2E_XRAY
// names an xray binary (else the catalog's pinned xray is installed, verified,
// into KUDZU_E2E_CACHE, default <repo>/.e2e-cache, so only the first run needs
// the network).
package e2e

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"kudzu/internal/config"
	"kudzu/internal/cores"
)

var (
	kudzuBin string
	xrayBin  string
)

func TestMain(m *testing.M) {
	os.Exit(run(m))
}

func run(m *testing.M) int {
	repo, err := filepath.Abs("..")
	if err != nil {
		return fail(err)
	}
	tmp, err := os.MkdirTemp("", "kudzu-e2e-")
	if err != nil {
		return fail(err)
	}
	defer os.RemoveAll(tmp)

	kudzuBin = os.Getenv("KUDZU_BIN")
	if kudzuBin == "" {
		kudzuBin = filepath.Join(tmp, "kudzu")
		build := exec.Command("go", "build", "-o", kudzuBin, "./cmd/kudzu")
		build.Dir, build.Stdout, build.Stderr = repo, os.Stdout, os.Stderr
		if err := build.Run(); err != nil {
			return fail(fmt.Errorf("build kudzu: %w", err))
		}
	}

	xrayBin = os.Getenv("KUDZU_E2E_XRAY")
	if xrayBin == "" {
		cache := os.Getenv("KUDZU_E2E_CACHE")
		if cache == "" {
			cache = filepath.Join(repo, ".e2e-cache")
		}
		cat, err := cores.Load(config.CoresConfig{})
		if err != nil {
			return fail(err)
		}
		if xrayBin, err = cat.Binary(cache, "xray"); err != nil {
			return fail(fmt.Errorf("xray (set KUDZU_E2E_XRAY to use a local binary): %w", err))
		}
	}
	return m.Run()
}

func fail(err error) int {
	fmt.Fprintln(os.Stderr, "e2e:", err)
	return 1
}
