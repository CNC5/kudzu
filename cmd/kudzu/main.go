package main

import (
	"fmt"
	"os"

	"kudzu/internal/coreunit"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}
	switch os.Args[1] {
	case "run":
		runCmd(os.Args[2:])
	case "use":
		useCmd(os.Args[2:])
	case "status":
		statusCmd(os.Args[2:])
	case "diag":
		diagCmd(os.Args[2:])
	case "history":
		historyCmd(os.Args[2:])
	case "tui":
		tuiCmd(os.Args[2:])
	case "unseal":
		unsealCmd(os.Args[2:])
	case "test":
		testCmd(os.Args[2:])
	case "explain":
		explainCmd(os.Args[2:])
	case "bootstrap":
		bootstrapCmd(os.Args[2:])
	case "runtime":
		runtimeCmd(os.Args[2:])
	case "bundle":
		bundleCmd(os.Args[2:])
	case "link":
		linkCmd(os.Args[2:])
	case coreunit.HookCommand:
		tunhookCmd(os.Args[2:])
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", os.Args[1])
		usage()
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: kudzu <command> [flags]")
	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintln(os.Stderr, "commands:")
	fmt.Fprintln(os.Stderr, "  run                start the proxy manager daemon")
	fmt.Fprintln(os.Stderr, "  status             query a running daemon over its control socket")
	fmt.Fprintln(os.Stderr, "  diag [profile]     diagnose which hop fails and why, or set the visibility profile")
	fmt.Fprintln(os.Stderr, "  history            show recorded diagnoses and per-hop stats")
	fmt.Fprintln(os.Stderr, "  tui                watch, steer and reconfigure a running daemon full-screen")
	fmt.Fprintln(os.Stderr, "  unseal             remove the bridge seal(s) left behind by a stopped daemon")
	fmt.Fprintln(os.Stderr, "  use <url>          configure from subscription URL or proxy link")
	fmt.Fprintln(os.Stderr, "  test <link>        test a proxy link (or chain, with --via) through throwaway cores")
	fmt.Fprintln(os.Stderr, "  link openvpn <f>   turn an OpenVPN client profile into openvpn:// links")
	fmt.Fprintln(os.Stderr, "  explain [key]      document config keys, e.g. listeners.route")
	fmt.Fprintln(os.Stderr, "  bundle build|ls    pack the core binaries into this executable, or list them")
	fmt.Fprintln(os.Stderr, "  bootstrap docker   configure Docker to use kudzu")
	fmt.Fprintln(os.Stderr, "  bootstrap systemd  install binary, config, and systemd unit")
	fmt.Fprintln(os.Stderr, "  bootstrap install  install everything (for installer container use)")
	fmt.Fprintln(os.Stderr, "  runtime            OCI runtime shim (registered as Docker runtime)")
}

func bootstrapCmd(args []string) {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "usage: kudzu bootstrap <target>")
		fmt.Fprintln(os.Stderr, "  targets: docker, systemd, install")
		os.Exit(1)
	}
	switch args[0] {
	case "docker":
		bootstrapDockerCmd(args[1:])
	case "systemd":
		bootstrapSystemdCmd(args[1:])
	case "install":
		bootstrapInstallCmd(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "unknown bootstrap target: %s\n", args[0])
		os.Exit(1)
	}
}
