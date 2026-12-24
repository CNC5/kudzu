package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
)

func bootstrapInstallCmd(args []string) {
	fs := flag.NewFlagSet("bootstrap install", flag.ExitOnError)
	root    := fs.String("root", "", "host root prefix; use /host when running as installer container")
	config  := fs.String("config", "", "kudzu config.yaml to install (omit to write a skeleton)")
	restart := fs.Bool("restart", false, "reload systemd and restart docker+kudzu on the host via nsenter (requires --pid=host)")
	force   := fs.Bool("force", false, "overwrite an existing config without prompting")
	visibility := fs.String("visibility", "", "network visibility profile, for a config that has none (asked on a terminal otherwise): "+visibilityNames())
	fs.Parse(args)

	if err := runBootstrapSystemd(*root, *config, systemdBinPath, systemdConfigDest, systemdUnitPath, *force, *visibility); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}

	kudzuCfg := *config
	if kudzuCfg == "" {
		kudzuCfg = *root + systemdConfigDest
	}
	if err := runBootstrapDocker(*root, kudzuCfg); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}

	if *restart {
		fmt.Println("restarting services via nsenter...")
		cmd := exec.Command("nsenter", "--target", "1", "--mount", "--pid", "--",
			"sh", "-c", "systemctl daemon-reload && systemctl enable --now kudzu && systemctl restart docker")
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			fmt.Fprintln(os.Stderr, "warning: nsenter restart failed:", err)
			printManualSteps(*root + systemdConfigDest)
		}
	} else {
		printManualSteps(*root + systemdConfigDest)
	}
}

func printManualSteps(configDest string) {
	fmt.Println("")
	fmt.Println("Done. Run on the host:")
	fmt.Println("  sudo systemctl daemon-reload && sudo systemctl enable --now kudzu && sudo systemctl restart docker")
	if configDest != systemdConfigDest {
		fmt.Printf("  (config written to %s — edit before starting)\n", configDest)
	}
}
