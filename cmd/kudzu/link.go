package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"kudzu/internal/link"
)

// linkCmd builds proxy links kudzu takes from other formats:
// `kudzu link openvpn <profile.ovpn>` prints one openvpn:// link per remote
// of the profile, sanitized as kudzu would.
func linkCmd(args []string) {
	if len(args) < 1 || args[0] != "openvpn" {
		fmt.Fprintln(os.Stderr, "usage: kudzu link openvpn [--user U] [--password-file F] [--name N] <profile.ovpn>")
		os.Exit(2)
	}
	fs := flag.NewFlagSet("link openvpn", flag.ExitOnError)
	user := fs.String("user", "", "username (else the profile's inline <auth-user-pass>)")
	passFile := fs.String("password-file", "", "file holding the password")
	name := fs.String("name", "", "link name (default: the profile's file name)")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: kudzu link openvpn [--user U] [--password-file F] [--name N] <profile.ovpn>")
		fs.PrintDefaults()
	}
	fs.Parse(args[1:])
	if fs.NArg() != 1 {
		fs.Usage()
		os.Exit(2)
	}
	path := fs.Arg(0)
	raw, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	password := ""
	if *passFile != "" {
		b, err := os.ReadFile(*passFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
		password = strings.TrimRight(string(b), "\r\n")
	}
	if *name == "" {
		*name = strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
	}
	links, err := link.OpenVPNFromProfile(string(raw), *user, password, *name)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	for _, l := range links {
		fmt.Println(l)
	}
}
