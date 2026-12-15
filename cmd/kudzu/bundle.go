package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"kudzu/internal/bundle"
	"kudzu/internal/config"
	"kudzu/internal/cores"
)

// listFlags collects a repeatable string flag.
type listFlags []string

func (l *listFlags) String() string     { return strings.Join(*l, ",") }
func (l *listFlags) Set(s string) error { *l = append(*l, s); return nil }

func bundleCmd(args []string) {
	if len(args) < 1 {
		bundleUsage()
		os.Exit(2)
	}
	var err error
	switch args[0] {
	case "build":
		err = bundleBuildCmd(args[1:])
	case "ls":
		err = bundleLsCmd(args[1:])
	default:
		bundleUsage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func bundleUsage() {
	fmt.Fprintln(os.Stderr, "usage: kudzu bundle <build|ls> [flags]")
	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintln(os.Stderr, "A bundle is a zip appended to the kudzu executable carrying the cores' release")
	fmt.Fprintln(os.Stderr, "assets, so a host installs only the one file. kudzu serves a core download from")
	fmt.Fprintln(os.Stderr, "it when it carries that exact URL, and still verifies it against the Core's pin.")
}

// useOwnBundle makes this binary's bundle the first source for core assets.
// A bundle that is present but unreadable is fatal: the operator built this
// binary to carry it.
func useOwnBundle() error {
	b, err := bundle.Self()
	if err != nil {
		return fmt.Errorf("this binary's bundle: %w", err)
	}
	bundle.Use(b)
	if b == nil {
		return nil
	}
	m := b.Manifest()
	slog.Debug("serving core assets from this binary's bundle", "platform", m.Platform, "cores", len(m.Cores), "built_by", m.BuiltBy)
	if self := cores.Platform(); m.Platform != "" && m.Platform != self {
		slog.Warn("the bundle was built for another platform; its core assets will not match", "bundle", m.Platform, "host", self)
	}
	return nil
}

func bundleBuildCmd(args []string) error {
	fs := flag.NewFlagSet("bundle build", flag.ExitOnError)
	var coreNames, coreFiles listFlags
	fs.Var(&coreNames, "core", "bundle this core (repeatable; default: every core in the catalog)")
	fs.Var(&coreFiles, "core-file", "add the Core/CoreConfig manifests in this file to the catalog, as cores.files does (repeatable)")
	platform := fs.String("platform", "", "GOOS/GOARCH the assets are for (default: the --base binary's)")
	base := fs.String("base", bundle.SelfPath, "kudzu binary to append the bundle to, default this binary (any bundle it carries is replaced)")
	out := fs.String("o", "", "write the base binary with the bundle appended here")
	zipOut := fs.String("zip", "", "write only the bundle zip here, to append by hand (cat kudzu bundle.zip > kudzu-bundled)")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: kudzu bundle build (-o <binary> | --zip <file>) [--core <name>]... [--core-file <yaml>]... [--platform linux/arm64]")
		fmt.Fprintln(os.Stderr, "")
		fmt.Fprintln(os.Stderr, "Downloads each core's asset exactly as `kudzu run` would, verifies it against the")
		fmt.Fprintln(os.Stderr, "Core's pin (or published digest; a mismatch is fatal), test-extracts it and")
		fmt.Fprintln(os.Stderr, "writes the bundle. Never strip the result: the bundle sits past the ELF end.")
		fmt.Fprintln(os.Stderr, "")
		fs.PrintDefaults()
	}
	fs.Parse(args)
	if (*out == "") == (*zipOut == "") {
		return errors.New("give exactly one of -o (binary with the bundle appended) or --zip (the bundle alone)")
	}
	plat, err := bundlePlatform(*platform, *base, *out != "")
	if err != nil {
		return err
	}
	cat, err := cores.Load(config.CoresConfig{Files: coreFiles})
	if err != nil {
		return err
	}
	names := []string(coreNames)
	if len(names) == 0 {
		names = cat.Names()
	}
	for _, n := range names {
		if _, ok := cat.Entry(n); !ok {
			return fmt.Errorf("--core %s: not in the catalog (%s)", n, strings.Join(cat.Names(), ", "))
		}
	}

	stage, err := os.MkdirTemp("", "kudzu-bundle-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	zipPath := *zipOut
	if zipPath == "" {
		zipPath = filepath.Join(stage, "bundle.zip")
	}
	zf, err := os.CreateTemp(filepath.Dir(zipPath), ".bundle-zip-")
	if err != nil {
		return err
	}
	defer os.Remove(zf.Name())
	w := bundle.NewWriter(zf, bundle.Manifest{Platform: plat, BuiltBy: "kudzu " + version(), CreatedAt: time.Now().UTC()})
	for _, n := range names {
		e, _ := cat.Entry(n)
		if e.Spec.Source.System != nil {
			fmt.Fprintf(os.Stderr, "core %s: skipped, it runs the host's own %s\n", n, strings.Join(e.Spec.Source.System.Names, " or "))
			continue
		}
		fmt.Fprintf(os.Stderr, "core %s %s (%s)\n", n, e.Spec.Version, plat)
		ce, err := cores.BundleCore(w, stage, plat, n, e.Spec, cat.Manifest(n))
		if err != nil {
			zf.Close()
			return fmt.Errorf("core %s: %w", n, err)
		}
		w.AddCore(ce)
	}
	if err := w.Close(); err != nil {
		zf.Close()
		return err
	}
	if err := zf.Close(); err != nil {
		return err
	}
	if err := os.Rename(zf.Name(), zipPath); err != nil {
		return err
	}
	result := zipPath
	if *out != "" {
		if err := bundle.Append(*base, zipPath, *out); err != nil {
			return err
		}
		result = *out
	}
	// Read back what was written, as `kudzu run` will.
	b, err := bundle.Open(result)
	if err != nil {
		return err
	}
	defer b.Close()
	if err := b.Verify(); err != nil {
		return fmt.Errorf("%s does not read back: %w", result, err)
	}
	fmt.Fprintf(os.Stderr, "wrote %s: %d cores for %s; list with: kudzu bundle ls --file %s\n", result, len(b.Manifest().Cores), plat, result)
	return nil
}

// bundlePlatform is the --platform flag, else the base binary's. Appended to
// a binary, the two must agree: the assets would never match the host that
// runs it.
func bundlePlatform(flagPlatform, base string, appending bool) (string, error) {
	if base == bundle.SelfPath {
		self, err := os.Executable()
		if err != nil {
			return "", err
		}
		base = self
	}
	var machine string
	if f, err := os.Open(base); err == nil {
		machine, _ = bundle.Machine(f)
		f.Close()
	} else if appending {
		return "", err
	}
	if flagPlatform == "" {
		if machine == "" {
			return "", fmt.Errorf("cannot tell %s's architecture; pass --platform", base)
		}
		return "linux/" + machine, nil
	}
	goos, goarch, ok := strings.Cut(flagPlatform, "/")
	if !ok || goos == "" || goarch == "" {
		return "", fmt.Errorf("--platform %q: want GOOS/GOARCH, e.g. linux/amd64", flagPlatform)
	}
	if appending && machine != "" && goarch != machine {
		return "", fmt.Errorf("--platform %s does not match %s, built for %s", flagPlatform, base, machine)
	}
	return flagPlatform, nil
}

func bundleLsCmd(args []string) error {
	fs := flag.NewFlagSet("bundle ls", flag.ExitOnError)
	file := fs.String("file", bundle.SelfPath, "binary (or bare bundle zip) to read; default this binary")
	output := fs.String("o", "table", "table, yaml (the bundled Core manifests, for cores.files or inline in the config) or json (the manifest)")
	verify := fs.Bool("verify", false, "read every entry and check its sha256")
	fs.Parse(args)

	b, err := bundle.Open(*file)
	if err != nil {
		return err
	}
	if b == nil {
		if *file == bundle.SelfPath {
			return errors.New("this binary carries no bundle (build one with `kudzu bundle build`)")
		}
		return fmt.Errorf("%s carries no bundle", *file)
	}
	defer b.Close()
	if *verify {
		if err := b.Verify(); err != nil {
			return err
		}
	}
	switch *output {
	case "table", "":
		return printBundleTable(os.Stdout, b, *verify)
	case "yaml":
		return printBundleYAML(os.Stdout, b.Manifest())
	case "json":
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(b.Manifest())
	}
	return fmt.Errorf("-o %q: want table, yaml or json", *output)
}

func printBundleTable(out io.Writer, b *bundle.Bundle, verified bool) error {
	m := b.Manifest()
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintf(tw, "Platform:\t%s\n", orDash(m.Platform))
	fmt.Fprintf(tw, "Built by:\t%s\n", orDash(m.BuiltBy))
	if !m.CreatedAt.IsZero() {
		fmt.Fprintf(tw, "Created:\t%s\n", m.CreatedAt.UTC().Format(time.RFC3339))
	}
	fmt.Fprintf(tw, "Offset:\t%d\n", b.Offset)
	if verified {
		fmt.Fprintf(tw, "Entries:\tverified\n")
	}
	tw.Flush()

	fmt.Fprintln(out, "\nCORES")
	tw = tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tVERSION\tPLATFORM\tSHA256\tASSET")
	for _, c := range m.Cores {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", c.Name, c.Version, c.Platform, orDash(c.SHA256), c.AssetURL)
	}
	tw.Flush()
	fmt.Fprintln(out, "A core is served from the bundle only when its Core expands to exactly the ASSET")
	fmt.Fprintln(out, "above (version, platform arch, source url): the compiled-in defaults do, and so does")
	fmt.Fprintln(out, "a manifest taken from `kudzu bundle ls -o yaml` (in cores.files or inline in the config).")
	if self := runtime.GOOS + "/" + runtime.GOARCH; m.Platform != "" && m.Platform != self {
		fmt.Fprintf(out, "\nThis bundle is for %s; this host is %s.\n", m.Platform, self)
	}
	return nil
}

// printBundleYAML prints each bundled core's manifest once, ready for
// cores.files or the config file.
func printBundleYAML(out io.Writer, m bundle.Manifest) error {
	fmt.Fprintf(out, "# Bundle for %s, built by %s.\n", orDash(m.Platform), orDash(m.BuiltBy))
	var seen []string
	for _, c := range m.Cores {
		if c.Manifest == "" {
			fmt.Fprintf(out, "# Core %s: the bundle records no manifest; it must expand to %s\n", c.Name, c.AssetURL)
			continue
		}
		if slices.Contains(seen, c.Manifest) {
			continue
		}
		seen = append(seen, c.Manifest)
		fmt.Fprintln(out, "---")
		fmt.Fprint(out, strings.TrimSuffix(c.Manifest, "\n")+"\n")
	}
	if len(m.Cores) == 0 {
		fmt.Fprintln(out, "# The bundle records no cores.")
	}
	return nil
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// version identifies this build for the bundle manifest: the module version,
// else the VCS revision it was built from.
func version() string {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}
	if v := bi.Main.Version; v != "" && v != "(devel)" {
		return v
	}
	for _, s := range bi.Settings {
		if s.Key == "vcs.revision" && len(s.Value) >= 12 {
			return s.Value[:12]
		}
	}
	return "devel"
}
