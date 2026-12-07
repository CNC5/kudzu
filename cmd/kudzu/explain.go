package main

import (
	"flag"
	"fmt"
	"io"
	"kudzu/internal/config"
	"os"
	"strings"
	"text/tabwriter"
)

// explainCmd documents config keys, like `kubectl explain`: with no argument it
// lists the top-level keys, with a dotted path it describes that key and its
// children.
func explainCmd(args []string) {
	fs := flag.NewFlagSet("explain", flag.ExitOnError)
	recursive := fs.Bool("r", false, "list all descendants, not just direct children")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: kudzu explain [-r] [key]")
		fmt.Fprintln(os.Stderr, "  e.g. kudzu explain spec.listeners.bridge.dhcp")
		fs.PrintDefaults()
	}
	// Allow the flag after the key too: `kudzu explain listeners -r`.
	fs.Parse(args)
	var path string
	if fs.NArg() > 0 {
		path = fs.Arg(0)
		fs.Parse(fs.Args()[1:])
	}
	if fs.NArg() > 0 {
		fs.Usage()
		os.Exit(2)
	}

	doc, children, err := config.Explain(path, *recursive)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	printExplain(os.Stdout, doc, children)
}

func printExplain(w io.Writer, doc *config.Doc, children []config.Doc) {
	prefix := ""
	if doc != nil {
		prefix = doc.Path + "."
		fmt.Fprintf(w, "KEY:     %s\nTYPE:    %s\n", doc.Path, doc.Type)
		if doc.Default != "" {
			fmt.Fprintf(w, "DEFAULT: %s\n", doc.Default)
		}
		fmt.Fprintf(w, "\n%s\n", doc.Desc)
	} else {
		fmt.Fprintln(w, "A kudzu config is a NodeConfig manifest. Run `kudzu explain <key>` for details,")
		fmt.Fprintln(w, "e.g. `kudzu explain spec` or `kudzu explain spec.listeners.tun`.")
	}
	if len(children) == 0 {
		return
	}
	fmt.Fprint(w, "\nFIELDS:\n")
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	for _, c := range children {
		name := strings.TrimPrefix(c.Path, prefix)
		def := ""
		if c.Default != "" {
			def = "(default " + c.Default + ")"
		}
		fmt.Fprintf(tw, "  %s\t%s\t%s\n", name, c.Type, def)
	}
	tw.Flush()
}
