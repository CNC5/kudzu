package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"kudzu/internal/config"

	"github.com/mattn/go-isatty"
	"gopkg.in/yaml.v3"
)

// visibilityNames lists the profiles for flag help.
func visibilityNames() string {
	var s []string
	for _, v := range config.Visibilities {
		s = append(s, string(v))
	}
	return strings.Join(s, ", ")
}

// chooseVisibility is the network visibility profile a new config gets:
// the flag's, else the operator's answer on a terminal, else none ("": the
// daemon then reminds them to choose).
func chooseVisibility(flagValue string) (config.Visibility, error) {
	if flagValue != "" {
		return config.ParseVisibility(flagValue)
	}
	if !isatty.IsTerminal(os.Stdin.Fd()) {
		return "", nil
	}
	return askVisibility(bufio.NewReader(os.Stdin), os.Stderr)
}

// askVisibility asks which profile to use until it gets one; there is no
// default, since the choice is what the host may send.
func askVisibility(in *bufio.Reader, out io.Writer) (config.Visibility, error) {
	fmt.Fprintln(out, "")
	fmt.Fprintln(out, "Network visibility: what may kudzu send to tell a Wi-Fi/router fault from a")
	fmt.Fprintln(out, "path, server or DPI fault? (more checks, sharper diagnosis, more visible)")
	for i, v := range config.Visibilities {
		fmt.Fprintf(out, "  %d) %-18s %s\n", i+1, v, config.VisibilityHelp[v])
	}
	for {
		fmt.Fprintf(out, "choose 1-%d: ", len(config.Visibilities))
		line, err := in.ReadString('\n')
		ans := strings.TrimSpace(line)
		if n, perr := strconv.Atoi(ans); perr == nil && n >= 1 && n <= len(config.Visibilities) {
			return config.Visibilities[n-1], nil
		}
		if v, perr := config.ParseVisibility(ans); perr == nil {
			return v, nil
		}
		if err != nil {
			return "", fmt.Errorf("no visibility profile chosen: %w", err)
		}
	}
}

// setVisibility sets diagnostics.visibility in a spec's diagnostics node,
// keeping its other keys.
func setVisibility(diagnostics *yaml.Node, v config.Visibility) {
	if diagnostics.Kind != yaml.MappingNode {
		*diagnostics = yaml.Node{Kind: yaml.MappingNode}
	}
	if val, _ := config.Field(diagnostics, "visibility"); val != nil {
		val.Kind, val.Tag, val.Value = yaml.ScalarNode, "", string(v)
		return
	}
	diagnostics.Content = append(diagnostics.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Value: "visibility"},
		&yaml.Node{Kind: yaml.ScalarNode, Value: string(v)})
}

// ensureVisibility gives the config file at path a visibility profile when
// it has none: from flagValue, or asked on a terminal.
func ensureVisibility(path, flagValue string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	ed, err := config.ParseEditable(data)
	if err != nil {
		return err
	}
	var dc config.DiagnosticsConfig
	if _, err := ed.Get("diagnostics", &dc); err != nil {
		return err
	}
	if dc.Visibility != "" && flagValue == "" {
		return nil
	}
	v, err := chooseVisibility(flagValue)
	if err != nil || v == "" {
		return err
	}
	return writeVisibility(path, ed, v)
}

// writeVisibility sets the profile in the config ed was read from at path.
func writeVisibility(path string, ed *config.Editable, v config.Visibility) error {
	n, _ := config.Field(ed.Spec(), "diagnostics")
	if n == nil {
		if err := ed.Set("diagnostics", map[string]string{"visibility": string(v)}); err != nil {
			return err
		}
	} else {
		setVisibility(n, v)
	}
	out, err := ed.Marshal()
	if err != nil {
		return err
	}
	if _, err := config.Parse(out); err != nil {
		return err
	}
	return writeConfigAtomic(path, string(out))
}
