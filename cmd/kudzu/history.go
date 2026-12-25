package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"kudzu/internal/config"
	"kudzu/internal/control"
	"kudzu/internal/history"
	"kudzu/internal/postmortem"
)

func historyCmd(args []string) {
	if len(args) > 0 && args[0] == "export" {
		historyExportCmd(args[1:])
		return
	}
	fs := flag.NewFlagSet("history", flag.ExitOnError)
	since := fs.Duration("since", 24*time.Hour, "how far back to look (ignored with --from)")
	from := fs.String("from", "", "start time (RFC 3339)")
	to := fs.String("to", "", "end time (RFC 3339)")
	chain := fs.String("chain", "", "only this chain")
	hop := fs.Int("hop", -2, "only this hop (-1: the host's own network)")
	kind := fs.String("kind", "event", "event or sample (empty: both)")
	cause := fs.String("cause", "", "only events with these causes (comma-separated)")
	step := fs.Duration("step", 0, "sum samples into buckets this long")
	limit := fs.Int("limit", 0, "keep only the latest n records")
	output := fs.String("o", "table", "output: table or json")
	socket := fs.String("socket", "", "control socket path (default: discovered)")
	dataDir := fs.String("data-dir", "", "read <dir>/history directly instead of asking the daemon")
	cfgPath := fs.String("config", "", "read the history of this config's dataDir directly")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: kudzu history [flags]")
		fmt.Fprintln(os.Stderr, "       kudzu history export [flags]")
		fmt.Fprintln(os.Stderr, "")
		fmt.Fprintln(os.Stderr, "Shows recorded diagnoses (events) and per-hop stats (samples). With --data-dir")
		fmt.Fprintln(os.Stderr, "or --config the files are read directly, so a stopped daemon's history shows too.")
		fmt.Fprintln(os.Stderr, "`export` writes a post-mortem report (Markdown and JSON) of a span instead.")
		fs.PrintDefaults()
	}
	fs.Parse(args)

	q := control.HistoryQuery{Chain: *chain, Kind: *kind, Step: *step, Limit: *limit}
	if *cause != "" {
		q.Causes = strings.Split(*cause, ",")
	}
	if *hop >= -1 {
		q.Hop = hop
	}
	var err error
	if *from != "" {
		if q.From, err = time.Parse(time.RFC3339, *from); err != nil {
			historyFail(fmt.Errorf("--from: %w", err))
		}
	} else {
		q.From = time.Now().Add(-*since)
	}
	if *to != "" {
		if q.To, err = time.Parse(time.RFC3339, *to); err != nil {
			historyFail(fmt.Errorf("--to: %w", err))
		}
	}

	src, _ := openHistory(*dataDir, *cfgPath, *socket)
	recs, err := src.History(context.Background(), q)
	if err != nil {
		historyFail(err)
	}

	if *output == "json" {
		if recs == nil {
			recs = []history.Record{}
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(recs)
		return
	}
	printHistory(recs)
}

// historySource is where history comes from: the daemon, or its files.
type historySource struct {
	client *control.Client
	dir    string
	// cfg names the config the files were found from, if any.
	cfg string
}

func (h historySource) History(ctx context.Context, q control.HistoryQuery) ([]history.Record, error) {
	if h.client != nil {
		return h.client.History(ctx, q)
	}
	return readHistory(h.dir, q)
}

// openHistory picks the history to read: the files under dataDir or
// cfgPath's dataDir when given, else the daemon at socket (discovered when
// empty), else, when it is down, the files of the discovered config. With
// the daemon it also returns its status.
func openHistory(dataDir, cfgPath, socket string) (historySource, *control.Status) {
	if dir := historyDir(dataDir, cfgPath); dir != "" {
		return historySource{dir: dir, cfg: cfgPath}, nil
	}
	if socket == "" {
		socket = discoverControlSocket()
	}
	c := control.NewClient(socket)
	st, err := c.Status(context.Background())
	if err == nil {
		return historySource{client: c}, st
	}
	if !errors.Is(err, control.ErrUnreachable) {
		statusFail(err)
	}
	// The daemon is down: read its files.
	cfg := discoverConfig()
	dir := historyDir("", cfg)
	if dir == "" {
		statusFail(err)
	}
	return historySource{dir: dir, cfg: cfg}, nil
}

func historyExportCmd(args []string) {
	fs := flag.NewFlagSet("history export", flag.ExitOnError)
	since := fs.Duration("since", 24*time.Hour, "how far back to report (ignored with --from)")
	from := fs.String("from", "", "start time (RFC 3339)")
	to := fs.String("to", "", "end time (RFC 3339; default now)")
	chain := fs.String("chain", "", "only this chain")
	prefix := fs.String("prefix", "", "write <prefix>.md and <prefix>.json (default kudzu-health-<node>-<time>)")
	format := fs.String("format", strings.Join(postmortem.Formats, ","), "formats to write: md, json")
	socket := fs.String("socket", "", "control socket path (default: discovered)")
	dataDir := fs.String("data-dir", "", "read <dir>/history directly instead of asking the daemon")
	cfgPath := fs.String("config", "", "read the history of this config's dataDir directly")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: kudzu history export [flags]")
		fmt.Fprintln(os.Stderr, "")
		fmt.Fprintln(os.Stderr, "Writes a post-mortem of a span of the history: every fault with its evidence,")
		fmt.Fprintln(os.Stderr, "measurements, the failovers it caused and the samples around it, plus a summary")
		fmt.Fprintln(os.Stderr, "(availability, time to recover) and the timeline. The files are 0600: they name")
		fmt.Fprintln(os.Stderr, "servers when the daemon's owner exports them.")
		fs.PrintDefaults()
	}
	fs.Parse(args)

	now := time.Now()
	start, end := now.Add(-*since), now
	var err error
	if *from != "" {
		if start, err = time.Parse(time.RFC3339, *from); err != nil {
			historyFail(fmt.Errorf("--from: %w", err))
		}
	}
	if *to != "" {
		if end, err = time.Parse(time.RFC3339, *to); err != nil {
			historyFail(fmt.Errorf("--to: %w", err))
		}
	}
	if !end.After(start) {
		historyFail(errors.New("the span is empty: --to is not after --from"))
	}
	src, st := openHistory(*dataDir, *cfgPath, *socket)
	in, err := postmortem.Collect(context.Background(), src, start, end, *chain)
	if err != nil {
		historyFail(err)
	}
	in.Status, in.Version = st, version()
	switch {
	case st != nil:
		in.Node = st.Name
	case src.cfg != "":
		if cfg, err := config.Load(src.cfg); err == nil {
			in.Node = cfg.Name
		}
	}
	if *prefix == "" {
		*prefix = postmortem.DefaultPrefix(in.Node, now)
	}
	rep := postmortem.Build(in)
	paths, err := rep.WriteFiles(*prefix, strings.Split(*format, ","))
	if err != nil {
		historyFail(err)
	}
	fmt.Printf("%d faults, %d events from %s to %s\n", len(rep.Faults), len(rep.Events), start.Format(time.DateTime), end.Format(time.DateTime))
	for _, p := range paths {
		fmt.Println("wrote", p)
	}
}

// historyDir is the history directory under dataDir, or that of the config
// at cfgPath; "" when neither is given.
func historyDir(dataDir, cfgPath string) string {
	if dataDir == "" && cfgPath != "" {
		cfg, err := config.Load(cfgPath)
		if err != nil {
			return ""
		}
		dataDir = cfg.DataDir
		if !filepath.IsAbs(dataDir) {
			// The daemon runs from the config's directory under systemd.
			dataDir = filepath.Join(filepath.Dir(cfgPath), dataDir)
		}
	}
	if dataDir == "" {
		return ""
	}
	return filepath.Join(dataDir, "history")
}

// readHistory runs q against the history files in dir.
func readHistory(dir string, q control.HistoryQuery) ([]history.Record, error) {
	s, err := history.OpenReadOnly(dir)
	if err != nil {
		return nil, err
	}
	hq := history.Query{From: q.From, To: q.To, Chain: q.Chain, Hop: q.Hop, Causes: q.Causes, Limit: q.Limit}
	if q.Kind != "" {
		k, ok := history.ParseKind(q.Kind)
		if !ok {
			return nil, fmt.Errorf("--kind: %q is not event or sample", q.Kind)
		}
		hq.Kinds = []history.Kind{k}
	}
	recs, _, err := s.Query(hq)
	return history.Downsample(recs, q.Step), err
}

func printHistory(recs []history.Record) {
	if len(recs) == 0 {
		fmt.Println("no records")
		return
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	defer w.Flush()
	var events, samples []history.Record
	for _, r := range recs {
		if r.Kind == history.Event {
			events = append(events, r)
		} else {
			samples = append(samples, r)
		}
	}
	if len(events) > 0 {
		fmt.Fprintln(w, "TIME\tWHERE\tWHAT\tCAUSE\tCONFIDENCE\tDETAIL")
		for _, r := range events {
			detail := strings.Join(r.Detail, "; ")
			if r.Addr != "" {
				detail = "server " + r.Addr + "; " + detail
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", r.Time.Local().Format(time.DateTime), where(r.Series),
				r.What, dash(r.Cause), dash(r.Confidence), detail)
		}
	}
	if len(samples) > 0 {
		if len(events) > 0 {
			fmt.Fprintln(w, "\t\t\t\t\t")
		}
		fmt.Fprintln(w, "TIME\tWHERE\tUP\tDOWN\tFLOWS OK/DEAD\tPROBES OK/FAIL\tTTFB\tGATEWAY\tWIFI")
		for _, r := range samples {
			s := r.Stats
			q := "-"
			if s.Quality >= 0 {
				q = fmt.Sprintf("%d%%", s.Quality)
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d/%d\t%d/%d\t%s\t%s\t%s\n", r.Time.Local().Format(time.DateTime), where(r.Series),
				control.BytesHuman(s.Up), control.BytesHuman(s.Down), s.OK, s.Dead, s.ProbeOK, s.ProbeFail,
				durOrDash(s.TTFB), durOrDash(s.GatewayRTT), q)
		}
	}
}

func where(s history.Series) string {
	if s.Hop < 0 && s.Chain == "" {
		return "host"
	}
	w := fmt.Sprintf("%s hop %d", s.Chain, s.Hop)
	if s.Link != "" {
		w += " (" + s.Link + ")"
	}
	return w
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func durOrDash(d time.Duration) string {
	if d == 0 {
		return "-"
	}
	return d.Round(100 * time.Microsecond).String()
}

func historyFail(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}
