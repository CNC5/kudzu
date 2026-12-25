package postmortem

import (
	"bytes"
	"fmt"
	"strings"
	"time"

	"kudzu/internal/fsutil"
)

// Formats are the files an export can write, by extension.
var Formats = []string{"md", "json"}

// DefaultPrefix names an export of node's history made at t.
func DefaultPrefix(node string, t time.Time) string {
	if node == "" {
		node = "kudzu"
	}
	return fmt.Sprintf("kudzu-health-%s-%s", node, t.UTC().Format("20060102T1504Z"))
}

// WriteFiles writes the report as prefix.<format> for each format (0600:
// it may name servers) and returns the paths written.
func (r Report) WriteFiles(prefix string, formats []string) ([]string, error) {
	var paths []string
	for _, f := range formats {
		var b bytes.Buffer
		var err error
		switch strings.TrimPrefix(strings.ToLower(strings.TrimSpace(f)), ".") {
		case "md", "markdown":
			f, err = "md", r.WriteMarkdown(&b)
		case "json":
			f, err = "json", r.WriteJSON(&b)
		default:
			return paths, fmt.Errorf("unknown export format %q (want md or json)", f)
		}
		if err != nil {
			return paths, err
		}
		path := prefix + "." + f
		if err := fsutil.WriteFileAtomic(path, b.Bytes(), 0o600); err != nil {
			return paths, err
		}
		paths = append(paths, path)
	}
	return paths, nil
}
