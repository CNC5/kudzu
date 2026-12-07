package tui

import "strings"

// lineDiff returns a unified-style listing of a → b: unchanged lines prefixed
// "  ", removed "- ", added "+ ", with runs of unchanged lines further than
// ctx from a change folded into one "  …" line.
func lineDiff(a, b string, ctx int) []string {
	x := strings.Split(strings.TrimRight(a, "\n"), "\n")
	y := strings.Split(strings.TrimRight(b, "\n"), "\n")
	// lcs[i][j] is the LCS length of x[i:] and y[j:]; configs are small.
	lcs := make([][]int, len(x)+1)
	for i := range lcs {
		lcs[i] = make([]int, len(y)+1)
	}
	for i := len(x) - 1; i >= 0; i-- {
		for j := len(y) - 1; j >= 0; j-- {
			if x[i] == y[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else {
				lcs[i][j] = max(lcs[i+1][j], lcs[i][j+1])
			}
		}
	}
	var all []string
	i, j := 0, 0
	for i < len(x) || j < len(y) {
		switch {
		case i < len(x) && j < len(y) && x[i] == y[j]:
			all = append(all, "  "+x[i])
			i++
			j++
		case i < len(x) && (j == len(y) || lcs[i+1][j] >= lcs[i][j+1]):
			all = append(all, "- "+x[i])
			i++
		default:
			all = append(all, "+ "+y[j])
			j++
		}
	}
	// Fold unchanged lines far from any change.
	near := make([]bool, len(all))
	for k, l := range all {
		if !strings.HasPrefix(l, "  ") {
			for d := max(k-ctx, 0); d <= min(k+ctx, len(all)-1); d++ {
				near[d] = true
			}
		}
	}
	var out []string
	for k, l := range all {
		if near[k] {
			out = append(out, l)
		} else if len(out) == 0 || out[len(out)-1] != "  …" {
			out = append(out, "  …")
		}
	}
	return out
}
