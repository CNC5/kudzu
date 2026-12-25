package daemon

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"kudzu/internal/control"
	"kudzu/internal/diag"
	"kudzu/internal/history"
)

// diagnoseTimeout bounds an on-demand diagnosis (prefix probes and checks).
const diagnoseTimeout = 90 * time.Second

// handleHistory serves the history: GET /history?from=&to=&chain=&hop=&
// kind=&cause=&step=&limit= (from/to RFC 3339, step a duration). Server
// addresses are only shown to the daemon's owner.
func (d *Daemon) handleHistory(w http.ResponseWriter, r *http.Request) {
	h := d.hist.Load()
	if h == nil {
		http.Error(w, "history is off (diagnostics.history.enabled)", http.StatusServiceUnavailable)
		return
	}
	q, step, err := parseHistoryQuery(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	recs, _, err := h.Query(q)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	recs = history.Downsample(recs, step)
	if !isOwner(r) {
		for i := range recs {
			recs[i].Addr = ""
		}
	}
	if recs == nil {
		recs = []history.Record{}
	}
	writeJSON(w, recs)
}

func parseHistoryQuery(r *http.Request) (history.Query, time.Duration, error) {
	v := r.URL.Query()
	var q history.Query
	var err error
	for name, t := range map[string]*time.Time{"from": &q.From, "to": &q.To} {
		if s := v.Get(name); s != "" {
			if *t, err = time.Parse(time.RFC3339, s); err != nil {
				return q, 0, fmt.Errorf("%s: %w", name, err)
			}
		}
	}
	q.Chain = v.Get("chain")
	if s := v.Get("hop"); s != "" {
		hop, err := strconv.Atoi(s)
		if err != nil {
			return q, 0, fmt.Errorf("hop: %w", err)
		}
		q.Hop = &hop
	}
	for _, s := range splitList(v.Get("kind")) {
		k, ok := history.ParseKind(s)
		if !ok {
			return q, 0, fmt.Errorf("kind: %q is not sample or event", s)
		}
		q.Kinds = append(q.Kinds, k)
	}
	for _, s := range splitList(v.Get("cause")) {
		if _, ok := diag.ParseCause(s); !ok {
			return q, 0, fmt.Errorf("cause: unknown %q (want one of %s)", s, strings.Join(diag.Causes(), ", "))
		}
		q.Causes = append(q.Causes, s)
	}
	if s := v.Get("limit"); s != "" {
		if q.Limit, err = strconv.Atoi(s); err != nil {
			return q, 0, fmt.Errorf("limit: %w", err)
		}
	}
	var step time.Duration
	if s := v.Get("step"); s != "" {
		if step, err = time.ParseDuration(s); err != nil {
			return q, 0, fmt.Errorf("step: %w", err)
		}
	}
	return q, step, nil
}

func splitList(s string) []string {
	var out []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

// handleDiagnose diagnoses a chain on demand: POST /diagnose?chain=&hop=
// (hop: the route leaving after that hop; default the whole chain). It checks
// what the visibility profile allows (direct checks count as on a fault)
// and fails nothing over.
func (d *Daemon) handleDiagnose(w http.ResponseWriter, r *http.Request) {
	p := d.chainsSnap.Load()
	if p == nil {
		http.Error(w, "no chains yet", http.StatusServiceUnavailable)
		return
	}
	name := r.URL.Query().Get("chain")
	if name == "" && len(*p) == 1 {
		for n := range *p {
			name = n
		}
	}
	cr := (*p)[name]
	if cr == nil {
		var have []string
		for n := range *p {
			have = append(have, n)
		}
		sort.Strings(have)
		http.Error(w, fmt.Sprintf("no chain %q (have %s)", name, strings.Join(have, ", ")), http.StatusBadRequest)
		return
	}
	n := len(cr.views())
	if n == 0 {
		http.Error(w, "chain "+name+" has no hops", http.StatusBadRequest)
		return
	}
	upTo := -1
	if s := r.URL.Query().Get("hop"); s != "" {
		hop, err := strconv.Atoi(s)
		if err != nil || hop < 0 || hop >= n {
			http.Error(w, fmt.Sprintf("hop: want 0-%d", n-1), http.StatusBadRequest)
			return
		}
		upTo, n = hop, hop+1
	}
	ctx, cancel := context.WithTimeout(r.Context(), diagnoseTimeout)
	defer cancel()
	l := d.investigate(ctx, cr, failReq{chain: name, upTo: upTo, trigger: "manual"}, n)
	if l.diag.Cause != diag.Unknown {
		cr.fault.Store(l.diag)
	}
	d.record(eventRecord("diagnose", d.seriesOf(cr, l.diag.Hop), l.diag, l.ev))
	writeJSON(w, control.DiagnoseResult{Chain: name, Fault: *faultStatus(l.diag, true), Local: d.localStatus(true)})
}
