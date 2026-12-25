package history

import (
	"os"
	"sort"
	"time"
)

// Query selects records. Zero fields select everything.
type Query struct {
	From, To time.Time
	// Chain and Hop select series (Hop nil: any; -1 the host's).
	Chain string
	Hop   *int
	Kinds []Kind
	// Causes select events by diagnosis cause name.
	Causes []string
	// Limit keeps the latest Limit records.
	Limit int
}

func (q Query) matchSeries(sr Series) bool {
	if q.Chain != "" && sr.Chain != q.Chain {
		return false
	}
	return q.Hop == nil || sr.Hop == *q.Hop
}

func (q Query) match(r Record) bool {
	if !q.From.IsZero() && r.Time.Before(q.From) || !q.To.IsZero() && r.Time.After(q.To) {
		return false
	}
	if len(q.Kinds) > 0 && !contains(q.Kinds, r.Kind) {
		return false
	}
	if len(q.Causes) > 0 && (r.Kind != Event || !contains(q.Causes, r.Cause)) {
		return false
	}
	return q.matchSeries(r.Series)
}

func contains[T comparable](xs []T, x T) bool {
	for _, y := range xs {
		if x == y {
			return true
		}
	}
	return false
}

// QueryStats are how many blocks a query decoded and skipped.
type QueryStats struct {
	Blocks, Skipped int
}

// Query returns the matching records, oldest first, flushed and buffered.
func (s *Store) Query(q Query) ([]Record, QueryStats, error) {
	var qs QueryStats
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.readOnly {
		if err := s.loadSeries(); err != nil {
			return nil, qs, err
		}
	}
	// The masks a block must share with the query to be read.
	var seriesMask uint64
	for id, sr := range s.series {
		if q.matchSeries(sr) {
			seriesMask |= seriesBit(uint32(id))
		}
	}
	var kindMask uint8
	for _, k := range q.Kinds {
		kindMask |= 1 << k
	}
	if len(q.Causes) > 0 {
		kindMask &^= 1 << Sample
		kindMask |= 1 << Event
	}
	var causeMask uint32
	for _, c := range q.Causes {
		causeMask |= causeBit(c)
	}

	days, err := s.days()
	if err != nil {
		return nil, qs, err
	}
	var out []Record
	for _, d := range days {
		t, _ := time.Parse(dayLayout, d)
		if !q.To.IsZero() && t.After(q.To) || !q.From.IsZero() && t.Add(24*time.Hour).Before(q.From) {
			continue
		}
		ents, err := s.readIndex(d)
		if err != nil {
			return nil, qs, err
		}
		var seg *os.File
		for _, e := range ents {
			switch {
			case !q.From.IsZero() && e.maxT < q.From.UnixMilli(),
				!q.To.IsZero() && e.minT > q.To.UnixMilli(),
				e.seriesMask&seriesMask == 0,
				kindMask != 0 && e.kindMask&kindMask == 0,
				causeMask != 0 && e.causeMask&causeMask == 0:
				qs.Skipped++
				continue
			}
			if seg == nil {
				if seg, err = os.Open(s.path(d, segExt)); err != nil {
					return nil, qs, err
				}
				defer seg.Close()
			}
			payload, version, err := readFrame(seg, e)
			if err != nil {
				// A reader racing the writer's tail, or damage: what
				// follows in this segment is not trusted.
				break
			}
			recs, err := decodeBlock(payload, version, s.seriesOf)
			if err != nil {
				break
			}
			qs.Blocks++
			for _, r := range recs {
				if q.match(r) {
					out = append(out, r)
				}
			}
		}
	}
	for _, r := range s.buf {
		if q.match(r) {
			out = append(out, r)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Time.Before(out[j].Time) })
	if q.Limit > 0 && len(out) > q.Limit {
		out = out[len(out)-q.Limit:]
	}
	return out, qs, nil
}

// Downsample sums each series' samples into buckets of step (timings and
// quality averaged over the samples that had them), stamped with the
// bucket's start; events pass through.
func Downsample(recs []Record, step time.Duration) []Record {
	if step <= 0 {
		return recs
	}
	type key struct {
		series string
		t      int64
	}
	type acc struct {
		r                        Record
		nConn, nTLS, nTTFB, nRTT int64
		nQ                       int
		sumQ                     int
	}
	var order []key
	buckets := map[key]*acc{}
	var out []Record
	for _, r := range recs {
		if r.Kind != Sample {
			out = append(out, r)
			continue
		}
		t := r.Time.Truncate(step)
		k := key{r.Series.key(), t.UnixMilli()}
		a := buckets[k]
		if a == nil {
			a = &acc{r: Record{Time: t, Kind: Sample, Series: r.Series}}
			buckets[k] = a
			order = append(order, k)
		}
		st, in := &a.r.Stats, r.Stats
		st.Up += in.Up
		st.Down += in.Down
		st.OK += in.OK
		st.Dead += in.Dead
		st.ProbeOK += in.ProbeOK
		st.ProbeFail += in.ProbeFail
		avg := func(sum *time.Duration, n *int64, v time.Duration) {
			if v > 0 {
				*sum = (*sum*time.Duration(*n) + v) / time.Duration(*n+1)
				*n++
			}
		}
		avg(&st.Connect, &a.nConn, in.Connect)
		avg(&st.TLS, &a.nTLS, in.TLS)
		avg(&st.TTFB, &a.nTTFB, in.TTFB)
		avg(&st.GatewayRTT, &a.nRTT, in.GatewayRTT)
		if in.Quality >= 0 {
			a.sumQ += in.Quality
			a.nQ++
		}
	}
	for _, k := range order {
		a := buckets[k]
		a.r.Stats.Quality = -1
		if a.nQ > 0 {
			a.r.Stats.Quality = a.sumQ / a.nQ
		}
		out = append(out, a.r)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Time.Before(out[j].Time) })
	return out
}
