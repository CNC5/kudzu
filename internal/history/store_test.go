package history

import (
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)

func sample(t time.Time, chain string, hop int, up int64) Record {
	return Record{Time: t, Kind: Sample, Series: Series{Chain: chain, Hop: hop, Pool: "p", Link: "l" + chain},
		Stats: Stats{Up: up, Down: up * 3, OK: 2, ProbeOK: 1, Connect: 40 * time.Millisecond, TTFB: 120 * time.Millisecond, Quality: -1}}
}

func event(t time.Time, cause string) Record {
	return Record{Time: t, Kind: Event, Series: Series{Chain: "main", Hop: 0, Pool: "p", Link: "lmain"},
		What: "fault", Cause: cause, Confidence: "high", Detail: []string{"server (direct): TCP ok", "trigger: rst"}, Addr: "203.0.113.9:443",
		Attrs: map[string]string{"trigger": "rst", "hops": "2", "evidence": `{"flows":[{"up":512}]}`}}
}

// Blocks written before attrs (version 1) still read, without them; a
// version 2 block keeps them.
func TestBlockVersions(t *testing.T) {
	recs := []Record{sample(t0, "main", 0, 10), event(t0.Add(time.Second), "auth")}
	ids := []uint32{0, 0}
	series := func(uint32) Series { return recs[1].Series }
	for _, v := range []int{1, 2} {
		payload, err := encodeBlock(recs, ids, v)
		if err != nil {
			t.Fatal(err)
		}
		got, err := decodeBlock(payload, v, series)
		if err != nil {
			t.Fatalf("version %d: %v", v, err)
		}
		e := got[1]
		if e.Cause != "auth" || len(e.Detail) != 2 || e.Addr == "" {
			t.Fatalf("version %d event: %+v", v, e)
		}
		switch {
		case v == 1 && e.Attrs != nil:
			t.Errorf("version 1 decoded attrs %v", e.Attrs)
		case v == 2 && !reflect.DeepEqual(e.Attrs, recs[1].Attrs):
			t.Errorf("version 2 attrs %v, want %v", e.Attrs, recs[1].Attrs)
		}
	}
	if blockVersion([]byte("KZB9")) != 0 || blockVersion([]byte(frameMagicV1)) != 1 {
		t.Error("blockVersion")
	}
}

func TestRoundTrip(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	var want []Record
	for i := 0; i < 50; i++ {
		r := sample(t0.Add(time.Duration(i)*10*time.Second), "main", i%2, int64(1000+i*7))
		want = append(want, r)
		s.Append(r)
	}
	e := event(t0.Add(5*time.Minute), "dpi-sni-filter")
	want = append(want, e)
	s.Append(e)
	host := Record{Time: t0.Add(6 * time.Minute), Kind: Sample, Series: HostSeries, Stats: Stats{GatewayRTT: 2500 * time.Microsecond, Quality: 64}}
	want = append(want, host)
	s.Append(host)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	sort.SliceStable(want, func(i, j int) bool { return want[i].Time.Before(want[j].Time) })
	r, err := OpenReadOnly(dir)
	if err != nil {
		t.Fatal(err)
	}
	got, _, err := r.Query(Query{})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(want) {
		t.Fatalf("got %d records, want %d", len(got), len(want))
	}
	for i := range want {
		if !reflect.DeepEqual(got[i], want[i]) {
			t.Fatalf("record %d:\n got %+v\nwant %+v", i, got[i], want[i])
		}
	}
	for _, f := range []string{"20261220.kzh", "20261220.kzi", "series.json"} {
		st, err := os.Stat(filepath.Join(dir, f))
		if err != nil || st.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", f, err, st)
		}
	}
}

// A query decodes only the blocks the index says can match.
func TestQuerySkipsBlocks(t *testing.T) {
	s, _ := Open(t.TempDir(), Options{})
	for h := 0; h < 6; h++ {
		for i := 0; i < 10; i++ {
			s.Append(sample(t0.Add(time.Duration(h)*time.Hour+time.Duration(i)*time.Second), "main", 0, 10))
		}
		s.Flush()
	}
	s.Append(event(t0.Add(3*time.Hour+30*time.Minute), "dpi-sni-filter"))
	s.Flush()

	got, qs, _ := s.Query(Query{From: t0.Add(2 * time.Hour), To: t0.Add(2*time.Hour + time.Minute)})
	if len(got) != 10 || qs.Blocks != 1 || qs.Skipped != 6 {
		t.Errorf("time range: %d records, %+v", len(got), qs)
	}
	got, qs, _ = s.Query(Query{Causes: []string{"dpi-sni-filter"}})
	if len(got) != 1 || got[0].Cause != "dpi-sni-filter" || qs.Blocks != 1 {
		t.Errorf("cause: %d records, %+v", len(got), qs)
	}
	got, qs, _ = s.Query(Query{Causes: []string{"gateway-unreachable"}})
	if len(got) != 0 || qs.Blocks != 0 {
		t.Errorf("absent cause: %d records, %+v", len(got), qs)
	}
	one := 1
	if got, qs, _ = s.Query(Query{Hop: &one}); len(got) != 0 || qs.Blocks != 0 {
		t.Errorf("absent hop: %d records, %+v", len(got), qs)
	}
	if got, _, _ = s.Query(Query{Kinds: []Kind{Sample}, Limit: 5}); len(got) != 5 || !got[4].Time.Equal(t0.Add(5*time.Hour+9*time.Second)) {
		t.Errorf("limit: %+v", got)
	}
}

// A block torn by a crash, or written without its index entry, is cut off
// on open; what came before survives.
func TestRepair(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir, Options{})
	for i := 0; i < 3; i++ {
		s.Append(sample(t0.Add(time.Duration(i)*time.Second), "main", 0, 10))
		s.Flush()
	}
	seg, idx := filepath.Join(dir, "20261220.kzh"), filepath.Join(dir, "20261220.kzi")
	st, _ := os.Stat(seg)
	// Tear the last block and add a half index entry.
	os.Truncate(seg, st.Size()-3)
	f, _ := os.OpenFile(idx, os.O_APPEND|os.O_WRONLY, 0)
	f.Write(make([]byte, 20))
	f.Close()

	s, err := Open(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	got, _, _ := s.Query(Query{})
	if len(got) != 2 {
		t.Fatalf("%d records survive", len(got))
	}
	if st, _ := os.Stat(idx); st.Size() != 2*entrySize {
		t.Errorf("index is %d bytes", st.Size())
	}
	// And it appends cleanly after.
	s.Append(sample(t0.Add(time.Minute), "main", 0, 10))
	s.Flush()
	if got, _, _ = s.Query(Query{}); len(got) != 3 {
		t.Errorf("%d records after append", len(got))
	}
}

func TestPrune(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir, Options{Retention: 48 * time.Hour})
	for d := 0; d < 5; d++ {
		s.Append(sample(t0.AddDate(0, 0, d), "main", 0, 10))
	}
	s.Flush()
	now := t0.AddDate(0, 0, 4)
	s.Prune(now)
	days, _ := s.days()
	if want := []string{"20261222", "20261223", "20261224"}; !reflect.DeepEqual(days, want) {
		t.Errorf("retention kept %v", days)
	}
	s.opt = Options{MaxBytes: 1}
	s.Prune(now)
	if days, _ = s.days(); !reflect.DeepEqual(days, []string{"20261224"}) {
		t.Errorf("size limit kept %v (today always stays)", days)
	}
}

// A day of 10s samples for three hops and the host stays small.
func TestFootprint(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir, Options{})
	n := 0
	for i := 0; i < 8640; i++ {
		at := t0.Add(time.Duration(i) * 10 * time.Second).Add(time.Duration(rand.IntN(50)) * time.Millisecond)
		for h := 0; h < 3; h++ {
			up := int64(rand.IntN(4000))
			s.Append(Record{Time: at, Kind: Sample, Series: Series{Chain: "main", Hop: h, Pool: "p", Link: "l"},
				Stats: Stats{Up: up, Down: up * 6, OK: int64(rand.IntN(3)), ProbeOK: int64(rand.IntN(2)),
					Connect: time.Duration(30+rand.IntN(20)) * time.Millisecond, TTFB: time.Duration(100+rand.IntN(80)) * time.Millisecond, Quality: -1}})
			n++
		}
		s.Append(Record{Time: at, Kind: Sample, Series: HostSeries, Stats: Stats{GatewayRTT: time.Duration(1500+rand.IntN(900)) * time.Microsecond, Quality: 60 + rand.IntN(5)}})
		n++
	}
	s.Close()
	size := s.Size()
	t.Logf("%d records: %d bytes (%.1f B/record)", n, size, float64(size)/float64(n))
	if per := float64(size) / float64(n); per > 10 {
		t.Errorf("%.1f bytes per record", per)
	}
}

func TestDownsample(t *testing.T) {
	var recs []Record
	for i := 0; i < 6; i++ {
		recs = append(recs, sample(t0.Add(time.Duration(i)*20*time.Second), "main", 0, 10))
	}
	recs = append(recs, event(t0.Add(30*time.Second), "link-down"))
	out := Downsample(recs, time.Minute)
	if len(out) != 3 || out[0].Stats.Up != 30 || out[0].Stats.TTFB != 120*time.Millisecond || out[1].Kind != Event {
		t.Fatalf("%+v", out)
	}
}
