// Package history keeps kudzu's stats samples and diagnosis events on disk,
// compact and quick to search: one segment per UTC day (YYYYMMDD.kzh) of
// flate-compressed, column-encoded blocks, and beside it an index
// (YYYYMMDD.kzi) of one fixed entry per block holding its time range and
// masks of the series, kinds and causes in it. A query reads the indexes
// (a few KB a day), skips the blocks that cannot match, and decodes only
// the rest. series.json names the series.
package history

import (
	"fmt"
	"strconv"
	"time"
)

// Kind is what a record is.
type Kind uint8

const (
	// Sample is one series' stats over a sample interval.
	Sample Kind = 1
	// Event is something that happened: a diagnosis, a hold, a failover.
	Event Kind = 2
)

func (k Kind) String() string {
	switch k {
	case Sample:
		return "sample"
	case Event:
		return "event"
	}
	return "unknown"
}

func (k Kind) MarshalText() ([]byte, error) { return []byte(k.String()), nil }

func (k *Kind) UnmarshalText(b []byte) error {
	v, ok := ParseKind(string(b))
	if !ok {
		return fmt.Errorf("unknown record kind %q", b)
	}
	*k = v
	return nil
}

// ParseKind is the kind named s.
func ParseKind(s string) (Kind, bool) {
	switch s {
	case "sample", "samples":
		return Sample, true
	case "event", "events":
		return Event, true
	}
	return 0, false
}

// Series is what a record is about: one hop running one link, or (Hop -1,
// no chain) the host's own network.
type Series struct {
	Chain string `json:"chain,omitempty"`
	Hop   int    `json:"hop"`
	Pool  string `json:"pool,omitempty"`
	Link  string `json:"link,omitempty"`
}

// HostSeries is the host's own network.
var HostSeries = Series{Hop: -1}

func (s Series) key() string {
	return s.Chain + "\x00" + strconv.Itoa(s.Hop) + "\x00" + s.Pool + "\x00" + s.Link
}

// Stats are a sample's numbers, all over the sample interval.
type Stats struct {
	// Up and Down are user bytes each way; OK and Dead user flows.
	Up, Down, OK, Dead int64
	// ProbeOK and ProbeFail are probe requests.
	ProbeOK, ProbeFail int64
	// Connect, TLS and TTFB are the probes' median timings.
	Connect, TLS, TTFB time.Duration
	// GatewayRTT and Quality (Wi-Fi, 0-100; -1 unknown) are the host's.
	GatewayRTT time.Duration
	Quality    int
}

// Record is one sample or event.
type Record struct {
	Time   time.Time `json:"time"`
	Kind   Kind      `json:"kind"`
	Series Series    `json:"series"`
	// Stats are a sample's.
	Stats Stats `json:"stats,omitzero"`
	// What happened (an event): fault, clear, hold, recover, diagnose,
	// heartbeat, failover, select, restart, unit-exit, refresh.
	What string `json:"what,omitempty"`
	// Cause, Confidence and Detail are a diagnosis's; Addr the server it
	// checked.
	Cause      string   `json:"cause,omitempty"`
	Confidence string   `json:"confidence,omitempty"`
	Detail     []string `json:"detail,omitempty"`
	Addr       string   `json:"addr,omitempty"`
	// Attrs are an event's other facts: a diagnosis's trigger and its
	// evidence as JSON (diag.Snapshot), a failover's from and to links, a
	// unit exit's error, ...
	Attrs map[string]string `json:"attrs,omitempty"`
}

// numFields is how many numbers a record's stats encode to.
const numFields = 11

func (s Stats) fields() [numFields]int64 {
	return [numFields]int64{s.Up, s.Down, s.OK, s.Dead, s.ProbeOK, s.ProbeFail,
		s.Connect.Milliseconds(), s.TLS.Milliseconds(), s.TTFB.Milliseconds(),
		s.GatewayRTT.Microseconds(), int64(s.Quality) + 1}
}

func statsOf(f [numFields]int64) Stats {
	return Stats{Up: f[0], Down: f[1], OK: f[2], Dead: f[3], ProbeOK: f[4], ProbeFail: f[5],
		Connect: time.Duration(f[6]) * time.Millisecond, TLS: time.Duration(f[7]) * time.Millisecond,
		TTFB: time.Duration(f[8]) * time.Millisecond, GatewayRTT: time.Duration(f[9]) * time.Microsecond,
		Quality: int(f[10]) - 1}
}
