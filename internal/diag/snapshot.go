package diag

import (
	"encoding/json"
	"time"
)

// Snapshot limits: a snapshot keeps the latest flows and probes of each
// kind, so a diagnosis's record stays a few KB.
const (
	snapshotFlows  = 32
	snapshotProbes = 16
)

// Snapshot is the structured evidence behind a diagnosis, as the history
// records it (JSON in the event's "evidence" attr) for later analysis. It
// names no address past the gateway: the server's is the record's Addr,
// shown only to the daemon's owner. Timings are in milliseconds.
type Snapshot struct {
	Trigger   string          `json:"trigger,omitempty"`
	Hop       int             `json:"hop"`
	Hops      int             `json:"hops"`
	Local     *LocalSnapshot  `json:"local,omitempty"`
	Control   *ControlSnap    `json:"control,omitempty"`
	Server    *ServerSnapshot `json:"server,omitempty"`
	Prefix    []ProbeSnapshot `json:"prefix,omitempty"`
	Exit      []ProbeSnapshot `json:"exit,omitempty"`
	Flows     []FlowSnapshot  `json:"flows,omitempty"`
	Signals   map[string]int  `json:"signals,omitempty"`
	UnitExits int             `json:"unitExits,omitempty"`
	UnitErr   string          `json:"unitErr,omitempty"`
}

// LocalSnapshot is LocalEvidence without the host's own address.
type LocalSnapshot struct {
	Checked      bool    `json:"checked"`
	NoRoute      bool    `json:"noRoute,omitempty"`
	Iface        string  `json:"iface,omitempty"`
	Gateway      string  `json:"gateway,omitempty"`
	Oper         string  `json:"oper,omitempty"`
	Carrier      *bool   `json:"carrier,omitempty"`
	Wireless     bool    `json:"wireless,omitempty"`
	Quality      int     `json:"quality"`
	Neigh        string  `json:"neigh,omitempty"`
	GatewayProbe Outcome `json:"gatewayProbe,omitempty"`
	GatewayRTTms float64 `json:"gatewayRttMs,omitempty"`
	DNS          Outcome `json:"dns,omitempty"`
}

// ControlSnap is ControlEvidence.
type ControlSnap struct {
	TCP []Outcome `json:"tcp,omitempty"`
	TLS Outcome   `json:"tls,omitempty"`
}

// ServerSnapshot is ServerEvidence without the address.
type ServerSnapshot struct {
	Via       int     `json:"via"`
	UDP       bool    `json:"udp,omitempty"`
	TCP       Outcome `json:"tcp,omitempty"`
	TLSReal   Outcome `json:"tlsReal,omitempty"`
	TLSBenign Outcome `json:"tlsBenign,omitempty"`
}

// ProbeSnapshot is one ProbeResult.
type ProbeSnapshot struct {
	At        time.Time `json:"at"`
	Dest      string    `json:"dest,omitempty"`
	OK        bool      `json:"ok"`
	Stage     Stage     `json:"stage,omitempty"`
	Outcome   Outcome   `json:"outcome,omitempty"`
	SOCKSCode byte      `json:"socksCode,omitempty"`
	ConnectMs float64   `json:"connectMs,omitempty"`
	TLSms     float64   `json:"tlsMs,omitempty"`
	TTFBms    float64   `json:"ttfbMs,omitempty"`
	Body      int64     `json:"body,omitempty"`
}

// FlowSnapshot is one of the route's user flows (router.Flow).
type FlowSnapshot struct {
	End        time.Time `json:"end"`
	Open       bool      `json:"open,omitempty"`
	Up         int64     `json:"up"`
	Down       int64     `json:"down"`
	DurMs      float64   `json:"durMs"`
	IdleMs     float64   `json:"idleMs,omitempty"`
	Unanswered int64     `json:"unanswered,omitempty"`
	Failed     bool      `json:"failed,omitempty"`
	SOCKSCode  byte      `json:"socksCode,omitempty"`
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

func probeSnaps(ps []ProbeResult) []ProbeSnapshot {
	if len(ps) > snapshotProbes {
		ps = ps[len(ps)-snapshotProbes:]
	}
	var out []ProbeSnapshot
	for _, p := range ps {
		out = append(out, ProbeSnapshot{At: p.At.UTC(), Dest: p.Dest, OK: p.OK, Stage: p.Stage, Outcome: p.Outcome,
			SOCKSCode: p.SOCKSCode, ConnectMs: ms(p.Connect), TLSms: ms(p.TLS), TTFBms: ms(p.TTFB), Body: p.Body})
	}
	return out
}

// SnapshotOf is ev as recorded.
func SnapshotOf(ev Evidence) Snapshot {
	s := Snapshot{Trigger: ev.Trigger, Hop: ev.Hop, Hops: ev.Hops, Prefix: probeSnaps(ev.Prefix), Exit: probeSnaps(ev.Exit),
		UnitExits: ev.UnitExits, UnitErr: ev.UnitErr}
	if len(ev.Signals) > 0 {
		s.Signals = ev.Signals
	}
	if l := ev.Local; l != nil {
		s.Local = &LocalSnapshot{Checked: l.Checked, NoRoute: l.NoRoute, Iface: l.Iface, Gateway: l.Gateway, Oper: l.Oper,
			Carrier: l.Carrier, Wireless: l.Wireless, Quality: l.Quality, Neigh: l.Neigh, GatewayProbe: l.GatewayProbe,
			GatewayRTTms: ms(l.GatewayRTT), DNS: l.DNS}
	}
	if c := ev.Control; c != nil {
		s.Control = &ControlSnap{TCP: c.TCP, TLS: c.TLS}
	}
	if sv := ev.Server; sv != nil {
		s.Server = &ServerSnapshot{Via: sv.Via, UDP: sv.UDP, TCP: sv.TCP, TLSReal: sv.TLSReal, TLSBenign: sv.TLSBenign}
	}
	flows := ev.Flows
	if len(flows) > snapshotFlows {
		flows = flows[len(flows)-snapshotFlows:]
	}
	for _, f := range flows {
		s.Flows = append(s.Flows, FlowSnapshot{End: f.End.UTC(), Open: f.Open, Up: f.Up, Down: f.Down, DurMs: ms(f.Dur),
			IdleMs: ms(f.Idle), Unanswered: f.Unanswered, Failed: f.Failed, SOCKSCode: f.SOCKSCode})
	}
	return s
}

// JSON is s encoded for a history attr.
func (s Snapshot) JSON() string {
	b, _ := json.Marshal(s)
	return string(b)
}

// ParseSnapshot reads a history attr written by JSON.
func ParseSnapshot(s string) (Snapshot, error) {
	var out Snapshot
	err := json.Unmarshal([]byte(s), &out)
	return out, err
}
