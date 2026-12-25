package diag

import (
	"time"

	"kudzu/internal/router"
)

// Stage is how far a probe request got.
type Stage string

const (
	// StageDial: opening the flow (through the router, so the hops' SOCKS
	// handshakes).
	StageDial Stage = "dial"
	// StageSOCKS: a hop's ingress refused the request.
	StageSOCKS Stage = "socks"
	// StageTLS: the TLS handshake with the destination, through the tunnel.
	StageTLS Stage = "tls"
	// StageHTTP: after the handshake, waiting for the response.
	StageHTTP Stage = "http"
	// StageBody: the response began, its body stopped (a volume cut-off
	// freezes it here).
	StageBody Stage = "body"
	StageDone Stage = "done"
)

// ProbeResult is one probe request through a chain (or a prefix of it).
type ProbeResult struct {
	At        time.Time
	Dest      string
	OK        bool
	Stage     Stage
	Outcome   Outcome
	SOCKSCode byte
	// Connect is up to the TLS handshake (the router dial and every hop's
	// SOCKS handshake), TLS the handshake, TTFB request written to the
	// first response byte.
	Connect, TLS, TTFB time.Duration
	// Body is the response body bytes read, as sent (not decompressed).
	Body int64
}

// LocalEvidence is the host's own network towards a server, as Local found
// it.
type LocalEvidence struct {
	// Checked is false when nothing could be read (not Linux, no ip).
	Checked bool
	// NoRoute: the kernel has no route towards the server.
	NoRoute bool
	// Iface is the interface the route leaves by, Src the address it
	// uses, Gateway its next hop (empty: on-link).
	Iface, Src, Gateway string
	// Oper is the interface's operstate (up, down, dormant, unknown, ...);
	// Carrier whether it has one (nil: unknown).
	Oper    string
	Carrier *bool
	// Wireless: a Wi-Fi interface; Quality its link quality (0-100, -1
	// unknown).
	Wireless bool
	Quality  int
	// Neigh is the gateway's neighbour state (REACHABLE, STALE, FAILED,
	// INCOMPLETE, ...; empty: none).
	Neigh string
	// GatewayProbe is an active check of the gateway (TCP to a few ports:
	// an RST answers too); GatewayRTT the fastest answer.
	GatewayProbe Outcome
	GatewayRTT   time.Duration
	// DNS is the local resolution of the server's name (when it is one).
	DNS Outcome
}

// ControlEvidence is direct checks of hosts that have nothing to do with
// the chain: is the internet past the router there at all?
type ControlEvidence struct {
	// TCP is one outcome per control host.
	TCP []Outcome
	// TLS is a handshake with one of them.
	TLS Outcome
}

// ServerEvidence is checks of one hop's server: direct for hop 0, through
// the hop before it otherwise.
type ServerEvidence struct {
	// Addr is the server's host:port (not shown to unprivileged readers).
	Addr string
	// Via is the hop the checks went through (-1: direct).
	Via int
	// UDP: the server is reached over UDP, so TCP and TLS were not tried.
	UDP bool
	TCP Outcome
	// TLSReal is a handshake naming the hop's own SNI, TLSBenign one
	// naming an unrelated popular site (NotRun when the hop is not TLS).
	TLSReal, TLSBenign Outcome
}

// Evidence is everything known about one failure of a chain.
type Evidence struct {
	// Hop is the hop blamed by localization; Hops the chain's length.
	Hop, Hops int
	// Trigger is what noticed the failure (stall, rst, dead-flows, probe,
	// unit-exits, manual).
	Trigger string
	// Onset is when what the trigger noticed began (zero: unknown).
	Onset   time.Time
	Local   *LocalEvidence
	Control *ControlEvidence
	Server  *ServerEvidence
	// Prefix are probes through hop 0, hops 0-1, ... up to the blamed hop.
	Prefix []ProbeResult
	// Exit are the latest probe results through the whole chain.
	Exit []ProbeResult
	// Flows are the route target's recently ended user flows.
	Flows []router.Flow
	// Signals counts the blamed hop's recent core log signals by name.
	Signals map[string]int
	// UnitExits is how often the blamed hop's core exited lately, UnitErr
	// the latest exit.
	UnitExits int
	UnitErr   string
}

// Diagnosis is a verdict on one failure.
type Diagnosis struct {
	At         time.Time
	Cause      Cause
	Hop        int
	Confidence Confidence
	// Evidence are the observations it rests on, in words, without
	// addresses past the gateway; Addr is the server's (when checked).
	Evidence []string
	Addr     string
}

// Layer is where the cause sits.
func (d Diagnosis) Layer() Layer { return d.Cause.Layer() }
