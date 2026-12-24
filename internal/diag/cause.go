package diag

// Cause is what a diagnosis blames.
type Cause uint8

// Causes, nearest the host first. Their order is their code in the history
// (a bit of a block's cause mask), so only ever append.
const (
	Unknown Cause = iota
	// LinkDown: the interface towards the server is down, has no carrier,
	// or (Wi-Fi) is not associated.
	LinkDown
	// NoRoute: the host has no route towards the server.
	NoRoute
	// GatewayUnreachable: the next hop (the Wi-Fi/home router) does not
	// answer.
	GatewayUnreachable
	// LocalDNS: the local resolver cannot resolve the hop's server.
	LocalDNS
	// UpstreamDown: the router answers but nothing past it does (the
	// ISP, the modem, the uplink).
	UpstreamDown
	// ServerUnreachable: the path works, the hop's server does not answer
	// (down, or its IP blocked).
	ServerUnreachable
	// ServerRefused: the server's host answers with an RST: nothing
	// listens on the port.
	ServerRefused
	// DPISNIFilter: the server answers a ClientHello naming another site
	// but not one naming its own: filtering on the SNI.
	DPISNIFilter
	// DPITLSBlock: TCP to the server works, any TLS handshake to it fails,
	// while TLS elsewhere works.
	DPITLSBlock
	// DPIProtocol: the server's TCP (and TLS) handshake works, but the
	// tunnel inside is cut: the proxy protocol was recognised.
	DPIProtocol
	// DPIVolumeCutoff: flows freeze after a similar small amount of data:
	// a middlebox cutting connections it could not classify.
	DPIVolumeCutoff
	// AuthRejected: the server refuses the hop's credential.
	AuthRejected
	// ExitEgress: the chain works up to its exit, whose server cannot
	// reach the destinations.
	ExitEgress
	// CoreCrash: the hop's core keeps exiting.
	CoreCrash
	numCauses
)

// Layer is where a cause sits.
type Layer string

const (
	LayerLocal Layer = "local"
	LayerPath  Layer = "path"
	LayerHop   Layer = "hop"
	LayerExit  Layer = "exit"
	LayerCore  Layer = "core"
)

var causeInfo = [numCauses]struct {
	name    string
	layer   Layer
	summary string
}{
	Unknown:            {"unknown", LayerHop, "the hop fails for a reason the evidence does not show"},
	LinkDown:           {"link-down", LayerLocal, "the network interface is down or not associated"},
	NoRoute:            {"no-route", LayerLocal, "the host has no route to the server"},
	GatewayUnreachable: {"gateway-unreachable", LayerLocal, "the local router (gateway) does not answer"},
	LocalDNS:           {"local-dns", LayerLocal, "the local resolver cannot resolve the server"},
	UpstreamDown:       {"upstream-down", LayerPath, "the local router answers but nothing past it does"},
	ServerUnreachable:  {"server-unreachable", LayerHop, "the server does not answer: down, or its address is blocked"},
	ServerRefused:      {"server-refused", LayerHop, "nothing listens on the server's port"},
	DPISNIFilter:       {"dpi-sni-filter", LayerPath, "TLS naming the server's SNI is blocked, other names pass"},
	DPITLSBlock:        {"dpi-tls-block", LayerPath, "TLS to the server is blocked while TCP to it works"},
	DPIProtocol:        {"dpi-protocol", LayerPath, "the handshake passes but the tunnel is cut: the protocol is detected"},
	DPIVolumeCutoff:    {"dpi-volume-cutoff", LayerPath, "flows freeze after a similar few kilobytes"},
	AuthRejected:       {"auth-rejected", LayerHop, "the server refuses the credential"},
	ExitEgress:         {"exit-egress", LayerExit, "the exit cannot reach destinations"},
	CoreCrash:          {"core-crash", LayerCore, "the hop's core keeps exiting"},
}

func (c Cause) String() string {
	if c >= numCauses {
		return "unknown"
	}
	return causeInfo[c].name
}

// Layer is where c sits.
func (c Cause) Layer() Layer {
	if c >= numCauses {
		return LayerHop
	}
	return causeInfo[c].layer
}

// Summary is a one-line description of c.
func (c Cause) Summary() string {
	if c >= numCauses {
		return causeInfo[Unknown].summary
	}
	return causeInfo[c].summary
}

// Local reports whether c is the host's own network: failing over cannot
// help.
func (c Cause) Local() bool { return c.Layer() == LayerLocal || c == UpstreamDown }

// ParseCause is the cause named s.
func ParseCause(s string) (Cause, bool) {
	for c := Cause(0); c < numCauses; c++ {
		if causeInfo[c].name == s {
			return c, true
		}
	}
	return Unknown, false
}

// Causes lists every cause name, in code order.
func Causes() []string {
	out := make([]string, numCauses)
	for c := range out {
		out[c] = causeInfo[c].name
	}
	return out
}

// Confidence is how firmly the evidence points at a cause.
type Confidence string

const (
	Low    Confidence = "low"
	Medium Confidence = "medium"
	High   Confidence = "high"
)
