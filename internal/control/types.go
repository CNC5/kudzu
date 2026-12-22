// Package control is the control socket's wire format and its client: the
// daemon serves these types, `kudzu status` and `kudzu tui` read them.
package control

import "time"

// Status is a point-in-time snapshot of the daemon's state, served at /status.
type Status struct {
	// Name is the NodeConfig's metadata.name.
	Name      string           `json:"name"`
	Chains    []ChainStatus    `json:"chains"`
	Listeners []ListenerStatus `json:"listeners"`
	// Subscriptions and Links count the config's subscriptions and
	// standalone links.
	Subscriptions int `json:"subscriptions"`
	Links         int `json:"links"`
	// Bridges are the running bridge listeners, by name.
	Bridges      []BridgeStatus `json:"bridges,omitempty"`
	StartTime    time.Time      `json:"start_time"`
	LastRefresh  time.Time      `json:"last_refresh"`
	Uptime       string         `json:"uptime"`
	Traffic      Traffic        `json:"traffic"`
	ProbeEnabled bool           `json:"probe_enabled"`
}

// ChainStatus is one named chain: its hops entry first, its probe, and the
// user flows through its exit that got a byte back (OK) or none (Dead).
type ChainStatus struct {
	Name  string      `json:"name"`
	Up    bool        `json:"up"`
	Hops  []HopStatus `json:"hops"`
	Probe ProbeStatus `json:"probe"`
	OK    int64       `json:"ok"`
	Dead  int64       `json:"dead"`
}

// ProbeStatus is a chain's last liveness probe.
type ProbeStatus struct {
	Time       time.Time `json:"time"`
	OK         bool      `json:"ok"`
	Dest       string    `json:"dest,omitempty"`
	FailStreak int       `json:"fail_streak"`
}

// HopStatus is one chain hop: its pool, the link it runs (Index of Size) and
// the bytes through its core's ingress (for the exit hop, all traffic out).
type HopStatus struct {
	Pool  string `json:"pool"`
	Index int    `json:"index"`
	Size  int    `json:"size"`
	Link  string `json:"link,omitempty"`
	Core  string `json:"core,omitempty"`
	Up    bool   `json:"up"`
	Bytes Bytes  `json:"bytes"`
}

// Bytes is an up/down byte pair.
type Bytes struct {
	Up   int64 `json:"up"`
	Down int64 `json:"down"`
}

// ListenerStatus is one user listener: Addr is its listen address or tun
// device, Route where its traffic leaves, Running whether it is serving.
// Bytes are the user bytes through its route's target, so listeners sharing
// a route share them.
type ListenerStatus struct {
	Name    string `json:"name"`
	Type    string `json:"type"`
	Addr    string `json:"addr"`
	Route   string `json:"route"`
	Running bool   `json:"running"`
	Bytes   Bytes  `json:"bytes"`
}

// Traffic is the router's cumulative user and probe bytes, direct ones
// included.
type Traffic struct {
	UserUp    int64 `json:"user_up"`
	UserDown  int64 `json:"user_down"`
	ProbeUp   int64 `json:"probe_up"`
	ProbeDown int64 `json:"probe_down"`
}

// Chain returns the named chain, or nil.
func (s *Status) Chain(name string) *ChainStatus {
	for i := range s.Chains {
		if s.Chains[i].Name == name {
			return &s.Chains[i]
		}
	}
	return nil
}

// BridgeStatus is one running bridge listener: its bridge device, the tun
// device it is sealed into, whether the seal routes into that tun right now,
// and its DHCP server's leases.
type BridgeStatus struct {
	Name     string      `json:"name"`
	Device   string      `json:"device"`
	Tun      string      `json:"tun"`
	Attached bool        `json:"attached"`
	Leases   []DHCPLease `json:"leases,omitempty"`
}

// DHCPLease is a lease of a bridge's DHCP server.
type DHCPLease struct {
	MAC      string    `json:"mac"`
	IP       string    `json:"ip"`
	Expires  time.Time `json:"expires"`
	Hostname string    `json:"hostname,omitempty"`
}

// PoolStatus is one pool and the links placed on a core, in failover order,
// served at /pools. It carries no credentials.
type PoolStatus struct {
	Name          string     `json:"name"`
	Subscriptions []string   `json:"subscriptions,omitempty"`
	Links         []LinkInfo `json:"links"`
}

// LinkInfo is one placed link of a pool.
type LinkInfo struct {
	Index    int    `json:"index"`
	Name     string `json:"name"`
	Type     string `json:"type"`
	Security string `json:"security,omitempty"`
	Server   string `json:"server"`
	Core     string `json:"core"`
}

// LogRecord is one daemon log record, served at /logs. Seq increases by one
// per record.
type LogRecord struct {
	Seq   uint64            `json:"seq"`
	Time  time.Time         `json:"time"`
	Level string            `json:"level"`
	Msg   string            `json:"msg"`
	Attrs map[string]string `json:"attrs,omitempty"`
}

// ConfigDoc is the daemon's config file, served at /config. Hash is the hex
// SHA-256 of Content; a PUT names the hash it edited so a concurrent change
// is refused rather than overwritten.
type ConfigDoc struct {
	Path    string `json:"path"`
	Content string `json:"content"`
	Hash    string `json:"hash"`
}

// SelectRequest pins hop Hop of chain Chain to link Index of its pool.
type SelectRequest struct {
	Chain string `json:"chain"`
	Hop   int    `json:"hop"`
	Index int    `json:"index"`
}

// PutConfigRequest replaces the config file with Content, provided it still
// hashes to BaseHash.
type PutConfigRequest struct {
	Content  string `json:"content"`
	BaseHash string `json:"base_hash"`
}

// ActionResult is the reply to an action; Note says what happened when it
// differs from what was asked (a selected link stepped past, say).
type ActionResult struct {
	Note string `json:"note,omitempty"`
	Hash string `json:"hash,omitempty"`
}
