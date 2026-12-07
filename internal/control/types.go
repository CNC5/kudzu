// Package control is the control socket's wire format and its client: the
// daemon serves these types, `kudzu status` and `kudzu tui` read them.
package control

import "time"

// Status is a point-in-time snapshot of the daemon's state, served at /status.
type Status struct {
	// Name is the NodeConfig's metadata.name.
	Name           string      `json:"name"`
	Hops           []HopStatus `json:"hops"`
	Subscriptions  int         `json:"subscriptions"`
	Links          int         `json:"links"`
	ListenHTTP     string      `json:"listen_http"`
	ListenSOCKS5   string      `json:"listen_socks5"`
	ListenTUN      string      `json:"listen_tun"`
	Bridge         string      `json:"bridge"`
	BridgeAttached bool        `json:"bridge_attached"`
	DHCPLeases     []DHCPLease `json:"dhcp_leases,omitempty"`
	StartTime      time.Time   `json:"start_time"`
	LastRefresh    time.Time   `json:"last_refresh"`
	Uptime         string      `json:"uptime"`
	Traffic        Traffic     `json:"traffic"`

	ProbeEnabled    bool      `json:"probe_enabled"`
	LastProbeTime   time.Time `json:"last_probe_time"`
	LastProbeOK     bool      `json:"last_probe_ok"`
	LastProbeDest   string    `json:"last_probe_dest"`
	ProbeFailStreak int       `json:"probe_fail_streak"`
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
	Bytes struct {
		Up   int64 `json:"up"`
		Down int64 `json:"down"`
	} `json:"bytes"`
}

// Traffic is the router's cumulative counts: user and probe bytes, and the
// user flows through the exit that got a byte back (OK) or none (Dead).
type Traffic struct {
	UserUp    int64 `json:"user_up"`
	UserDown  int64 `json:"user_down"`
	ProbeUp   int64 `json:"probe_up"`
	ProbeDown int64 `json:"probe_down"`
	ExitOK    int64 `json:"exit_ok"`
	ExitDead  int64 `json:"exit_dead"`
}

// DHCPLease is a lease of the bridge's DHCP server.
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

// SelectRequest pins hop Hop to link Index of its pool.
type SelectRequest struct {
	Hop   int `json:"hop"`
	Index int `json:"index"`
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
