package config

import (
	"fmt"
	"strings"
)

// Doc documents one config key. Path is dotted from the config root; list
// elements add no path segment (subscriptions.url, not subscriptions[].url).
type Doc struct {
	Path    string
	Type    string
	Default string
	Desc    string
}

// Envelope documents the manifest around the spec: what `kudzu explain`
// shows with no key.
var Envelope = []Doc{
	{"apiVersion", "string", "", "Always " + APIVersion + "."},
	{"kind", "string", "", "NodeConfig. The same file may also hold Core and CoreConfig documents (separated by ---), defining cores inline; they load after cores.files and replace a core of the same name."},
	{"metadata", "object", "", "The config's identity."},
	{"metadata.name", "string", "", "A lowercase DNS label naming this node's config; shown by `kudzu status`."},
	{"spec", "object", "", "Everything the node runs; `kudzu explain spec.<key>` for each key below."},
}

// Docs is the reference behind `kudzu explain`, rooted at spec. Order is the
// display order.
// TestDocsCoverConfig keeps it in sync with the Config struct's yaml tags.
var Docs = []Doc{
	{"cores", "object", "", "Proxy cores. xray (vless, vmess, trojan, shadowsocks) and trusttunnel (tt) are compiled in as Core/CoreConfig manifests; their binaries come from the copy bundled into kudzu, else a verified download into <dataDir>/cores."},
	{"cores.files", "list of string", "", "Extra Core/CoreConfig manifest files (multi-document YAML). A Core with a default's name replaces it, together with its CoreConfig."},
	{"cores.prefer", "map type -> core", "", "Core to use for an outbound type that several cores declare, e.g. vless: xray."},
	{"cores.binaries", "map core -> path", "", "Run this executable for the core instead of the verified download, e.g. xray: /usr/bin/xray. Not digest-checked."},

	{"listeners", "list of object", "http + socks", "User-facing inbounds, each routed to a chain (or to a hop of one). Omit the whole section for an http listener on 127.0.0.1:8080 and a socks listener on 127.0.0.1:1080. At least one must be enabled."},
	{"listeners.name", "string", "the type", "A lowercase DNS label, unique among listeners; shown by `kudzu status`."},
	{"listeners.type", "string", "", "Required. http (CONNECT + absolute-URI proxy), socks (SOCKS5, CONNECT + UDP ASSOCIATE), tun (Linux; needs CAP_NET_ADMIN and the ip tool: kudzu creates the device, assigns the address and brings it up; it stays up across failovers, and routing host traffic into it is up to you) or bridge (Linux; a host bridge for VMs/containers that may reach the network only through kudzu: kudzu owns the bridge address (the guests' gateway), optionally serves DHCP, and seals the bridge into a tun device of its own (nft table + ip rules, fail closed while the tunnel is down), so guests leave by the listener's route. The seal outlives kudzu, even when the listener is removed; remove it with `kudzu unseal`. Needs CAP_NET_ADMIN, CAP_NET_BIND_SERVICE, ip and nft. Private ranges are routed direct, so guests can reach the host's LAN). http and socks are unauthenticated: keep them on loopback."},
	{"listeners.enabled", "bool", "true", "Set false to switch the listener off without deleting it. A bridge switched off stays sealed with no connectivity."},
	{"listeners.listen", "string", "127.0.0.1:8080 (http), 127.0.0.1:1080 (socks)", "http/socks: host:port to bind."},
	{"listeners.device", "string", "tun0 (tun)", "tun: device name. bridge: required, the bridge device guests attach to. 1-15 characters, no spaces or slashes; tun devices, bridges and bridges' tuns may not share a name."},
	{"listeners.address", "string", "10.0.0.1/24 (tun)", "tun: device address in CIDR form. bridge: required, kudzu's own IPv4 address on the bridge in CIDR form, e.g. 10.77.0.1/24; guests use it as gateway. Subnets of tun and bridge listeners may not overlap."},
	{"listeners.mtu", "int", "1500", "tun: device MTU. bridge: MTU of the bridge's tun, advertised over DHCP unless dhcp.mtu is set."},
	{"listeners.route", "string", "the only chain", "Where the listener's traffic leaves: <chain> for the chain's exit, or <chain>/<i> to leave after hop i (0 is the entry). Required when there are several chains. Private destinations always go direct."},
	{"listeners.tun", "string", "kzb-<device>", "bridge: name of the bridge's own tun device. Unset, it is kzb-<device> (cut to 15 characters), with -2, -3, ... appended when a listener already uses the name, or when another interface on the host has it at startup."},
	{"listeners.create", "bool", "false", "bridge: create the bridge if it does not exist (and delete it again on unseal)."},
	{"listeners.routeTable", "int", "7100, 7102, ...", "bridge: routing table holding the bridge's default route via its tun. The ip rule priorities are routeTable and routeTable+1, so bridges' tables must be at least 2 apart. Unset, the lowest free even table from 7100 is taken. Range 1-32764, not 253-255."},
	{"listeners.dhcp", "object", "", "bridge: DHCPv4 server on the bridge. Omit to only set up the bridge address. Keep the range clear of Docker's --ip-range. Leases persist to <dataDir>/dhcp-leases-<listener name>.json."},
	{"listeners.dhcp.range", "string", "", "Required. Pool as first-last, e.g. 10.77.0.100-10.77.0.250. Must lie inside the bridge subnet and exclude the bridge address."},
	{"listeners.dhcp.dns", "list of string", "[1.1.1.1]", "DNS servers handed to guests. They must be reachable through the tunnel."},
	{"listeners.dhcp.lease", "duration", "12h", "Lease time, at least 1m."},
	{"listeners.dhcp.mtu", "int", "0", "Advertised MTU, 576-65535. 0 advertises the listener's mtu."},
	{"listeners.dhcp.reservations", "map MAC -> IPv4", "", "Static leases, e.g. \"aa:bb:cc:dd:ee:ff\": 10.77.0.50. Addresses must be in the bridge subnet, unique, and not the bridge address."},

	{"subscriptions", "list of object", "", "Subscription URLs (base64 proxy link lists). Required unless links is set."},
	{"subscriptions.url", "string", "", "Required. Subscription URL."},
	{"subscriptions.name", "string", "", "Label used in logs and status."},
	{"subscriptions.userAgent", "string", "", "User-Agent header sent when fetching."},
	{"subscriptions.headers", "map string -> string", "", "Extra HTTP headers sent when fetching (some providers check device headers)."},
	{"subscriptions.filter", "object", "", "Keep only matching links. A node is either a leaf (field/op/value) or a branch (and/or holding a list of nodes); any node can be negated with not: true. `kudzu use <url>` builds one interactively."},
	{"subscriptions.filter.field", "string", "", "Leaf: what to match. One of name, protocol, host, port, user, network, security, sni, alpn, flow, path."},
	{"subscriptions.filter.op", "string", "contains", "Leaf: contains, equals, prefix, suffix or regex. All are case-insensitive except regex."},
	{"subscriptions.filter.value", "string", "", "Leaf: the text or regex to match against."},
	{"subscriptions.filter.and", "list of filter", "", "Branch: matches when every sub-filter matches. Cannot be mixed with a leaf."},
	{"subscriptions.filter.or", "list of filter", "", "Branch: matches when any sub-filter matches. Cannot be mixed with a leaf."},
	{"subscriptions.filter.not", "bool", "false", "Negate this node."},
	{"links", "list of string", "", "Standalone proxy links, always tried ahead of subscription links. Schemes: vless, vmess, trojan, ss, tt. Check one with `kudzu test '<link>'`."},

	{"pools", "map name -> pool", "", "Named failover groups for chain hops. Omit for one implicit pool, default, holding every subscription and link (a one-hop chain named default). With pools set, every subscription needs a unique name and must be in a pool, and top-level links are not allowed."},
	{"pools.subscriptions", "list of string", "", "Names of subscriptions whose links the pool draws from."},
	{"pools.links", "list of string", "", "Standalone links in the pool, tried ahead of its subscription links."},
	{"pools.filter", "object", "", "Keep only matching subscription links, applied after each subscription's own filter. Same syntax as subscriptions.filter."},
	{"pools.filter.field", "string", "", "Leaf: what to match (see subscriptions.filter.field)."},
	{"pools.filter.op", "string", "contains", "Leaf: contains, equals, prefix, suffix or regex."},
	{"pools.filter.value", "string", "", "Leaf: the text or regex to match against."},
	{"pools.filter.and", "list of filter", "", "Branch: matches when every sub-filter matches."},
	{"pools.filter.or", "list of filter", "", "Branch: matches when any sub-filter matches."},
	{"pools.filter.not", "bool", "false", "Negate this node."},
	{"chains", "map name -> list of pool", "{default: [default]}", "Named chains, each listing pools in hop order: the first hop dials its server directly, each later hop reaches its server through the hops before it, and the last hop is where traffic leaves. At most 8 hops. Each hop fails over within its own pool, and each chain fails over on its own; a pool may appear in several chains and more than once in one. Required with pools, and every pool must be in a chain. Listeners pick a chain with route."},

	{"refreshInterval", "duration", "24h", "How often subscriptions are re-fetched. They are also re-fetched when every proxy has failed and when the subscription set changes."},
	{"cacheFile", "string", "./kudzu-cache.json", "Where every pool's fetched links are cached (0600), so the chain can start without network."},
	{"dataDir", "string", ".", "Directory for state: dhcp-leases-<bridge listener>.json, seal-state.json and the diagnostics history under history/."},
	{"stallDetectionWindow", "int", "50", "Polls (100ms each) of silence on a route after a transfer, with its flows still open, before kudzu checks the chain (a probe through it when probes may run, else the cut-off pattern of its flows) and fails over if the check fails."},
	{"logLevel", "string", "info", "debug, info, warn or error."},
	{"controlSocket", "string", "/run/kudzu/kudzu.sock", "Unix socket for `kudzu status`. Default is /run/kudzu/kudzu.sock as root, else $XDG_RUNTIME_DIR/kudzu/kudzu.sock."},

	{"probe", "object", "", "Active liveness probe: synthetic browser-like traffic through the chain that catches a dead link while you are idle. Timing is a bursty ON/OFF process, and it stays silent while your own traffic flows. The whole block is optional."},
	{"probe.enabled", "bool", "true", "Set false to disable the probe. The passive visibility profile disables it as well."},
	{"probe.thinkMedian", "duration", "45s", "Median of the heavy-tailed gap between bursts."},
	{"probe.thinkMax", "duration", "300s", "Ceiling on a single gap. Must be >= thinkMedian."},
	{"probe.burstMin", "int", "1", "Minimum requests per burst."},
	{"probe.burstMax", "int", "4", "Maximum requests per burst. Must be >= burstMin."},
	{"probe.intraMean", "duration", "1200ms", "Mean spacing between requests inside a burst."},
	{"probe.idleGrace", "duration", "8s", "Skip a burst if real traffic was seen this recently."},
	{"probe.timeout", "duration", "10s", "Per-request deadline."},
	{"probe.failureThreshold", "int", "3", "Consecutive failed requests before failing over."},
	{"probe.destinations", "list of string", "built-in pool", "Override the probed sites. Each must be an https:// URL."},

	{"diagnostics", "object", "", "Fault diagnosis: which hop failed and why (the local link or Wi-Fi/router, the path past it, the server, DPI, the core), shown by `kudzu status`, `kudzu diag` and the TUI's Health tab, and kept with traffic stats in a history (`kudzu history`)."},
	{"diagnostics.visibility", "string", "unset", "The network visibility profile: what diagnosis may send. passive sends nothing at all (and turns the liveness probe off); inTunnelHeartbeat adds checks through the tunnel, on faults and on a jittered heartbeat; directOnFault adds direct checks of the gateway, the control hosts, local DNS and hop 0's server while a fault is open; directHeartbeat runs those direct checks on the heartbeat too. Unset: diagnosis sends nothing and the probe runs as configured, with a reminder to choose (`kudzu diag profile`)."},
	{"diagnostics.holdOnLocalFault", "bool", "true", "While the host's own network is down (link, route, gateway, local DNS, uplink), keep every hop on its link instead of failing over through the pools."},
	{"diagnostics.controlHosts", "list of host:port", "[1.1.1.1:443, 9.9.9.9:443]", "Hosts unrelated to any chain, dialled directly (directOnFault and up) to tell a dead uplink from a dead server."},
	{"diagnostics.benignSNI", "string", "a probe destination's host", "The unrelated TLS server name a hop's server is also greeted with, to tell SNI filtering from a dead or blocked server. Sent to a proxy server only while a fault is open."},
	{"diagnostics.heartbeatMedian", "duration", "10m", "Median of the heavy-tailed gap between heartbeat checks (inTunnelHeartbeat and up)."},
	{"diagnostics.heartbeatMax", "duration", "1h", "Ceiling on a single heartbeat gap. Must be >= heartbeatMedian."},
	{"diagnostics.history", "object", "", "The stats and diagnosis history in <dataDir>/history: one compressed, indexed segment per day."},
	{"diagnostics.history.enabled", "bool", "true", "Set false to keep no history."},
	{"diagnostics.history.sampleInterval", "duration", "10s", "How often each hop's traffic, flows and probe results are sampled. At least 1s."},
	{"diagnostics.history.retention", "duration", "720h", "Segments older than this are removed. At least 1h."},
	{"diagnostics.history.maxSizeMB", "int", "64", "Oldest segments are removed past this total size."},
}

// Explain returns the doc for path and its direct children (all descendants when
// recursive). An empty path returns the top-level keys. Brackets are ignored, so
// subscriptions[].filter and subscriptions.filter are the same key.
func Explain(path string, recursive bool) (doc *Doc, children []Doc, err error) {
	path = strings.Trim(strings.ReplaceAll(path, "[]", ""), ".")
	switch {
	case path == "":
		for _, d := range Envelope {
			if recursive || !strings.Contains(d.Path, ".") {
				children = append(children, d)
			}
		}
		return nil, children, nil
	case path == "spec":
		doc = &Envelope[len(Envelope)-1]
		path = ""
	case strings.HasPrefix(path, "spec."):
		path = strings.TrimPrefix(path, "spec.")
	default:
		for i := range Envelope {
			if Envelope[i].Path == path {
				for _, d := range Envelope {
					if rest, ok := strings.CutPrefix(d.Path, path+"."); ok && (recursive || !strings.Contains(rest, ".")) {
						children = append(children, d)
					}
				}
				return &Envelope[i], children, nil
			}
		}
	}
	if path != "" {
		for i := range Docs {
			if Docs[i].Path == path {
				doc = &Docs[i]
				break
			}
		}
		if doc == nil {
			return nil, nil, fmt.Errorf("unknown config key %q%s", path, suggest(path))
		}
	}
	prefix := path + "."
	if path == "" {
		prefix = ""
	}
	for _, d := range Docs {
		rest, ok := strings.CutPrefix(d.Path, prefix)
		if !ok || rest == "" || (path != "" && d.Path == path) {
			continue
		}
		if recursive || !strings.Contains(rest, ".") {
			children = append(children, d)
		}
	}
	return doc, children, nil
}

// suggest names the closest documented keys when path is mistyped: those that
// share its last segment, or its parent's children.
func suggest(path string) string {
	last := path[strings.LastIndex(path, ".")+1:]
	var out []string
	for _, d := range Docs {
		if d.Path == last || strings.HasSuffix(d.Path, "."+last) {
			out = append(out, d.Path)
		}
	}
	if len(out) == 0 {
		return " (run `kudzu explain spec` to list the top-level keys)"
	}
	return " (did you mean " + strings.Join(out, ", ") + "?)"
}
