package xray

import (
	"fmt"
	"net"
	"strconv"
)

// SidecarRouting is the per-container split-routing policy. Domains match sniffed
// SNI/HTTP host; CIDRs match the destination IP. Default selects the outbound for
// traffic that matches no explicit rule ("proxy" | "direct" | "block").
type SidecarRouting struct {
	ProxyDomains  []string `json:"proxy_domains,omitempty"`
	DirectDomains []string `json:"direct_domains,omitempty"`
	ProxyCIDRs    []string `json:"proxy_cidrs,omitempty"`
	DirectCIDRs   []string `json:"direct_cidrs,omitempty"`
	Default       string   `json:"default,omitempty"`
}

const (
	sidecarProxyTag  = "proxy-host"
	sidecarDirectTag = "direct"
	sidecarBlockTag  = "block"
)

// defaultTag maps the configured default action to an outbound tag, falling back
// to the proxy for empty/unrecognized values (proxy-by-default preserves the
// original all-through-proxy behavior for a container with no routing labels).
func (r SidecarRouting) defaultTag() string {
	switch r.Default {
	case "direct":
		return sidecarDirectTag
	case "block":
		return sidecarBlockTag
	default:
		return sidecarProxyTag
	}
}

// BuildSidecar constructs the config for a per-container sidecar xray. It listens
// on a local SOCKS inbound (fed by tun2socks), sniffs SNI/host, and splits traffic
// between the host xray (proxy) and a direct freedom outbound according to r. Both
// dialing outbounds carry sockopt.mark so policy routing can divert the sidecar's
// own egress around the container's TUN default route. hostSocksAddr is the host
// xray's SOCKS5 "host:port".
func BuildSidecar(localSocksPort int, hostSocksAddr string, mark int, r SidecarRouting, logLevel string) (*ClientConfig, error) {
	hostSocksHost, hostSocksPortStr, err := net.SplitHostPort(hostSocksAddr)
	if err != nil {
		return nil, fmt.Errorf("invalid host socks addr %q: %w", hostSocksAddr, err)
	}
	hostSocksPort, err := strconv.Atoi(hostSocksPortStr)
	if err != nil {
		return nil, fmt.Errorf("invalid host socks port %q: %w", hostSocksPortStr, err)
	}

	xlogLevel := "warning"
	switch logLevel {
	case "debug":
		xlogLevel = "debug"
	case "info":
		xlogLevel = "info"
	case "error":
		xlogLevel = "error"
	}

	inbounds := []InboundConfig{
		{
			Tag:      "socks-in",
			Listen:   "127.0.0.1",
			Port:     localSocksPort,
			Protocol: "socks",
			Settings: mustMarshal(map[string]any{"auth": "noauth", "udp": true}),
			Sniffing: &SniffingConfig{
				Enabled:      true,
				DestOverride: []string{"http", "tls", "quic"},
				RouteOnly:    true,
			},
		},
	}

	markOpt := &StreamSettingsConfig{Sockopt: &SockoptConfig{Mark: mark}}

	outbounds := []OutboundConfig{
		{
			Tag:            sidecarProxyTag,
			Protocol:       "socks",
			Settings:       mustMarshal(socksOutboundSettings{Servers: []socksServer{{Address: hostSocksHost, Port: hostSocksPort}}}),
			StreamSettings: markOpt,
		},
		{
			Tag:            sidecarDirectTag,
			Protocol:       "freedom",
			StreamSettings: markOpt,
		},
		{
			Tag:      sidecarBlockTag,
			Protocol: "blackhole",
		},
	}

	// First-match-wins: route by sniffed domain when known, else by destination
	// CIDR, else the configured default. Empty rule slices are dropped so xray
	// doesn't reject a rule with no matching condition.
	var rules []RoutingRule
	addDomainRule := func(domains []string, tag string) {
		if len(domains) > 0 {
			rules = append(rules, RoutingRule{Type: "field", Domain: domains, OutboundTag: tag})
		}
	}
	addIPRule := func(cidrs []string, tag string) {
		if len(cidrs) > 0 {
			rules = append(rules, RoutingRule{Type: "field", IP: cidrs, OutboundTag: tag})
		}
	}
	addDomainRule(r.ProxyDomains, sidecarProxyTag)
	addDomainRule(r.DirectDomains, sidecarDirectTag)
	addIPRule(r.ProxyCIDRs, sidecarProxyTag)
	addIPRule(r.DirectCIDRs, sidecarDirectTag)
	rules = append(rules, RoutingRule{Type: "field", Network: "tcp,udp", OutboundTag: r.defaultTag()})

	return &ClientConfig{
		Log: LogConfig{
			Loglevel: xlogLevel,
			Access:   "none",
		},
		Inbounds:  inbounds,
		Outbounds: outbounds,
		Routing: RoutingConfig{
			DomainStrategy: "AsIs",
			Rules:          rules,
		},
	}, nil
}
