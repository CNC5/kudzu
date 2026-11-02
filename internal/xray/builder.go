package xray

import (
	"encoding/json"
	"fmt"
	"kudzu/internal/config"
	"kudzu/internal/link"
	"net"
	"strconv"
	"strings"
)

// ProbeInboundTag is the loopback HTTP inbound the active liveness probe dials.
const ProbeInboundTag = "probe-in"

// TunInboundTag is the xray tun inbound; its traffic counts as user traffic.
const TunInboundTag = "tun-in"

// ClientConfig is the top-level xray JSON config for client (outbound proxy) mode.
type ClientConfig struct {
	Log       LogConfig        `json:"log,omitempty"`
	Stats     *struct{}        `json:"stats,omitempty"`
	API       *APIConfig       `json:"api,omitempty"`
	Policy    *PolicyConfig    `json:"policy,omitempty"`
	Inbounds  []InboundConfig  `json:"inbounds"`
	Outbounds []OutboundConfig `json:"outbounds"`
	Routing   RoutingConfig    `json:"routing"`
}

type LogConfig struct {
	Loglevel string `json:"loglevel,omitempty"`
	Access   string `json:"access,omitempty"`
}

type APIConfig struct {
	Tag      string   `json:"tag"`
	Services []string `json:"services"`
}

type PolicyConfig struct {
	System PolicySystemConfig `json:"system"`
}

type PolicySystemConfig struct {
	StatsInboundUplink    bool `json:"statsInboundUplink"`
	StatsInboundDownlink  bool `json:"statsInboundDownlink"`
	StatsOutboundUplink   bool `json:"statsOutboundUplink"`
	StatsOutboundDownlink bool `json:"statsOutboundDownlink"`
}

type InboundConfig struct {
	Tag      string          `json:"tag"`
	Listen   string          `json:"listen"`
	Port     int             `json:"port"`
	Protocol string          `json:"protocol"`
	Settings json.RawMessage `json:"settings,omitempty"`
	Sniffing *SniffingConfig `json:"sniffing,omitempty"`
}

type SniffingConfig struct {
	Enabled      bool     `json:"enabled"`
	DestOverride []string `json:"destOverride"`
	RouteOnly    bool     `json:"routeOnly,omitempty"`
}

type OutboundConfig struct {
	Tag            string                `json:"tag"`
	Protocol       string                `json:"protocol"`
	Settings       json.RawMessage       `json:"settings,omitempty"`
	StreamSettings *StreamSettingsConfig `json:"streamSettings,omitempty"`
}

type StreamSettingsConfig struct {
	Network         string                 `json:"network,omitempty"`
	Security        string                 `json:"security,omitempty"`
	TLSSettings     *TLSSettingsConfig     `json:"tlsSettings,omitempty"`
	RealitySettings *RealitySettingsConfig `json:"realitySettings,omitempty"`
	WSSettings      *WSSettingsConfig      `json:"wsSettings,omitempty"`
	GRPCSettings    *GRPCSettingsConfig    `json:"grpcSettings,omitempty"`
	XHTTPSettings   *XHTTPSettingsConfig   `json:"xhttpSettings,omitempty"`
	Sockopt         *SockoptConfig         `json:"sockopt,omitempty"`
}

// SockoptConfig carries socket-level options. Mark sets SO_MARK on outbound
// sockets, used by the sidecar xray to fwmark its own egress so policy routing
// can divert it around the container's TUN default route.
type SockoptConfig struct {
	Mark int `json:"mark,omitempty"`
}

type TLSSettingsConfig struct {
	ServerName    string   `json:"serverName,omitempty"`
	AllowInsecure bool     `json:"allowInsecure,omitempty"`
	Fingerprint   string   `json:"fingerprint,omitempty"`
	ALPN          []string `json:"alpn,omitempty"`
}

type RealitySettingsConfig struct {
	ServerName  string `json:"serverName,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	PublicKey   string `json:"publicKey,omitempty"`
	ShortID     string `json:"shortId,omitempty"`
	SpiderX     string `json:"spiderX,omitempty"`
}

type WSSettingsConfig struct {
	Path    string            `json:"path,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
}

type GRPCSettingsConfig struct {
	ServiceName string `json:"serviceName,omitempty"`
}

type XHTTPSettingsConfig struct {
	Host string `json:"host,omitempty"`
	Path string `json:"path,omitempty"`
	Mode string `json:"mode,omitempty"`
}

type RoutingConfig struct {
	DomainStrategy string        `json:"domainStrategy,omitempty"`
	Rules          []RoutingRule `json:"rules,omitempty"`
}

type RoutingRule struct {
	Type        string   `json:"type"`
	InboundTag  []string `json:"inboundTag,omitempty"`
	OutboundTag string   `json:"outboundTag,omitempty"`
	Domain      []string `json:"domain,omitempty"`
	IP          []string `json:"ip,omitempty"`
	Network     string   `json:"network,omitempty"`
	RuleTag     string   `json:"ruleTag,omitempty"`
}

// Protocol-specific outbound settings

type vlessOutboundSettings struct {
	Vnext []vlessServer `json:"vnext"`
}
type vlessServer struct {
	Address string      `json:"address"`
	Port    int         `json:"port"`
	Users   []vlessUser `json:"users"`
}
type vlessUser struct {
	ID         string `json:"id"`
	Flow       string `json:"flow,omitempty"`
	Encryption string `json:"encryption"`
}

type vmessOutboundSettings struct {
	Vnext []vmessServer `json:"vnext"`
}
type vmessServer struct {
	Address string      `json:"address"`
	Port    int         `json:"port"`
	Users   []vmessUser `json:"users"`
}
type vmessUser struct {
	ID       string `json:"id"`
	AlterID  int    `json:"alterId"`
	Security string `json:"security"`
}

type trojanOutboundSettings struct {
	Servers []trojanServer `json:"servers"`
}
type trojanServer struct {
	Address  string `json:"address"`
	Port     int    `json:"port"`
	Password string `json:"password"`
}

type ssOutboundSettings struct {
	Servers []ssServer `json:"servers"`
}
type ssServer struct {
	Address  string `json:"address"`
	Port     int    `json:"port"`
	Method   string `json:"method"`
	Password string `json:"password"`
}

type socksOutboundSettings struct {
	Servers []socksServer `json:"servers"`
}
type socksServer struct {
	Address string `json:"address"`
	Port    int    `json:"port"`
}

func splitListen(name, addr string) (string, int, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return "", 0, fmt.Errorf("invalid %s listen %q: %w", name, addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return "", 0, fmt.Errorf("invalid %s listen %q: %w", name, addr, err)
	}
	return host, port, nil
}

// LocalPortFunc resolves the loopback SOCKS port of a local helper process that
// fronts a link xray can't speak natively (TrustTunnel). It reports false when
// the link has no such helper.
type LocalPortFunc func(*link.ProxyLink) (int, bool)

// Build constructs a complete client-mode xray config from parsed proxy links.
// listeners selects which user-facing inbounds (http, socks, tun) are emitted;
// disabled ones are omitted. apiPort is the dynamically
// allocated port for the internal stats API. proxyIdx selects which proxy outbound
// (0-based among valid links) receives all traffic; it is wrapped modulo the count
// of valid proxies. localPort resolves helper-backed links (tt://); nil skips
// them. Returns the config and the valid links in proxy-N order.
func Build(links []*link.ProxyLink, listeners config.ListenersConfig, apiPort, probePort int, logLevel string, proxyIdx int, localPort LocalPortFunc) (*ClientConfig, []*link.ProxyLink, error) {
	sniffing := &SniffingConfig{
		Enabled:      true,
		DestOverride: []string{"http", "tls", "quic"},
		RouteOnly:    true,
	}

	var inbounds []InboundConfig
	if addr := listeners.HTTP.Addr(); addr != "" {
		host, port, err := splitListen("http", addr)
		if err != nil {
			return nil, nil, err
		}
		inbounds = append(inbounds, InboundConfig{
			Tag:      "http-in",
			Listen:   host,
			Port:     port,
			Protocol: "http",
			Sniffing: sniffing,
		})
	}
	if addr := listeners.SOCKS.Addr(); addr != "" {
		host, port, err := splitListen("socks", addr)
		if err != nil {
			return nil, nil, err
		}
		inbounds = append(inbounds, InboundConfig{
			Tag:      "socks-in",
			Listen:   host,
			Port:     port,
			Protocol: "socks",
			Settings: mustMarshal(map[string]any{"auth": "noauth", "udp": true}),
			Sniffing: sniffing,
		})
	}
	inbounds = append(inbounds, InboundConfig{
		Tag:      StatsAPITag,
		Listen:   "127.0.0.1",
		Port:     apiPort,
		Protocol: "dokodemo-door",
		Settings: mustMarshal(map[string]any{"address": "127.0.0.1"}),
	})

	// Dedicated loopback HTTP inbound for the active liveness probe. Kept separate
	// from http-in/socks-in so probe traffic is excluded from the passive
	// stall/idle accounting in the daemon's connectionMonitor. The catch-all
	// routing rule below funnels it through the active proxy like user traffic.
	if probePort != 0 {
		inbounds = append(inbounds, InboundConfig{
			Tag:      ProbeInboundTag,
			Listen:   "127.0.0.1",
			Port:     probePort,
			Protocol: "http",
		})
	}

	if tun := listeners.TUN; tun.IsEnabled() {
		inbounds = append(inbounds, InboundConfig{
			Tag:      TunInboundTag,
			Protocol: "tun",
			// xray's tun inbound only knows name/MTU; addressing and link-up are
			// done by the daemon once the device exists.
			Settings: mustMarshal(map[string]any{
				"name": tun.Name,
				"MTU":  tun.MTU,
			}),
		})
	}

	outbounds := []OutboundConfig{
		{Tag: "direct", Protocol: "freedom"},
		{Tag: "block", Protocol: "blackhole"},
	}
	// Proxy outbounds use sequential indices so proxy-0, proxy-1, ... map cleanly
	// to valid links regardless of how many links are malformed or unsupported.
	var valid []*link.ProxyLink
	for _, l := range links {
		ob, err := linkToOutbound(l, len(valid), localPort)
		if err != nil {
			continue
		}
		outbounds = append(outbounds, ob)
		valid = append(valid, l)
	}
	proxyCount := len(valid)

	// All traffic is funnelled to a single active proxy. No balancer and no xray-side
	// health checks: the daemon's stats monitor and liveness probe drive failover.
	// On failure the daemon rebuilds the config with the next proxyIdx (failover).
	activeTag := "block"
	if proxyCount > 0 {
		activeTag = fmt.Sprintf("proxy-%d", proxyIdx%proxyCount)
	}

	cfg := &ClientConfig{
		Log: LogConfig{
			Loglevel: xrayLogLevel(logLevel),
			Access:   "none",
		},
		Stats: &struct{}{},
		API: &APIConfig{
			Tag:      StatsAPITag,
			Services: []string{"StatsService"},
		},
		Policy: &PolicyConfig{
			System: PolicySystemConfig{
				StatsInboundUplink:    true,
				StatsInboundDownlink:  true,
				StatsOutboundUplink:   true,
				StatsOutboundDownlink: true,
			},
		},
		Inbounds:  inbounds,
		Outbounds: outbounds,
		Routing: RoutingConfig{
			DomainStrategy: "AsIs",
			Rules: []RoutingRule{
				{
					Type:        "field",
					InboundTag:  []string{StatsAPITag},
					OutboundTag: StatsAPITag,
					RuleTag:     "__stats_api_route__",
				},
				{
					Type:        "field",
					IP:          []string{"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "::1/128", "fc00::/7"},
					OutboundTag: "direct",
				},
				{
					Type:        "field",
					Network:     "tcp,udp",
					OutboundTag: activeTag,
				},
			},
		},
	}

	return cfg, valid, nil
}

// BuildTest constructs a minimal throwaway config for `kudzu test`: a single
// loopback HTTP inbound on httpPort routed entirely through the one link. No
// stats, API, or private-range bypass, so nothing about it overlaps the daemon.
func BuildTest(l *link.ProxyLink, httpPort int, localPort LocalPortFunc, logLevel string) (*ClientConfig, error) {
	ob, err := linkToOutbound(l, 0, localPort)
	if err != nil {
		return nil, err
	}
	return &ClientConfig{
		Log: LogConfig{
			Loglevel: xrayLogLevel(logLevel),
			Access:   "none",
		},
		Inbounds: []InboundConfig{{
			Tag:      "test-in",
			Listen:   "127.0.0.1",
			Port:     httpPort,
			Protocol: "http",
		}},
		Outbounds: []OutboundConfig{ob, {Tag: "block", Protocol: "blackhole"}},
		Routing: RoutingConfig{
			DomainStrategy: "AsIs",
			Rules: []RoutingRule{{
				Type:        "field",
				Network:     "tcp,udp",
				OutboundTag: ob.Tag,
			}},
		},
	}, nil
}

// xrayLogLevel maps kudzu's log level onto xray's, defaulting to "warning".
func xrayLogLevel(level string) string {
	switch level {
	case "debug", "info", "error":
		return level
	default:
		return "warning"
	}
}

func linkToOutbound(l *link.ProxyLink, idx int, localPort LocalPortFunc) (OutboundConfig, error) {
	tag := fmt.Sprintf("proxy-%d", idx)
	stream := buildStreamSettings(l.Params)

	switch l.Protocol {
	case "tt":
		// xray has no TrustTunnel outbound; a local trusttunnel_client exposes
		// the tunnel as SOCKS5 on loopback and xray just forwards to it.
		if localPort == nil {
			return OutboundConfig{}, fmt.Errorf("tt link needs a local trusttunnel client")
		}
		port, ok := localPort(l)
		if !ok {
			return OutboundConfig{}, fmt.Errorf("no local trusttunnel port for %s:%d", l.Host, l.Port)
		}
		return OutboundConfig{
			Tag:      tag,
			Protocol: "socks",
			Settings: mustMarshal(socksOutboundSettings{Servers: []socksServer{{Address: "127.0.0.1", Port: port}}}),
		}, nil
	case "vless":
		settings := vlessOutboundSettings{
			Vnext: []vlessServer{{
				Address: l.Host,
				Port:    l.Port,
				Users:   []vlessUser{{ID: l.User, Flow: l.Params.Flow, Encryption: "none"}},
			}},
		}
		return OutboundConfig{
			Tag:            tag,
			Protocol:       "vless",
			Settings:       mustMarshal(settings),
			StreamSettings: stream,
		}, nil

	case "vmess":
		settings := vmessOutboundSettings{
			Vnext: []vmessServer{{
				Address: l.Host,
				Port:    l.Port,
				Users:   []vmessUser{{ID: l.User, AlterID: l.Params.Aid, Security: "auto"}},
			}},
		}
		return OutboundConfig{
			Tag:            tag,
			Protocol:       "vmess",
			Settings:       mustMarshal(settings),
			StreamSettings: stream,
		}, nil

	case "trojan":
		settings := trojanOutboundSettings{
			Servers: []trojanServer{{
				Address:  l.Host,
				Port:     l.Port,
				Password: l.User,
			}},
		}
		return OutboundConfig{
			Tag:            tag,
			Protocol:       "trojan",
			Settings:       mustMarshal(settings),
			StreamSettings: stream,
		}, nil

	case "ss":
		settings := ssOutboundSettings{
			Servers: []ssServer{{
				Address:  l.Host,
				Port:     l.Port,
				Method:   l.Params.Method,
				Password: l.User,
			}},
		}
		return OutboundConfig{
			Tag:      tag,
			Protocol: "shadowsocks",
			Settings: mustMarshal(settings),
		}, nil

	default:
		return OutboundConfig{}, fmt.Errorf("unsupported protocol %q", l.Protocol)
	}
}

func buildStreamSettings(params link.LinkParams) *StreamSettingsConfig {
	if params.Network == "" && params.Security == "" {
		return nil
	}

	s := &StreamSettingsConfig{
		Network: params.Network,
	}
	if s.Network == "" {
		s.Network = "tcp"
	}

	switch params.Security {
	case "tls":
		s.Security = "tls"
		tls := &TLSSettingsConfig{
			ServerName:  params.SNI,
			Fingerprint: params.Fingerprint,
		}
		if params.ALPN != "" {
			tls.ALPN = strings.Split(params.ALPN, ",")
		}
		s.TLSSettings = tls

	case "reality":
		s.Security = "reality"
		s.RealitySettings = &RealitySettingsConfig{
			ServerName:  params.SNI,
			Fingerprint: params.Fingerprint,
			PublicKey:   params.PublicKey,
			ShortID:     params.ShortID,
		}
	}

	switch s.Network {
	case "ws":
		ws := &WSSettingsConfig{Path: params.Path}
		if params.Host != "" {
			ws.Headers = map[string]string{"Host": params.Host}
		}
		s.WSSettings = ws
	case "grpc":
		s.GRPCSettings = &GRPCSettingsConfig{ServiceName: params.Path}
	case "xhttp", "splithttp":
		s.Network = "xhttp"
		s.XHTTPSettings = &XHTTPSettingsConfig{
			Host: params.Host,
			Path: params.Path,
			Mode: params.Mode,
		}
	}

	return s
}

func mustMarshal(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		panic(fmt.Sprintf("mustMarshal: %v", err))
	}
	return b
}
