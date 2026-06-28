package xray

import (
	"encoding/json"
	"fmt"
	"kudzu/internal/link"
	"net"
	"strconv"
	"strings"
)

// ClientConfig is the top-level xray JSON config for client (outbound proxy) mode.
type ClientConfig struct {
	Log         LogConfig          `json:"log,omitempty"`
	Stats       *struct{}          `json:"stats,omitempty"`
	API         *APIConfig         `json:"api,omitempty"`
	Policy      *PolicyConfig      `json:"policy,omitempty"`
	Inbounds    []InboundConfig    `json:"inbounds"`
	Outbounds   []OutboundConfig   `json:"outbounds"`
	Routing     RoutingConfig      `json:"routing"`
	Observatory *ObservatoryConfig `json:"observatory,omitempty"`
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

type RoutingConfig struct {
	DomainStrategy string          `json:"domainStrategy,omitempty"`
	Rules          []RoutingRule   `json:"rules,omitempty"`
	Balancers      []BalancerConfig `json:"balancers,omitempty"`
}

type RoutingRule struct {
	Type        string   `json:"type"`
	InboundTag  []string `json:"inboundTag,omitempty"`
	OutboundTag string   `json:"outboundTag,omitempty"`
	BalancerTag string   `json:"balancerTag,omitempty"`
	IP          []string `json:"ip,omitempty"`
	Network     string   `json:"network,omitempty"`
	RuleTag     string   `json:"ruleTag,omitempty"`
}

type BalancerConfig struct {
	Tag      string          `json:"tag"`
	Selector []string        `json:"selector"`
	Strategy BalancerStrategy `json:"strategy"`
}

type BalancerStrategy struct {
	Type     string                   `json:"type"`
	Settings *BalancerStrategySettings `json:"settings,omitempty"`
}

type BalancerStrategySettings struct {
	AliveCount int `json:"alive,omitempty"`
}

type ObservatoryConfig struct {
	SubjectSelector   []string `json:"subjectSelector"`
	ProbeURL          string   `json:"probeUrl"`
	ProbeInterval     string   `json:"probeInterval"`
	EnableConcurrency bool     `json:"enableConcurrency"`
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

// Build constructs a complete client-mode xray config from parsed proxy links.
// httpListen and socks5Listen are "host:port" strings. apiPort is the dynamically
// allocated port for the internal stats API (not exposed to users).
func Build(links []*link.ProxyLink, httpListen, socks5Listen string, apiPort int, logLevel string) (*ClientConfig, error) {
	httpHost, httpPortStr, err := net.SplitHostPort(httpListen)
	if err != nil {
		return nil, fmt.Errorf("invalid http listen %q: %w", httpListen, err)
	}
	httpPort, _ := strconv.Atoi(httpPortStr)

	socks5Host, socks5PortStr, err := net.SplitHostPort(socks5Listen)
	if err != nil {
		return nil, fmt.Errorf("invalid socks5 listen %q: %w", socks5Listen, err)
	}
	socks5Port, _ := strconv.Atoi(socks5PortStr)

	xlogLevel := "warning"
	switch logLevel {
	case "debug":
		xlogLevel = "debug"
	case "info":
		xlogLevel = "info"
	case "error":
		xlogLevel = "error"
	}

	sniffing := &SniffingConfig{
		Enabled:      true,
		DestOverride: []string{"http", "tls", "quic"},
		RouteOnly:    true,
	}

	inbounds := []InboundConfig{
		{
			Tag:      "http-in",
			Listen:   httpHost,
			Port:     httpPort,
			Protocol: "http",
			Sniffing: sniffing,
		},
		{
			Tag:      "socks-in",
			Listen:   socks5Host,
			Port:     socks5Port,
			Protocol: "socks",
			Settings: mustMarshal(map[string]any{"auth": "noauth", "udp": true}),
			Sniffing: sniffing,
		},
		{
			Tag:      StatsAPITag,
			Listen:   "127.0.0.1",
			Port:     apiPort,
			Protocol: "dokodemo-door",
			Settings: mustMarshal(map[string]any{"address": "127.0.0.1"}),
		},
	}

	outbounds := []OutboundConfig{
		{Tag: "direct", Protocol: "freedom"},
		{Tag: "block", Protocol: "blackhole"},
	}
	for i, l := range links {
		ob, err := linkToOutbound(l, i)
		if err != nil {
			continue // skip unsupported/malformed links
		}
		outbounds = append(outbounds, ob)
	}

	cfg := &ClientConfig{
		Log: LogConfig{
			Loglevel: xlogLevel,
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
					IP:          []string{"geoip:private"},
					OutboundTag: "direct",
				},
				{
					Type:        "field",
					Network:     "tcp,udp",
					BalancerTag: "main-balancer",
				},
			},
			Balancers: []BalancerConfig{
				{
					Tag:      "main-balancer",
					Selector: []string{"proxy-"},
					Strategy: BalancerStrategy{
						Type:     "leastload",
						Settings: &BalancerStrategySettings{AliveCount: 3},
					},
				},
			},
		},
		Observatory: &ObservatoryConfig{
			SubjectSelector:   []string{"proxy-"},
			ProbeURL:          "https://connectivitycheck.gstatic.com/generate_204",
			ProbeInterval:     "30s",
			EnableConcurrency: false,
		},
	}

	return cfg, nil
}

func linkToOutbound(l *link.ProxyLink, idx int) (OutboundConfig, error) {
	tag := fmt.Sprintf("proxy-%d", idx)
	stream := buildStreamSettings(l.Params)

	switch l.Protocol {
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
