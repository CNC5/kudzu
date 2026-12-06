package xray

import (
	"encoding/json"
	"fmt"
)

// The xray JSON the OCI sidecar's config (BuildSidecar) is made of. The
// daemon's own cores are rendered from CoreConfig manifests instead
// (internal/cores).

type ClientConfig struct {
	Log       LogConfig        `json:"log,omitempty"`
	Inbounds  []InboundConfig  `json:"inbounds"`
	Outbounds []OutboundConfig `json:"outbounds"`
	Routing   RoutingConfig    `json:"routing"`
}

type LogConfig struct {
	Loglevel string `json:"loglevel,omitempty"`
	Access   string `json:"access,omitempty"`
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
	Sockopt *SockoptConfig `json:"sockopt,omitempty"`
}

// SockoptConfig carries socket-level options. Mark sets SO_MARK on outbound
// sockets, used by the sidecar xray to fwmark its own egress so policy routing
// can divert it around the container's TUN default route.
type SockoptConfig struct {
	Mark int `json:"mark,omitempty"`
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
}

type socksOutboundSettings struct {
	Servers []socksServer `json:"servers"`
}

type socksServer struct {
	Address string `json:"address"`
	Port    int    `json:"port"`
}

func xrayLogLevel(level string) string {
	switch level {
	case "debug", "info", "error":
		return level
	default:
		return "warning"
	}
}

func mustMarshal(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		panic(fmt.Sprintf("mustMarshal: %v", err))
	}
	return b
}
