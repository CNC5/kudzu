package config

import (
	"fmt"
	"log/slog"
	"net"
	"os"
	"time"

	"kudzu/internal/filter"
	"gopkg.in/yaml.v3"
)

type Config struct {
	XrayBinary           string               `yaml:"xray_binary"`
	XrayVersion          string               `yaml:"xray_version"`
	Listen               ListenConfig         `yaml:"listen"`
	Subscriptions        []SubscriptionConfig `yaml:"subscriptions"`
	Links                []string             `yaml:"links,omitempty"`
	RefreshInterval      time.Duration        `yaml:"refresh_interval"`
	CacheFile            string               `yaml:"cache_file"`
	StallDetectionWindow int                  `yaml:"stall_detection_window"`
	LogLevel             string               `yaml:"log_level"`
	DataDir              string               `yaml:"data_dir"`
}

type ListenConfig struct {
	HTTP   string `yaml:"http"`
	SOCKS5 string `yaml:"socks5"`
}

type SubscriptionConfig struct {
	URL       string            `yaml:"url"`
	Name      string            `yaml:"name"`
	UserAgent string            `yaml:"user_agent"`
	Headers   map[string]string `yaml:"headers,omitempty"`
	Filter    *filter.Filter    `yaml:"filter,omitempty"`
}

func (c *Config) Defaults() {
	if c.XrayBinary == "" {
		c.XrayBinary = "./xray-bin"
	}
	if c.XrayVersion == "" {
		c.XrayVersion = "v25.9.11"
	}
	if c.RefreshInterval == 0 {
		c.RefreshInterval = 24 * time.Hour
	}
	if c.CacheFile == "" {
		c.CacheFile = "./kudzu-cache.json"
	}
	if c.StallDetectionWindow == 0 {
		c.StallDetectionWindow = 50
	}
	if c.LogLevel == "" {
		c.LogLevel = "info"
	}
	if c.DataDir == "" {
		c.DataDir = "."
	}
	if c.Listen.HTTP == "" {
		c.Listen.HTTP = "127.0.0.1:8080"
	}
	if c.Listen.SOCKS5 == "" {
		c.Listen.SOCKS5 = "127.0.0.1:1080"
	}
}

func (c *Config) Validate() error {
	if len(c.Subscriptions) == 0 && len(c.Links) == 0 {
		return fmt.Errorf("at least one subscription or link is required")
	}
	for _, addr := range []string{c.Listen.HTTP, c.Listen.SOCKS5} {
		if _, _, err := net.SplitHostPort(addr); err != nil {
			return fmt.Errorf("invalid listen address %q: %w", addr, err)
		}
	}
	for _, sub := range c.Subscriptions {
		if err := sub.Filter.Validate(); err != nil {
			return fmt.Errorf("subscription %q filter: %w", sub.Name, err)
		}
	}
	return nil
}

// ParseLevel maps a config log_level string to an slog.Level, defaulting to
// info for unrecognized values.
func ParseLevel(level string) slog.Level {
	switch level {
	case "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

func Load(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var cfg Config
	dec := yaml.NewDecoder(f)
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	cfg.Defaults()
	return &cfg, nil
}
