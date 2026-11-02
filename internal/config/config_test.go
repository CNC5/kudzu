package config

import (
	"testing"
)

func TestListenersOptional(t *testing.T) {
	c := &Config{Links: []string{"x"}, Listeners: ListenersConfig{TUN: &TUNConfig{}}}
	c.Defaults()
	if c.Listeners.HTTP != nil || c.Listeners.SOCKS != nil {
		t.Errorf("tun-only config must not gain http/socks")
	}
	if err := c.Validate(); err != nil {
		t.Errorf("tun-only config should validate: %v", err)
	}
	off := false
	c = &Config{Links: []string{"x"}, Listeners: ListenersConfig{HTTP: &ListenerConfig{Enabled: &off}}}
	c.Defaults()
	if err := c.Validate(); err == nil {
		t.Errorf("no enabled listener should fail validation")
	}
}

func TestExampleConfigLoads(t *testing.T) {
	c, err := Load("../../example-config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if len(c.Subscriptions) == 0 || c.Listeners.HTTP == nil || c.Listeners.SOCKS == nil {
		t.Errorf("example config lost sections: subs=%d listeners=%+v", len(c.Subscriptions), c.Listeners)
	}
}
