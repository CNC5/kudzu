package config

import "testing"

func TestIsLoopbackAddr(t *testing.T) {
	cases := map[string]bool{
		"127.0.0.1:1080": true,
		"localhost:80":   true,
		"[::1]:1080":     true,
		"0.0.0.0:1080":   false,
		":1080":          false,
		"192.168.1.5:80": false,
		"garbage":        false,
	}
	for addr, want := range cases {
		if got := isLoopbackAddr(addr); got != want {
			t.Errorf("isLoopbackAddr(%q) = %v, want %v", addr, got, want)
		}
	}
}
