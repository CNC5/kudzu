//go:build linux

package dhcp

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"kudzu/internal/config"
	"kudzu/internal/netutil"
)

// EnsureBridge makes the bridge exist (if create is set), gives it kudzu's
// address and brings it up. Every step is idempotent, so it is safe to run on
// each start and reload. An address on a bridge without ports stays NO-CARRIER
// until the first guest attaches; that is expected.
//
// It reports whether this call created the bridge, so the caller can record that
// kudzu owns it (and may delete it on `kudzu unseal`).
func EnsureBridge(ctx context.Context, b config.ListenerConfig) (created bool, err error) {
	if _, _, err := b.ParseAddress(); err != nil {
		return false, err
	}
	if !linkExists(ctx, b.Device) {
		if !b.Create {
			return false, fmt.Errorf("bridge %s does not exist (set create: true on the bridge listener to let kudzu create it)", b.Device)
		}
		if err := netutil.IP(ctx, "link", "add", "name", b.Device, "type", "bridge"); err != nil {
			return false, err
		}
		created = true
	}
	for _, args := range [][]string{
		{"addr", "replace", b.Address, "dev", b.Device},
		{"link", "set", b.Device, "up"},
	} {
		if err := netutil.IP(ctx, args...); err != nil {
			return created, err
		}
	}
	// Guests are routed through an IPv4 tunnel; an unmanaged v6 path on the bridge
	// would bypass it, so keep the bridge v4-only.
	v6 := filepath.Join("/proc/sys/net/ipv6/conf", b.Device, "disable_ipv6")
	if _, err := os.Stat(v6); err == nil {
		if err := os.WriteFile(v6, []byte("1"), 0o644); err != nil {
			return created, fmt.Errorf("disable ipv6 on %s: %w", b.Device, err)
		}
	}
	return created, nil
}

func linkExists(ctx context.Context, name string) bool {
	return exec.CommandContext(ctx, "ip", "link", "show", "dev", name).Run() == nil
}
