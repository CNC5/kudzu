//go:build !linux

package dhcp

import (
	"context"
	"errors"

	"kudzu/internal/config"
)

// EnsureBridge is unsupported off Linux.
func EnsureBridge(ctx context.Context, b *config.BridgeConfig) (bool, error) {
	return false, errors.New("listeners.bridge is only supported on linux")
}
