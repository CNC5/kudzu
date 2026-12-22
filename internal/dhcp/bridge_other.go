//go:build !linux

package dhcp

import (
	"context"
	"errors"

	"kudzu/internal/config"
)

// EnsureBridge is unsupported off Linux.
func EnsureBridge(ctx context.Context, b config.ListenerConfig) (bool, error) {
	return false, errors.New("bridge is only supported on linux")
}
