//go:build !linux

package dhcp

import (
	"context"
	"errors"
)

// Run is unsupported off Linux: the bridge listener relies on Linux bridges.
func (s *Server) Run(ctx context.Context) error {
	return errors.New("dhcp server is only supported on linux")
}
