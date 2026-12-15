//go:build !linux

package netns

import (
	"context"
	"errors"
	"net"
)

var errUnsupported = errors.New("tunnel cores need Linux network namespaces")

// NS is one namespace kudzu created.
type NS struct{}

func New(context.Context, string) (*NS, error)                            { return nil, errUnsupported }
func (*NS) Name() string                                                  { return "" }
func (*NS) Adopt(context.Context, Link) error                             { return errUnsupported }
func (*NS) DialContext(context.Context, string, string) (net.Conn, error) { return nil, errUnsupported }
func (*NS) ListenUDP() (*net.UDPConn, error)                              { return nil, errUnsupported }
func (*NS) Close() error                                                  { return nil }
func Sweep(context.Context) []string                                      { return nil }
