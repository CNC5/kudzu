//go:build !linux

package daemon

import "net"

// peerUID is unknown off Linux, so the control socket only serves reads.
func peerUID(net.Conn) int { return -1 }
