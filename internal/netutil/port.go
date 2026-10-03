// Package netutil holds small loopback networking helpers shared by the daemon,
// the `kudzu test` command, and the OCI runtime sidecar.
package netutil

import (
	"fmt"
	"net"
	"strconv"
	"time"
)

// FreePort asks the OS for an unused loopback TCP port. The port is released
// before returning, so there is a small window in which another process could
// grab it; callers bind it immediately afterwards.
func FreePort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	return port, nil
}

// WaitPort blocks until 127.0.0.1:port accepts a TCP connection or the timeout
// elapses.
func WaitPort(port int, timeout time.Duration) error {
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			c.Close()
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("%s did not accept within %s", addr, timeout)
}
