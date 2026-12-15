// Package netns runs a tunnel core's TUN device inside a private network
// namespace: kudzu creates the namespace, moves the device the core brought
// up into it, configures it there, and makes sockets inside it. The host's
// addresses and routes are never touched, and nothing the tunnel carries can
// leave by any other way.
package netns

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// Prefix starts the name of every namespace kudzu creates.
const Prefix = "kudzu-"

// Link is a TUN device as the core reports it.
type Link struct {
	Dev   string
	Addrs []netip.Prefix
	MTU   int
}

var devRE = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,15}$`)

// Validate checks l is safe to hand to ip.
func (l Link) Validate() error {
	if !devRE.MatchString(l.Dev) || strings.HasPrefix(l.Dev, "-") {
		return fmt.Errorf("device name %q", l.Dev)
	}
	if len(l.Addrs) == 0 {
		return fmt.Errorf("device %s: no address", l.Dev)
	}
	if l.MTU != 0 && (l.MTU < 576 || l.MTU > 65535) {
		return fmt.Errorf("device %s: mtu %d", l.Dev, l.MTU)
	}
	return nil
}

// Name is the namespace for a unit id (made of [a-z0-9-]).
func Name(id string) string { return Prefix + id }
