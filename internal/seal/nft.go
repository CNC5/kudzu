package seal

import (
	"fmt"
	"net"
	"regexp"
	"strings"
)

var (
	ifaceRe    = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,15}$`)
	nonIdentRe = regexp.MustCompile(`[^A-Za-z0-9_]`)
)

// Spec is everything the seal is derived from for one bridge.
type Spec struct {
	Bridge string     // bridge device guests attach to
	Subnet *net.IPNet // the bridge's subnet; guest source addresses must be inside it
	Tun    string     // tun device guests are routed into
	Table  int        // routing table holding the bridge's default route via Tun
}

func (s Spec) lookupPrio() int   { return s.Table }
func (s Spec) prohibitPrio() int { return s.Table + 1 }

// TableName is the nft table owned by this bridge's seal. Bridge names may hold
// characters nft identifiers do not allow, so they are sanitized.
func (s Spec) TableName() string { return "kudzu_seal_" + nonIdentRe.ReplaceAllString(s.Bridge, "_") }

func (s Spec) validate() error {
	for what, name := range map[string]string{"bridge": s.Bridge, "tun": s.Tun} {
		if !ifaceRe.MatchString(name) {
			return fmt.Errorf("%s device name %q must be 1-15 characters of [A-Za-z0-9_.:-]", what, name)
		}
	}
	if s.Subnet == nil || s.Subnet.IP.To4() == nil {
		return fmt.Errorf("seal needs an IPv4 bridge subnet")
	}
	if s.Table < 1 || s.Table > 32764 {
		return fmt.Errorf("route table %d out of range", s.Table)
	}
	return nil
}

// RenderNFT renders the nft script that installs (atomically replacing any
// previous version of) the bridge's firewall table. It enforces topology only:
// where guests may send and receive. Which destinations are reachable is left to
// xray's own routing rules.
//
//   - guest-to-guest traffic on the bridge is left alone;
//   - IPv6 from the bridge is dropped, and IPv4 must carry a source address from
//     the bridge subnet (anti-spoofing);
//   - the tunnel is the only interface guests may be forwarded to, and the only
//     one allowed to forward towards them;
//   - the host itself answers guests on UDP 67 (DHCP) and nothing else.
func RenderNFT(s Spec) (string, error) {
	if err := s.validate(); err != nil {
		return "", err
	}
	var b strings.Builder
	name := s.TableName()
	// Declaring the table first makes the delete succeed on a fresh host; the
	// whole script is one transaction, so there is no unsealed moment.
	fmt.Fprintf(&b, "table inet %s\n", name)
	fmt.Fprintf(&b, "delete table inet %s\n", name)
	fmt.Fprintf(&b, "table inet %s {\n", name)
	fmt.Fprintf(&b, "\tchain forward {\n")
	fmt.Fprintf(&b, "\t\ttype filter hook forward priority -10; policy accept;\n")
	fmt.Fprintf(&b, "\t\tiifname %q oifname %q accept\n", s.Bridge, s.Bridge)
	fmt.Fprintf(&b, "\t\tiifname %q meta nfproto ipv6 drop\n", s.Bridge)
	fmt.Fprintf(&b, "\t\tiifname %q ip saddr != %s drop\n", s.Bridge, s.Subnet.String())
	fmt.Fprintf(&b, "\t\tiifname %q oifname != %q drop\n", s.Bridge, s.Tun)
	fmt.Fprintf(&b, "\t\toifname %q iifname != %q drop\n", s.Bridge, s.Tun)
	fmt.Fprintf(&b, "\t\tiifname %q oifname %q tcp flags syn tcp option maxseg size set rt mtu\n", s.Bridge, s.Tun)
	fmt.Fprintf(&b, "\t}\n")
	fmt.Fprintf(&b, "\tchain input {\n")
	fmt.Fprintf(&b, "\t\ttype filter hook input priority -10; policy accept;\n")
	fmt.Fprintf(&b, "\t\tiifname %q udp dport 67 accept\n", s.Bridge)
	fmt.Fprintf(&b, "\t\tiifname %q drop\n", s.Bridge)
	fmt.Fprintf(&b, "\t}\n")
	fmt.Fprintf(&b, "}\n")
	return b.String(), nil
}
