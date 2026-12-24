package diag

import (
	"context"
	"crypto/tls"
	"net"
	"sync"
	"time"
)

// checkTimeout bounds one TCP connect or TLS handshake.
const checkTimeout = 5 * time.Second

// DialFunc opens a TCP connection to addr: directly, or through a hop.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// CheckTCP connects to addr and reports how it went and how long it took.
func CheckTCP(ctx context.Context, dial DialFunc, addr string) (Outcome, time.Duration) {
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	t := time.Now()
	c, err := dial(ctx, "tcp", addr)
	rtt := time.Since(t)
	if err != nil {
		return viaOutcome(err), rtt
	}
	c.Close()
	return OK, rtt
}

// CheckTLS connects to addr and starts a TLS handshake naming sni. The
// certificate is not verified: any server answer means the ClientHello got
// through.
func CheckTLS(ctx context.Context, dial DialFunc, addr, sni string) (tcp, hs Outcome) {
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	c, err := dial(ctx, "tcp", addr)
	if err != nil {
		return viaOutcome(err), NotRun
	}
	defer c.Close()
	tc := tls.Client(c, &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true,
		NextProtos:         []string{"h2", "http/1.1"},
		MinVersion:         tls.VersionTLS12,
	})
	return OK, Classify(tc.HandshakeContext(ctx))
}

// viaOutcome classifies a dial error, reading a hop's SOCKS refusal as what
// its server met: 3 and 4 unreachable, 5 refused, 6 (TTL expired) no answer.
func viaOutcome(err error) Outcome {
	switch SOCKSCode(err) {
	case 3, 4:
		return Unreachable
	case 5:
		return Refused
	case 6:
		return Timeout
	}
	return Classify(err)
}

// ServerCheck says how to check one hop's server.
type ServerCheck struct {
	Addr string
	// Via is the hop the dial goes through (-1: direct).
	Via  int
	Dial DialFunc
	// UDP: the server is reached over UDP; nothing is checked.
	UDP bool
	// SNI is the hop's TLS server name (empty: not a TLS hop).
	SNI string
	// Benign is an unrelated SNI to compare with; empty skips it.
	Benign string
}

// CheckServer checks a hop's server: TCP, then TLS with its own SNI and,
// when given, with a benign one, each on its own connection.
func CheckServer(ctx context.Context, sc ServerCheck) ServerEvidence {
	ev := ServerEvidence{Addr: sc.Addr, Via: sc.Via, UDP: sc.UDP}
	if sc.UDP {
		return ev
	}
	if sc.SNI == "" {
		ev.TCP, _ = CheckTCP(ctx, sc.Dial, sc.Addr)
		return ev
	}
	ev.TCP, ev.TLSReal = CheckTLS(ctx, sc.Dial, sc.Addr, sc.SNI)
	if ev.TCP == OK && sc.Benign != "" && sc.Benign != sc.SNI {
		_, ev.TLSBenign = CheckTLS(ctx, sc.Dial, sc.Addr, sc.Benign)
	}
	return ev
}

// Control checks hosts that have nothing to do with the chain, all at once:
// TCP to each, and a TLS handshake naming sni with the first.
func Control(ctx context.Context, dial DialFunc, hosts []string, sni string) ControlEvidence {
	ev := ControlEvidence{TCP: make([]Outcome, len(hosts))}
	var wg sync.WaitGroup
	for i, h := range hosts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ev.TCP[i], _ = CheckTCP(ctx, dial, h)
		}()
	}
	if len(hosts) > 0 && sni != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, ev.TLS = CheckTLS(ctx, dial, hosts[0], sni)
		}()
	}
	wg.Wait()
	return ev
}
