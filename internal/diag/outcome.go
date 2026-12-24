// Package diag works out why a chain failed: which hop, and whether the
// fault is the local network (the link, the Wi-Fi/router), the path past it,
// the hop's server, DPI between them, or the core. Evidence comes from what
// the daemon already sees (router counters and flows, probe results, core
// log signals) plus, as the visibility profile allows, small checks of its
// own; Analyze turns it into a Diagnosis by a fixed rule table, nearest layer
// first.
package diag

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"syscall"

	"kudzu/internal/router"
)

// Outcome is how one network operation ended.
type Outcome string

const (
	// NotRun is a check that was not made.
	NotRun Outcome = ""
	OK     Outcome = "ok"
	// Timeout: no answer at all (a black hole, or a silent drop).
	Timeout Outcome = "timeout"
	// Refused: the peer (or something on the path) answered with an RST to
	// the SYN.
	Refused Outcome = "refused"
	// Reset: an established connection was reset.
	Reset Outcome = "reset"
	// Unreachable: the kernel or an ICMP error says there is no way there.
	Unreachable Outcome = "unreachable"
	// EOF: the peer closed without a word.
	EOF Outcome = "eof"
	// Alert: a TLS server answered, refusing the handshake or with a
	// certificate the check cannot verify (it does not try to): the path
	// carried the ClientHello.
	Alert Outcome = "alert"
	// Bogus: an answer that is not the protocol (an injected block page).
	Bogus Outcome = "bogus"
	// DNS: a name did not resolve.
	DNS Outcome = "dns"
	// SOCKS: a core's ingress refused the request (see the reply code).
	SOCKS Outcome = "socks"
	// NoTarget: the hop has no running unit.
	NoTarget Outcome = "no-target"
	// Error: anything else.
	Error Outcome = "error"
)

// Answered reports whether the other end (or a middlebox speaking for it)
// replied at all: what a reachability check asks.
func (o Outcome) Answered() bool { return o == OK || o == Refused || o == Alert }

// Failed reports whether a check was made and did not succeed.
func (o Outcome) Failed() bool { return o != NotRun && o != OK }

// Blocked reports whether an outcome is how a middlebox usually kills a
// connection it dislikes: no answer, a reset, a hang-up or a fake reply.
func (o Outcome) Blocked() bool { return o == Timeout || o == Reset || o == EOF || o == Bogus }

// Classify names how err ended an operation.
func Classify(err error) Outcome {
	if err == nil {
		return OK
	}
	var re *router.SOCKSReplyError
	if errors.As(err, &re) {
		return SOCKS
	}
	if errors.Is(err, router.ErrNoTarget) {
		return NoTarget
	}
	// A TLS alert from the peer comes as a "remote error" OpError
	// (AlertError is QUIC's).
	var oe *net.OpError
	var ae tls.AlertError
	var ve *tls.CertificateVerificationError
	if errors.As(err, &oe) && oe.Op == "remote error" || errors.As(err, &ae) || errors.As(err, &ve) {
		return Alert
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return DNS
	}
	var rhe tls.RecordHeaderError
	if errors.As(err, &rhe) {
		return Bogus
	}
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return Refused
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.EPIPE), errors.Is(err, syscall.ECONNABORTED):
		return Reset
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.EADDRNOTAVAIL):
		return Unreachable
	case errors.Is(err, syscall.ETIMEDOUT), errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded):
		return Timeout
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return EOF
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return Timeout
	}
	// The http client reports a dead tunnel's hang-up in words only.
	if s := err.Error(); strings.Contains(s, "server closed") || strings.Contains(s, "EOF") {
		return EOF
	}
	return Error
}

// SOCKSCode is the ingress reply code err carries, or 0.
func SOCKSCode(err error) byte {
	var re *router.SOCKSReplyError
	if errors.As(err, &re) {
		return re.Code
	}
	return 0
}
