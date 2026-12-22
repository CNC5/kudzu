package dhcp

import (
	"encoding/binary"
	"fmt"
	"log/slog"
	"net"
	"path/filepath"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"

	"kudzu/internal/config"
)

// Options is the resolved, validated configuration of a Server.
type Options struct {
	Interface    string
	Gateway      net.IP
	Subnet       *net.IPNet
	First, Last  net.IP
	DNS          []net.IP
	Lease        time.Duration
	MTU          int // 0 omits option 26
	Reservations map[string]net.IP
	LeaseFile    string
}

// OptionsFromConfig resolves a bridge listener's DHCP block. The MTU of the
// bridge's tun device is advertised when dhcp.mtu is unset, so guests do not
// send packets the tunnel would drop. Leases persist to LeaseFile(dataDir, b).
// It returns (nil, nil) when the bridge has no dhcp block.
func OptionsFromConfig(b config.ListenerConfig, dataDir string) (*Options, error) {
	if b.DHCP == nil {
		return nil, nil
	}
	gw, subnet, err := b.ParseAddress()
	if err != nil {
		return nil, err
	}
	first, last, err := b.DHCP.ParseRange()
	if err != nil {
		return nil, err
	}
	res, err := b.DHCP.ParseReservations()
	if err != nil {
		return nil, err
	}
	o := &Options{
		Interface:    b.Device,
		Gateway:      gw,
		Subnet:       subnet,
		First:        first,
		Last:         last,
		Lease:        b.DHCP.Lease,
		MTU:          b.DHCP.MTU,
		Reservations: res,
		LeaseFile:    LeaseFile(dataDir, b.Name),
	}
	if o.MTU == 0 {
		o.MTU = b.MTU
	}
	for _, s := range b.DHCP.DNS {
		o.DNS = append(o.DNS, net.ParseIP(s).To4())
	}
	return o, nil
}

// LeaseFile is where the bridge listener named listener keeps its leases.
func LeaseFile(dataDir, listener string) string {
	return filepath.Join(dataDir, "dhcp-leases-"+listener+".json")
}

// Server answers DHCPv4 requests on one interface.
type Server struct {
	opts  Options
	pool  *Pool
	store *store
}

// New creates a server and restores persisted leases.
func New(o Options) *Server {
	pool := NewPool(o.First, o.Last, o.Gateway, o.Lease, o.Reservations)
	s := &Server{opts: o, pool: pool, store: newStore(o.LeaseFile, pool)}
	if err := s.store.load(); err != nil {
		slog.Warn("could not restore dhcp leases, starting empty", "err", err)
	}
	return s
}

// Leases returns a snapshot of live leases.
func (s *Server) Leases() []Lease { return s.pool.Leases() }

// handle turns one request into at most one reply. It touches no sockets so it
// can be driven directly in tests; nil means "stay silent".
func (s *Server) handle(m *dhcpv4.DHCPv4) *dhcpv4.DHCPv4 {
	if m.OpCode != dhcpv4.OpcodeBootRequest || len(m.ClientHWAddr) == 0 {
		return nil
	}
	// A request addressed to another server is not ours to answer.
	if sid := m.ServerIdentifier(); sid != nil && !sid.Equal(s.opts.Gateway) {
		return nil
	}
	mac := m.ClientHWAddr.String()
	host := m.HostName()

	switch m.MessageType() {
	case dhcpv4.MessageTypeDiscover:
		l, err := s.pool.Allocate(mac, m.RequestedIPAddress(), host)
		if err != nil {
			slog.Warn("dhcp: no free address", "mac", mac, "err", err)
			return nil
		}
		s.store.markDirty()
		slog.Info("dhcp offer", "mac", mac, "ip", l.IP, "host", host)
		return s.reply(m, dhcpv4.MessageTypeOffer, l.IP, true)

	case dhcpv4.MessageTypeRequest:
		// SELECTING / INIT-REBOOT carry option 50; RENEWING / REBINDING carry ciaddr.
		want := m.RequestedIPAddress()
		if want == nil || want.IsUnspecified() {
			want = m.ClientIPAddr
		}
		l, ok := s.pool.Confirm(mac, want, host)
		if !ok {
			slog.Info("dhcp nak", "mac", mac, "requested", want)
			return s.reply(m, dhcpv4.MessageTypeNak, nil, false)
		}
		s.store.markDirty()
		slog.Info("dhcp ack", "mac", mac, "ip", l.IP, "host", host)
		return s.reply(m, dhcpv4.MessageTypeAck, l.IP, true)

	case dhcpv4.MessageTypeRelease:
		s.pool.Release(mac)
		s.store.markDirty()
		slog.Info("dhcp release", "mac", mac, "ip", m.ClientIPAddr)
		return nil

	case dhcpv4.MessageTypeDecline:
		s.pool.Decline(mac, m.RequestedIPAddress())
		s.store.markDirty()
		slog.Warn("dhcp decline: address already in use on the bridge", "mac", mac, "ip", m.RequestedIPAddress())
		return nil

	case dhcpv4.MessageTypeInform:
		// Configuration only: no lease, no yiaddr.
		return s.reply(m, dhcpv4.MessageTypeAck, nil, false)
	}
	return nil
}

// reply builds an OFFER/ACK/NAK. withConfig adds the network parameters; a NAK
// carries only the server identifier.
func (s *Server) reply(req *dhcpv4.DHCPv4, mt dhcpv4.MessageType, ip net.IP, withConfig bool) *dhcpv4.DHCPv4 {
	mods := []dhcpv4.Modifier{
		dhcpv4.WithMessageType(mt),
		dhcpv4.WithOption(dhcpv4.OptServerIdentifier(s.opts.Gateway)),
	}
	if ip != nil {
		mods = append(mods, dhcpv4.WithYourIP(ip))
	}
	if withConfig {
		mods = append(mods,
			dhcpv4.WithNetmask(s.opts.Subnet.Mask),
			dhcpv4.WithRouter(s.opts.Gateway),
		)
		if len(s.opts.DNS) > 0 {
			mods = append(mods, dhcpv4.WithDNS(s.opts.DNS...))
		}
		if ip != nil { // INFORM replies carry no lease time
			mods = append(mods, dhcpv4.WithLeaseTime(uint32(s.opts.Lease/time.Second)))
		}
		if s.opts.MTU > 0 {
			var b [2]byte
			binary.BigEndian.PutUint16(b[:], uint16(s.opts.MTU))
			mods = append(mods, dhcpv4.WithGeneric(dhcpv4.OptionInterfaceMTU, b[:]))
		}
	}
	r, err := dhcpv4.NewReplyFromRequest(req, mods...)
	if err != nil {
		slog.Error("dhcp: building reply failed", "err", err)
		return nil
	}
	return r
}

// destination picks where a reply goes: relays get it back at giaddr, NAKs are
// always broadcast, everything else follows the peer chosen by server4 (the
// client's own address when it has one, otherwise broadcast).
func destination(req, reply *dhcpv4.DHCPv4, peer net.Addr) net.Addr {
	if g := req.GatewayIPAddr; g != nil && !g.IsUnspecified() {
		return &net.UDPAddr{IP: g, Port: dhcpv4.ServerPort}
	}
	if reply.MessageType() == dhcpv4.MessageTypeNak {
		return &net.UDPAddr{IP: net.IPv4bcast, Port: dhcpv4.ClientPort}
	}
	return peer
}

func (o Options) String() string {
	return fmt.Sprintf("%s %s-%s gw=%s lease=%s", o.Interface, o.First, o.Last, o.Gateway, o.Lease)
}
