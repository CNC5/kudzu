package dhcp

import (
	"encoding/binary"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
)

var (
	gw    = net.IPv4(10, 77, 0, 1).To4()
	first = net.IPv4(10, 77, 0, 100).To4()
	last  = net.IPv4(10, 77, 0, 102).To4()
)

func newTestPool(res map[string]net.IP) (*Pool, *time.Time) {
	p := NewPool(first, last, gw, time.Hour, res)
	now := time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC)
	p.now = func() time.Time { return now }
	return p, &now
}

func TestPoolAllocationOrder(t *testing.T) {
	p, _ := newTestPool(map[string]net.IP{"aa:aa:aa:aa:aa:aa": net.IPv4(10, 77, 0, 101).To4()})

	l, err := p.Allocate("11:11:11:11:11:11", nil, "")
	if err != nil || !l.IP.Equal(first) {
		t.Fatalf("first client should get lowest free address, got %v %v", l, err)
	}
	// A reservation wins even if another address is free first.
	if l, _ := p.Allocate("aa:aa:aa:aa:aa:aa", nil, ""); !l.IP.Equal(net.IPv4(10, 77, 0, 101)) {
		t.Errorf("reserved MAC got %v", l.IP)
	}
	// The same MAC keeps its lease.
	if l, _ := p.Allocate("11:11:11:11:11:11", nil, ""); !l.IP.Equal(first) {
		t.Errorf("existing lease not reused: %v", l.IP)
	}
	// Another MAC cannot take a reserved address by asking for it, nor a leased one.
	if l, _ := p.Allocate("22:22:22:22:22:22", net.IPv4(10, 77, 0, 101), ""); !l.IP.Equal(net.IPv4(10, 77, 0, 102)) {
		t.Errorf("requested reserved address was handed out: %v", l.IP)
	}
}

func TestPoolExhaustionRequestedAndGateway(t *testing.T) {
	p, _ := newTestPool(nil)
	if l, _ := p.Allocate("11:11:11:11:11:11", net.IPv4(10, 77, 0, 102), ""); !l.IP.Equal(last) {
		t.Errorf("free requested address should be honored, got %v", l.IP)
	}
	if l, _ := p.Allocate("22:22:22:22:22:22", gw, ""); l.IP.Equal(gw) {
		t.Errorf("gateway must never be handed out")
	}
	p.Allocate("33:33:33:33:33:33", nil, "")
	if _, err := p.Allocate("44:44:44:44:44:44", nil, ""); err != ErrExhausted {
		t.Errorf("expected ErrExhausted, got %v", err)
	}
}

func TestPoolExpiryReleaseDecline(t *testing.T) {
	p, now := newTestPool(nil)
	l, _ := p.Allocate("11:11:11:11:11:11", nil, "")
	*now = now.Add(2 * time.Hour)
	if got := p.Leases(); len(got) != 0 {
		t.Errorf("expired lease still listed: %v", got)
	}
	if l2, _ := p.Allocate("22:22:22:22:22:22", nil, ""); !l2.IP.Equal(l.IP) {
		t.Errorf("expired address should be reusable, got %v", l2.IP)
	}

	p.Release("22:22:22:22:22:22")
	if len(p.Leases()) != 0 {
		t.Errorf("released lease still listed")
	}
	p.Decline("33:33:33:33:33:33", first)
	if l3, _ := p.Allocate("44:44:44:44:44:44", nil, ""); l3.IP.Equal(first) {
		t.Errorf("declined address was offered again")
	}
	if len(p.Leases()) != 1 {
		t.Errorf("declined quarantine entry must not appear as a lease: %v", p.Leases())
	}
}

func TestPoolConfirm(t *testing.T) {
	p, _ := newTestPool(map[string]net.IP{"aa:aa:aa:aa:aa:aa": net.IPv4(10, 77, 0, 101).To4()})
	if _, ok := p.Confirm("11:11:11:11:11:11", net.IPv4(10, 77, 0, 150), ""); ok {
		t.Errorf("out-of-range address must be NAKed")
	}
	if _, ok := p.Confirm("11:11:11:11:11:11", net.IPv4(10, 77, 0, 101), ""); ok {
		t.Errorf("address reserved for another MAC must be NAKed")
	}
	if _, ok := p.Confirm("aa:aa:aa:aa:aa:aa", first, ""); ok {
		t.Errorf("reserved MAC must not be confirmed on a different address")
	}
	if _, ok := p.Confirm("11:11:11:11:11:11", first, ""); !ok {
		t.Errorf("free in-range address should be confirmed (INIT-REBOOT)")
	}
	if _, ok := p.Confirm("22:22:22:22:22:22", first, ""); ok {
		t.Errorf("address held by another client must be NAKed")
	}
}

func TestStoreRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "leases.json")
	p, _ := newTestPool(nil)
	l, _ := p.Allocate("11:11:11:11:11:11", nil, "host1")
	// Leases are stamped with the fake clock, so restore into a pool on the same clock.
	if err := newStore(path, p).save(); err != nil {
		t.Fatal(err)
	}
	p2, _ := newTestPool(nil)
	if err := newStore(path, p2).load(); err != nil {
		t.Fatal(err)
	}
	got := p2.Leases()
	if len(got) != 1 || !got[0].IP.Equal(l.IP) || got[0].MAC != "11:11:11:11:11:11" || got[0].Hostname != "host1" {
		t.Fatalf("lease not restored: %+v", got)
	}
	// Same MAC gets the same address after a "restart".
	if l2, _ := p2.Allocate("11:11:11:11:11:11", nil, ""); !l2.IP.Equal(l.IP) {
		t.Errorf("address changed across restart: %v vs %v", l2.IP, l.IP)
	}
	// Missing file is fine.
	if err := newStore(filepath.Join(t.TempDir(), "none.json"), p2).load(); err != nil {
		t.Errorf("missing lease file should not error: %v", err)
	}
}

func testServer(t *testing.T) *Server {
	t.Helper()
	_, subnet, _ := net.ParseCIDR("10.77.0.1/24")
	return New(Options{
		Interface: "br-kz",
		Gateway:   gw,
		Subnet:    subnet,
		First:     first,
		Last:      last,
		DNS:       []net.IP{net.IPv4(1, 1, 1, 1).To4()},
		Lease:     time.Hour,
		MTU:       1400,
		LeaseFile: filepath.Join(t.TempDir(), "leases.json"),
	})
}

func request(t *testing.T, mt dhcpv4.MessageType, mac string, mods ...dhcpv4.Modifier) *dhcpv4.DHCPv4 {
	t.Helper()
	hw, _ := net.ParseMAC(mac)
	m, err := dhcpv4.New(append([]dhcpv4.Modifier{
		dhcpv4.WithHwAddr(hw), dhcpv4.WithMessageType(mt), dhcpv4.WithBroadcast(true),
	}, mods...)...)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestHandleDiscoverRequest(t *testing.T) {
	s := testServer(t)
	mac := "02:00:00:00:00:01"

	offer := s.handle(request(t, dhcpv4.MessageTypeDiscover, mac))
	if offer == nil || offer.MessageType() != dhcpv4.MessageTypeOffer {
		t.Fatalf("expected OFFER, got %v", offer)
	}
	if !offer.YourIPAddr.Equal(first) {
		t.Errorf("offered %v, want %v", offer.YourIPAddr, first)
	}
	if !offer.ServerIdentifier().Equal(gw) {
		t.Errorf("server id %v", offer.ServerIdentifier())
	}
	if r := offer.Router(); len(r) != 1 || !r[0].Equal(gw) {
		t.Errorf("router = %v, want [%v]", r, gw)
	}
	if d := offer.DNS(); len(d) != 1 || !d[0].Equal(net.IPv4(1, 1, 1, 1)) {
		t.Errorf("dns = %v", d)
	}
	if ones, _ := net.IPMask(offer.SubnetMask()).Size(); ones != 24 {
		t.Errorf("netmask = %v", offer.SubnetMask())
	}
	if offer.IPAddressLeaseTime(0) != time.Hour {
		t.Errorf("lease time = %v", offer.IPAddressLeaseTime(0))
	}
	if b := offer.Options.Get(dhcpv4.OptionInterfaceMTU); len(b) != 2 || binary.BigEndian.Uint16(b) != 1400 {
		t.Errorf("mtu option = %v", b)
	}

	ack := s.handle(request(t, dhcpv4.MessageTypeRequest, mac,
		dhcpv4.WithOption(dhcpv4.OptRequestedIPAddress(first)),
		dhcpv4.WithOption(dhcpv4.OptServerIdentifier(gw))))
	if ack == nil || ack.MessageType() != dhcpv4.MessageTypeAck || !ack.YourIPAddr.Equal(first) {
		t.Fatalf("expected ACK for %v, got %v", first, ack)
	}
	if len(s.Leases()) != 1 {
		t.Errorf("lease not recorded")
	}
}

func TestHandleNakIgnoreRelease(t *testing.T) {
	s := testServer(t)
	mac := "02:00:00:00:00:02"

	nak := s.handle(request(t, dhcpv4.MessageTypeRequest, mac,
		dhcpv4.WithOption(dhcpv4.OptRequestedIPAddress(net.IPv4(192, 168, 1, 5)))))
	if nak == nil || nak.MessageType() != dhcpv4.MessageTypeNak {
		t.Fatalf("expected NAK for wrong network, got %v", nak)
	}
	if dst := destination(request(t, dhcpv4.MessageTypeRequest, mac), nak, &net.UDPAddr{IP: net.IPv4(10, 77, 0, 9), Port: 68}); dst.String() != "255.255.255.255:68" {
		t.Errorf("NAK must be broadcast, got %v", dst)
	}

	// A client that chose a different server gets no answer from us.
	other := s.handle(request(t, dhcpv4.MessageTypeRequest, mac,
		dhcpv4.WithOption(dhcpv4.OptRequestedIPAddress(first)),
		dhcpv4.WithOption(dhcpv4.OptServerIdentifier(net.IPv4(10, 77, 0, 2)))))
	if other != nil {
		t.Errorf("must ignore requests addressed to another server, got %v", other)
	}

	s.handle(request(t, dhcpv4.MessageTypeDiscover, mac))
	if rel := s.handle(request(t, dhcpv4.MessageTypeRelease, mac)); rel != nil {
		t.Errorf("RELEASE gets no reply")
	}
	if len(s.Leases()) != 0 {
		t.Errorf("lease survived RELEASE")
	}
}

func TestHandleInform(t *testing.T) {
	s := testServer(t)
	ack := s.handle(request(t, dhcpv4.MessageTypeInform, "02:00:00:00:00:03",
		dhcpv4.WithClientIP(net.IPv4(10, 77, 0, 50))))
	if ack == nil || ack.MessageType() != dhcpv4.MessageTypeAck {
		t.Fatalf("expected ACK to INFORM, got %v", ack)
	}
	if !ack.YourIPAddr.IsUnspecified() || ack.Options.Has(dhcpv4.OptionIPAddressLeaseTime) {
		t.Errorf("INFORM reply must carry neither yiaddr nor lease time: %v", ack.Summary())
	}
	if len(s.Leases()) != 0 {
		t.Errorf("INFORM must not create a lease")
	}
}
