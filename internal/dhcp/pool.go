// Package dhcp serves DHCPv4 on a host bridge so guests (VMs, containers that
// opt in) get an address, with kudzu's bridge address as their gateway.
package dhcp

import (
	"bytes"
	"errors"
	"net"
	"sort"
	"sync"
	"time"
)

// ErrExhausted is returned when no address in the range is free.
var ErrExhausted = errors.New("dhcp: address range exhausted")

// Lease is one MAC's binding to an address.
type Lease struct {
	MAC      string    `json:"mac"`
	IP       net.IP    `json:"ip"`
	Expires  time.Time `json:"expires"`
	Hostname string    `json:"hostname,omitempty"`
}

// Pool allocates addresses from [first, last] and tracks leases by MAC. It is
// safe for concurrent use: server4 runs the handler in a goroutine per request.
type Pool struct {
	first, last net.IP
	gateway     net.IP
	lease       time.Duration
	reserved    map[string]net.IP // MAC -> static address
	reservedIP  map[string]string // IP -> MAC
	now         func() time.Time

	mu     sync.Mutex
	leases map[string]*Lease // MAC -> lease (offers and acks alike)
	byIP   map[string]string // IP -> MAC
}

// NewPool builds a pool. reservations are keyed by the normalized MAC string.
func NewPool(first, last, gateway net.IP, lease time.Duration, reservations map[string]net.IP) *Pool {
	p := &Pool{
		first:      first.To4(),
		last:       last.To4(),
		gateway:    gateway.To4(),
		lease:      lease,
		reserved:   reservations,
		reservedIP: make(map[string]string, len(reservations)),
		now:        time.Now,
		leases:     make(map[string]*Lease),
		byIP:       make(map[string]string),
	}
	for mac, ip := range reservations {
		p.reservedIP[ip.String()] = mac
	}
	return p
}

// Allocate returns the address to offer mac, preferring in order: its
// reservation, its current lease, the address it asked for (if free and in
// range), then the lowest free address. The binding is recorded for lease time so
// two concurrent clients are never offered the same address.
func (p *Pool) Allocate(mac string, requested net.IP, hostname string) (*Lease, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sweepLocked()

	if ip, ok := p.reserved[mac]; ok {
		return p.bindLocked(mac, ip, hostname), nil
	}
	if l, ok := p.leases[mac]; ok && !p.isReservedFor(l.IP, mac) {
		return p.bindLocked(mac, l.IP, hostname), nil
	}
	if r := requested.To4(); r != nil && p.usableLocked(r, mac) {
		return p.bindLocked(mac, r, hostname), nil
	}
	for ip := cloneIP(p.first); bytes.Compare(ip, p.last) <= 0; incr(ip) {
		if p.usableLocked(ip, mac) {
			return p.bindLocked(mac, cloneIP(ip), hostname), nil
		}
	}
	return nil, ErrExhausted
}

// Confirm answers a REQUEST: it succeeds only if ip is the address this MAC is
// entitled to (its reservation, or a free in-range address / its own lease), and
// refreshes the lease. A false result means the client must be NAKed.
func (p *Pool) Confirm(mac string, ip net.IP, hostname string) (*Lease, bool) {
	ip = ip.To4()
	if ip == nil {
		return nil, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sweepLocked()
	if want, ok := p.reserved[mac]; ok {
		if !want.Equal(ip) {
			return nil, false
		}
		return p.bindLocked(mac, ip, hostname), true
	}
	if !p.usableLocked(ip, mac) {
		return nil, false
	}
	return p.bindLocked(mac, ip, hostname), true
}

// Release drops mac's lease (DHCPRELEASE).
func (p *Pool) Release(mac string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.dropLocked(mac)
}

// Decline marks ip as unusable for the lease duration (DHCPDECLINE: the client
// found it already in use), so it is not offered again straight away.
func (p *Pool) Decline(mac string, ip net.IP) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.dropLocked(mac)
	if ip = ip.To4(); ip != nil && p.inRange(ip) {
		const quarantine = "decline"
		p.leases[quarantine+ip.String()] = &Lease{MAC: quarantine, IP: cloneIP(ip), Expires: p.now().Add(p.lease)}
		p.byIP[ip.String()] = quarantine + ip.String()
	}
}

// Leases returns a snapshot of live leases ordered by address.
func (p *Pool) Leases() []Lease {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sweepLocked()
	out := make([]Lease, 0, len(p.leases))
	for _, l := range p.leases {
		if l.MAC == "decline" {
			continue
		}
		out = append(out, *l)
	}
	sort.Slice(out, func(i, j int) bool { return bytes.Compare(out[i].IP, out[j].IP) < 0 })
	return out
}

// Restore loads previously persisted leases, dropping expired and out-of-range
// ones and any that conflict with a reservation.
func (p *Pool) Restore(ls []Lease) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, l := range ls {
		ip := l.IP.To4()
		if ip == nil || !l.Expires.After(p.now()) || !p.inRange(ip) || ip.Equal(p.gateway) {
			continue
		}
		if owner, ok := p.reservedIP[ip.String()]; ok && owner != l.MAC {
			continue
		}
		if _, taken := p.byIP[ip.String()]; taken {
			continue
		}
		c := l
		c.IP = cloneIP(ip)
		p.leases[l.MAC] = &c
		p.byIP[ip.String()] = l.MAC
	}
}

// --- helpers; all *Locked functions require p.mu held ---

func (p *Pool) bindLocked(mac string, ip net.IP, hostname string) *Lease {
	if old, ok := p.leases[mac]; ok && !old.IP.Equal(ip) {
		delete(p.byIP, old.IP.String())
	}
	l := &Lease{MAC: mac, IP: cloneIP(ip), Expires: p.now().Add(p.lease), Hostname: hostname}
	p.leases[mac] = l
	p.byIP[ip.String()] = mac
	c := *l
	return &c
}

func (p *Pool) dropLocked(mac string) {
	if l, ok := p.leases[mac]; ok {
		delete(p.byIP, l.IP.String())
		delete(p.leases, mac)
	}
}

// usableLocked reports whether mac may take ip: in range, not the gateway, not
// reserved for someone else, and not held by another live lease.
func (p *Pool) usableLocked(ip net.IP, mac string) bool {
	if !p.inRange(ip) || ip.Equal(p.gateway) {
		return false
	}
	if owner, ok := p.reservedIP[ip.String()]; ok && owner != mac {
		return false
	}
	if holder, ok := p.byIP[ip.String()]; ok && holder != mac {
		return false
	}
	return true
}

func (p *Pool) isReservedFor(ip net.IP, mac string) bool {
	owner, ok := p.reservedIP[ip.String()]
	return ok && owner != mac
}

func (p *Pool) inRange(ip net.IP) bool {
	return bytes.Compare(ip, p.first) >= 0 && bytes.Compare(ip, p.last) <= 0
}

func (p *Pool) sweepLocked() {
	now := p.now()
	for key, l := range p.leases {
		if !l.Expires.After(now) {
			delete(p.byIP, l.IP.String())
			delete(p.leases, key)
		}
	}
}

func cloneIP(ip net.IP) net.IP { return append(net.IP(nil), ip.To4()...) }

func incr(ip net.IP) {
	for i := len(ip) - 1; i >= 0; i-- {
		ip[i]++
		if ip[i] != 0 {
			return
		}
	}
}
