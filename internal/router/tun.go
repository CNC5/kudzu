package router

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"time"

	"github.com/xjasonlyu/tun2socks/v2/core"
	"github.com/xjasonlyu/tun2socks/v2/core/adapter"
	"github.com/xjasonlyu/tun2socks/v2/core/device/tun"
	"gvisor.dev/gvisor/pkg/tcpip"
)

// tunUDPIdle ends a TUN UDP flow after this long without a datagram from the
// host side.
const tunUDPIdle = time.Minute

// ServeTUN creates the TUN device name (mtu 0 keeps the default) and routes
// every TCP connection and UDP flow the host sends into it, in a userspace
// network stack (tun2socks' gVisor netstack), through the target via. Addressing the device and
// bringing it up stay with the caller. The device lives until the returned
// closer (or the router) closes it, across every failover.
func (r *Router) ServeTUN(name string, mtu uint32, via string) (io.Closer, error) {
	dev, err := tun.Open(name, mtu)
	if err != nil {
		return nil, err
	}
	s, err := core.CreateStack(&core.Config{LinkEndpoint: dev, TransportHandler: tunHandler{r, via}})
	if err != nil {
		dev.Close()
		return nil, fmt.Errorf("tun stack: %w", err)
	}
	c := onClose(func() error {
		s.Close()
		s.Wait()
		return nil
	})
	if err := r.addCloser(c); err != nil {
		return nil, err
	}
	return c, nil
}

type tunHandler struct {
	r   *Router
	via string
}

func (h tunHandler) HandleTCP(c adapter.TCPConn) {
	go func() {
		defer recoverFlow("tun tcp", c)
		dst := endpointAddr(c.ID().LocalAddress, c.ID().LocalPort)
		ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
		up, err := h.r.Dial(ctx, User, h.via, dst)
		cancel()
		if err != nil {
			c.Close()
			return
		}
		pipe(c, up)
	}()
}

// HandleUDP carries one UDP flow (one host 4-tuple, so one destination): the
// stack's connection answers from the destination the host addressed.
func (h tunHandler) HandleUDP(c adapter.UDPConn) {
	go func() {
		defer recoverFlow("tun udp", c)
		defer c.Close()
		dst := endpointAddr(c.ID().LocalAddress, c.ID().LocalPort)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		s := h.r.ListenPacket(ctx, User, h.via, func(_ Addr, p []byte) { c.Write(p) })
		defer s.Close()
		buf := make([]byte, 65535)
		for {
			c.SetReadDeadline(time.Now().Add(tunUDPIdle))
			n, err := c.Read(buf)
			if err != nil {
				return
			}
			// A datagram that cannot go (no target yet) is dropped, as the
			// network would.
			s.Send(dst, buf[:n])
		}
	}()
}

func endpointAddr(a tcpip.Address, port uint16) Addr {
	ip, _ := netip.AddrFromSlice(a.AsSlice())
	return Addr{Host: ip.Unmap().String(), Port: port}
}

var _ adapter.TransportHandler = tunHandler{}
