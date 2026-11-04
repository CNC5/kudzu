//go:build linux

package dhcp

import (
	"context"
	"fmt"
	"log/slog"
	"net"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/insomniacslk/dhcp/dhcpv4/server4"
)

// Run serves DHCP on the bridge until ctx is cancelled. The socket is bound to
// the bridge device (SO_BINDTODEVICE by server4), so the server can never answer
// on another interface. It needs CAP_NET_BIND_SERVICE for UDP 67 and the bridge
// to exist with its address already configured.
func (s *Server) Run(ctx context.Context) error {
	handler := func(conn net.PacketConn, peer net.Addr, m *dhcpv4.DHCPv4) {
		reply := s.handle(m)
		if reply == nil {
			return
		}
		if _, err := conn.WriteTo(reply.ToBytes(), destination(m, reply, peer)); err != nil {
			slog.Warn("dhcp: sending reply failed", "mac", m.ClientHWAddr, "err", err)
		}
	}
	srv, err := server4.NewServer(s.opts.Interface, &net.UDPAddr{Port: dhcpv4.ServerPort}, handler)
	if err != nil {
		return fmt.Errorf("dhcp listen on %s: %w", s.opts.Interface, err)
	}
	slog.Info("dhcp server listening", "opts", s.opts.String())

	go func() {
		<-ctx.Done()
		srv.Close()
	}()
	err = srv.Serve()
	s.store.flush()
	if ctx.Err() != nil {
		return nil
	}
	return err
}
