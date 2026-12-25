// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package relay

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"golang.org/x/net/ipv6"
)

// server.go puts the relay on the wire. On IPv6 one socket on the site's port receives for the whole /96
// (the /96 is AnyIP-routed to the host, and the socket is bound with IPV6_FREEBIND), and the destination
// address of each datagram, read from IPV6_PKTINFO, names the pair; replies leave from that same address.
// On IPv4 each pair's port gets its own socket, opened and closed as the list changes.

// ListSource is where the permitted pair list comes from. The relay reads it every ListInterval and keeps
// the last good list on any fault. Before its first good read the relay serves with no pairs, which forwards
// nothing: an unlisted datagram is dropped either way, so starting early is safe and saves a crash loop.
type ListSource interface {
	ReadList(ctx context.Context) ([]byte, error)
}

// FileList reads the list from a file a plane reader keeps current.
type FileList string

// ReadList reads the file.
func (f FileList) ReadList(context.Context) ([]byte, error) { return os.ReadFile(string(f)) }

// ListInterval is how often the list is re-read, so a reconnect's new tunnel key reaches the relay within 5 s.
const ListInterval = 5 * time.Second

// Server runs a Relay on sockets.
type Server struct {
	Relay  *Relay
	Source ListSource
	Logf   func(string, ...any)
	// Interval is how often the list is re-read; zero means ListInterval. Tests shorten it.
	Interval time.Duration
	// Capture, when set, sees every datagram the server receives and every one it sends. Tests use it to
	// assert on what crossed the relay; it is never set in production.
	Capture func(in bool, local, remote netip.AddrPort, b []byte)

	mu      sync.Mutex
	v6      *ipv6.PacketConn
	v4      map[uint16]*net.UDPConn
	ctx     context.Context
	healthy bool
	listed  bool
	lastErr string
}

// Healthy reports whether the relay holds a good list and its sockets are open, with the last fault. Before
// the first good list it is not healthy, and the fault says the relay is waiting for one.
func (s *Server) Healthy() (bool, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.healthy && !s.listed {
		return false, "waiting for the pair list, forwarding nothing: " + s.lastErr
	}
	return s.healthy, s.lastErr
}

// Serve runs until ctx is done. It does not wait for the pair list: with none yet it opens its sockets,
// forwards nothing, says so in the log and in Healthy, and picks the list up on the first good re-read.
func (s *Server) Serve(ctx context.Context) error {
	if s.Logf == nil {
		s.Logf = func(string, ...any) {}
	}
	interval := s.Interval
	if interval <= 0 {
		interval = ListInterval
	}
	s.ctx = ctx
	s.v4 = map[uint16]*net.UDPConn{}
	if err := s.readList(ctx); err != nil {
		s.Logf("relay: no pair list yet, serving and forwarding nothing until it is listed (re-read every %s): %v", interval, err)
	}
	cfg := s.Relay.cfg
	if cfg.V6Site.IsValid() {
		pc, err := listenV6(ctx, cfg.V6Port)
		if err != nil {
			return fmt.Errorf("relay: could not listen on the IPv6 site port %d: %w", cfg.V6Port, err)
		}
		p := ipv6.NewPacketConn(pc)
		if err := p.SetControlMessage(ipv6.FlagDst, true); err != nil {
			_ = pc.Close()
			return fmt.Errorf("relay: could not read destination addresses: %w", err)
		}
		s.mu.Lock()
		s.v6 = p
		s.mu.Unlock()
		go s.readV6(p)
	}
	s.syncV4()
	s.mu.Lock()
	s.healthy = true
	s.mu.Unlock()

	listTick := time.NewTicker(interval)
	sweepTick := time.NewTicker(time.Second)
	defer listTick.Stop()
	defer sweepTick.Stop()
	for {
		select {
		case <-ctx.Done():
			s.closeAll()
			return nil
		case <-listTick.C:
			s.mu.Lock()
			listed, prev := s.listed, s.lastErr
			s.mu.Unlock()
			if err := s.readList(ctx); err != nil {
				if listed {
					s.Logf("relay: kept the last good pair list: %v", err)
				} else if err.Error() != prev {
					s.Logf("relay: still no pair list, forwarding nothing: %v", err)
				}
			} else if !listed {
				s.Logf("relay: pair list read, now forwarding for listed pairs")
			}
			s.syncV4()
		case now := <-sweepTick.C:
			s.Relay.Sweep(now)
		}
	}
}

func (s *Server) readList(ctx context.Context) error {
	b, err := s.Source.ReadList(ctx)
	if err == nil {
		var l *List
		if l, err = ParseList(b); err == nil {
			s.Relay.SetList(time.Now(), l)
		}
	}
	s.mu.Lock()
	if err != nil {
		s.lastErr = err.Error()
	} else {
		s.lastErr = ""
		s.listed = true
	}
	s.mu.Unlock()
	return err
}

// syncV4 opens a socket for each listed pair's port and closes the ones no pair uses any more.
func (s *Server) syncV4() {
	site := s.Relay.cfg.V4Site
	if !site.IsValid() {
		return
	}
	s.Relay.mu.Lock()
	want := map[uint16]bool{}
	for port := range s.Relay.byV4 {
		want[port] = true
	}
	s.Relay.mu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	for port, c := range s.v4 {
		if !want[port] {
			_ = c.Close()
			delete(s.v4, port)
		}
	}
	for port := range want {
		if s.v4[port] != nil {
			continue
		}
		c, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(site.Unmap(), port)))
		if err != nil {
			s.lastErr = fmt.Sprintf("port %d: %v", port, err)
			s.Logf("relay: could not open IPv4 port %d: %v", port, err)
			continue
		}
		s.v4[port] = c
		go s.readV4(c, netip.AddrPortFrom(site.Unmap(), port))
	}
}

func (s *Server) closeAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.healthy = false
	if s.v6 != nil {
		_ = s.v6.Close()
	}
	for port, c := range s.v4 {
		_ = c.Close()
		delete(s.v4, port)
	}
}

// readFault paces the reads after a socket error. One error is ordinary (an ICMP answer to an earlier send)
// and costs a millisecond; an error that lasts doubles the pause up to a second instead of spinning a core.
type readFault struct{ pause time.Duration }

const maxReadPause = time.Second

// wait sleeps out the next pause. It is false once ctx is done.
func (f *readFault) wait(ctx context.Context) bool {
	f.pause = min(max(2*f.pause, time.Millisecond), maxReadPause)
	t := time.NewTimer(f.pause)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func (f *readFault) reset() { f.pause = 0 }

func (s *Server) readV6(p *ipv6.PacketConn) {
	buf := make([]byte, 65536)
	var fault readFault
	port := s.Relay.cfg.V6Port
	for {
		n, cm, from, err := p.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) || !fault.wait(s.ctx) {
				return
			}
			continue
		}
		fault.reset()
		ua, ok := from.(*net.UDPAddr)
		if !ok || cm == nil || cm.Dst == nil {
			continue
		}
		dst, ok := netip.AddrFromSlice(cm.Dst)
		if !ok {
			continue
		}
		s.dispatch(netip.AddrPortFrom(dst.Unmap(), port), ua.AddrPort(), buf[:n])
	}
}

func (s *Server) readV4(c *net.UDPConn, local netip.AddrPort) {
	buf := make([]byte, 65536)
	var fault readFault
	for {
		n, from, err := c.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) || !fault.wait(s.ctx) {
				return
			}
			continue
		}
		fault.reset()
		s.dispatch(local, from, buf[:n])
	}
}

func (s *Server) dispatch(local, remote netip.AddrPort, b []byte) {
	if s.Capture != nil {
		s.Capture(true, local, remote, b)
	}
	for _, p := range s.Relay.Handle(time.Now(), local, remote, b) {
		s.send(p)
	}
}

func (s *Server) send(p Packet) {
	if s.Capture != nil {
		s.Capture(false, p.From, p.To, p.Data)
	}
	to := net.UDPAddrFromAddrPort(p.To)
	if p.From.Addr().Is6() && !p.From.Addr().Is4In6() {
		s.mu.Lock()
		v6 := s.v6
		s.mu.Unlock()
		if v6 != nil {
			_, _ = v6.WriteTo(p.Data, &ipv6.ControlMessage{Src: p.From.Addr().AsSlice()}, to)
		}
		return
	}
	s.mu.Lock()
	c := s.v4[p.From.Port()]
	s.mu.Unlock()
	if c != nil {
		_, _ = c.WriteToUDPAddrPort(p.Data, p.To)
	}
}
