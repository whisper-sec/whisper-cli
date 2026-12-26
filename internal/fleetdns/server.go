// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package fleetdns

import (
	"errors"
	"net"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// Server is the member's local listener for fleet names: UDP and TCP on one loopback address,
// answering only questions under a fleet domain and REFUSING everything else. It never
// forwards: a fleet name must not leave the host, and an unrelated name was never routed here.
type Server struct {
	names *Store
	udp   *dns.Server
	tcp   *dns.Server
	addr  string
	once  sync.Once
	done  chan struct{} // closed when either transport has stopped answering
}

// Handler is the dns.Handler both listeners share. Exported so a test, or a host that already
// runs a DNS server, can serve the same answers without a socket.
func Handler(names *Store) dns.Handler {
	return dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		resp := Answer(req, names.Load())
		if resp == nil {
			resp = new(dns.Msg)
			resp.SetRcode(req, dns.RcodeRefused)
			resp.RecursionAvailable = false
		}
		_ = w.WriteMsg(resp)
	})
}

// bindTries bounds how often bindBoth asks the system for another port.
const bindTries = 10

// bindBoth binds one port on UDP and TCP. When addr leaves the port to the system (port 0), the port it
// picks is free on UDP only, and another socket may hold that number on TCP, so it asks for another one. A
// port the caller named is tried once: its holder is what the caller has to hear about. listenTCP is
// net.Listen, or a test's stand-in for a port that is taken.
func bindBoth(addr string, listenTCP func(network, address string) (net.Listener, error)) (net.PacketConn, net.Listener, error) {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, nil, err
	}
	tries := 1
	if port == "0" || port == "" {
		tries = bindTries
	}
	for ; ; tries-- {
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			return nil, nil, err
		}
		ln, err := listenTCP("tcp", pc.LocalAddr().String())
		if err == nil {
			return pc, ln, nil
		}
		_ = pc.Close()
		if tries <= 1 {
			return nil, nil, err
		}
	}
}

// Listen binds addr ("127.0.0.1:53153", say) on UDP and TCP and serves names. It returns once
// both sockets are bound, so a caller that installs an OS route afterwards never routes to a
// port nobody holds. addr must be a loopback address: this listener is for this host only.
func Listen(addr string, names *Store) (*Server, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return nil, errors.New("the fleet name listener binds a loopback address only")
	}
	pc, ln, err := bindBoth(addr, net.Listen)
	if err != nil {
		return nil, err
	}
	h := Handler(names)
	s := &Server{
		names: names,
		udp:   &dns.Server{PacketConn: pc, Handler: h, ReadTimeout: 2 * time.Second, WriteTimeout: 2 * time.Second},
		tcp:   &dns.Server{Listener: ln, Handler: h, ReadTimeout: 2 * time.Second, WriteTimeout: 2 * time.Second},
		addr:  pc.LocalAddr().String(),
		done:  make(chan struct{}),
	}
	// Wait until both servers run, so a Close that follows at once always has something to stop.
	var started sync.WaitGroup
	started.Add(2)
	s.udp.NotifyStartedFunc = started.Done
	s.tcp.NotifyStartedFunc = started.Done
	var stopped sync.Once
	for _, srv := range []*dns.Server{s.udp, s.tcp} {
		go func() {
			_ = srv.ActivateAndServe()
			stopped.Do(func() { close(s.done) })
		}()
	}
	started.Wait()
	return s, nil
}

// Addr is the bound address, ip:port.
func (s *Server) Addr() string { return s.addr }

// Done is closed once the listener no longer answers on both transports, whether Close ended it or
// it failed. A route must not outlive it.
func (s *Server) Done() <-chan struct{} { return s.done }

// Close stops both listeners. Safe to call more than once.
func (s *Server) Close() {
	s.once.Do(func() {
		_ = s.udp.Shutdown()
		_ = s.tcp.Shutdown()
	})
}
