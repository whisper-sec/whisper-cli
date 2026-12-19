// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package enforce

import (
	"bufio"
	"encoding/json"
	"errors"
	"net"
	"sync"
	"time"
)

// regclient.go is the CLI's end of the socket the Whisper network extension's registry serves.
// It is plain Unix-socket code with nothing macOS-specific in it, so it is tested on every platform
// against a fake extension. Registered returns only after the extension confirmed THIS session;
// from then on the connection is the heartbeat in both directions, and Lost closes the moment
// the extension goes away or stops beating.

// Registration is a confirmed, live registration.
type Registration struct {
	conn     net.Conn
	lost     chan struct{}
	lostOnce sync.Once
	stop     chan struct{}
	stopOnce sync.Once
}

// Registered dials the extension at path, sends reg, and waits up to timeout for the
// confirmation. Any failure returns an error and leaves nothing registered.
func Registered(path string, reg Register, timeout time.Duration) (*Registration, error) {
	conn, err := net.DialTimeout("unix", path, timeout)
	if err != nil {
		return nil, errors.New("enforce: the Whisper network extension is not taking registrations (no listener on " +
			path + "). It opens that socket only while both its DNS proxy and its transparent proxy run: open " +
			"Whisper.app, allow the extension in System Settings, and turn on Use my identity for traffic")
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(reg.Encode()); err != nil {
		conn.Close()
		return nil, errors.New("enforce: the extension closed the socket before the registration was sent")
	}
	rd := bufio.NewReader(conn)
	for {
		line, err := rd.ReadBytes('\n')
		if err != nil {
			conn.Close()
			return nil, errors.New("enforce: the extension did not confirm the registration")
		}
		var r Reply
		if json.Unmarshal(line, &r) == nil && r.Op == "ping" {
			continue
		}
		if err := CheckReply(line, reg.ASID); err != nil {
			conn.Close()
			return nil, err
		}
		break
	}
	_ = conn.SetDeadline(time.Time{})
	r := &Registration{conn: conn, lost: make(chan struct{}), stop: make(chan struct{})}
	go r.beat()
	go r.listen(rd)
	return r, nil
}

// Lost is closed when the extension is gone: EOF, an error, or HeartbeatLost of silence.
func (r *Registration) Lost() <-chan struct{} { return r.lost }

// Close deregisters: the extension closes the session's flows and kills its processes.
func (r *Registration) Close() {
	r.stopOnce.Do(func() { close(r.stop) })
	r.conn.Close()
}

// markLost closes Lost, unless the CLI itself closed the registration: a deliberate
// deregistration is the end of the run, not the extension going away.
func (r *Registration) markLost() {
	select {
	case <-r.stop:
		return
	default:
	}
	r.lostOnce.Do(func() { close(r.lost) })
}

func (r *Registration) beat() {
	t := time.NewTicker(HeartbeatEvery)
	defer t.Stop()
	ping := []byte(`{"op":"ping"}` + "\n")
	for {
		select {
		case <-r.stop:
			return
		case <-t.C:
			_ = r.conn.SetWriteDeadline(time.Now().Add(HeartbeatLost))
			if _, err := r.conn.Write(ping); err != nil {
				r.markLost()
				return
			}
		}
	}
}

func (r *Registration) listen(rd *bufio.Reader) {
	for {
		_ = r.conn.SetReadDeadline(time.Now().Add(HeartbeatLost))
		if _, err := rd.ReadBytes('\n'); err != nil {
			r.markLost()
			return
		}
	}
}
