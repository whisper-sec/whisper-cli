// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package enforce

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"time"
)

// register.go is the wire between the CLI and the Whisper network extension on macOS,
// kept platform-independent so both sides of it are tested everywhere. One line of JSON
// per message over a Unix-domain socket the extension listens on. The CLI sends one register;
// the extension answers ok (or refuses, with a reason); after that both sides send a ping every
// HeartbeatEvery and each treats EOF or HeartbeatLost of silence as the other side gone. The
// connection's close is the deregistration: the extension closes the session's flows and kills
// its processes, the CLI kills the agent's session.

// ExtensionSocket is where the Registry of WhisperNetExt listens (Registry.socketPath).
const ExtensionSocket = "/var/run/security.whisper.enforce.sock"

// Heartbeat timing. Lost is three missed beats, so one slow scheduler tick is not a teardown.
const (
	HeartbeatEvery = time.Second
	HeartbeatLost  = 3 * time.Second
)

// Register is the CLI's one request.
type Register struct {
	Op        string   `json:"op"` // "register"
	ASID      int32    `json:"asid"`
	ProxyPort int      `json:"proxy_port"`
	Resolvers []string `json:"resolvers"`
	Addr      string   `json:"addr"` // the /128, for the extension's log line only
}

// Reply is the extension's answer, and also the shape of its pings.
type Reply struct {
	Op     string `json:"op"` // "ok" | "refused" | "ping"
	ASID   int32  `json:"asid,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// NewRegister builds and checks the request. A session id of 0 or below is the audit
// subsystem's "no session" and could match flows the CLI never meant; it is refused here
// rather than sent.
func NewRegister(asid int32, proxyPort int, resolvers []netip.Addr, addr string) (Register, error) {
	if asid <= 0 {
		return Register{}, fmt.Errorf("enforce: audit session id %d is not a session of the agent's own", asid)
	}
	if proxyPort <= 0 || proxyPort > 65535 {
		return Register{}, fmt.Errorf("enforce: proxy port %d is out of range", proxyPort)
	}
	if len(resolvers) == 0 {
		return Register{}, errors.New("enforce: no in-tunnel resolver to steer the agent's DNS to")
	}
	rs := make([]string, len(resolvers))
	for i, r := range resolvers {
		rs[i] = r.String()
	}
	return Register{Op: "register", ASID: asid, ProxyPort: proxyPort, Resolvers: rs, Addr: addr}, nil
}

// Encode is the request as one line.
func (r Register) Encode() []byte {
	b, _ := json.Marshal(r)
	return append(b, '\n')
}

// CheckReply decides whether a reply confirms THIS registration. Only an "ok" naming the same
// session confirms: an ok for another session is a confused peer, and the agent stays suspended.
func CheckReply(line []byte, asid int32) error {
	var r Reply
	if err := json.Unmarshal(line, &r); err != nil {
		return fmt.Errorf("enforce: the extension's reply is unreadable")
	}
	switch r.Op {
	case "ok":
		if r.ASID != asid {
			return fmt.Errorf("enforce: the extension confirmed session %d, not %d", r.ASID, asid)
		}
		return nil
	case "refused":
		if r.Reason == "" {
			r.Reason = "no reason given"
		}
		return fmt.Errorf("enforce: the extension refused the registration: %s", r.Reason)
	}
	return fmt.Errorf("enforce: the extension answered %q, not a confirmation", r.Op)
}
