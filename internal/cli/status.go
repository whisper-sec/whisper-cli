// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/whisper-sec/whisper-cli/internal/client"
	"github.com/whisper-sec/whisper-cli/internal/instcfg"
)

// status.go gives the chosen identity visibility: `whisper use <agent>` pins the
// agent the rest of the CLI binds to, and `whisper status` shows - in plain language - the
// key state, the selected agent, and the connection state. The selected identity stops
// being an invisible file only the installer ever wrote.

// --- use <agent> -----------------------------------------------------------------

func newUseCmd() *cobra.Command {
	var agentFile string
	cmd := &cobra.Command{
		Use:   "use <agent|address>",
		Short: "Choose the agent the rest of whisper binds to (saved to ~/.config/whisper/agent)",
		Long: "Pin the agent (by name or /128) that `whisper`, `connect`, and `status` use by\n" +
			"default - written to ~/.config/whisper/agent (mode 600).",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var sel string
			if len(args) == 1 {
				sel = strings.TrimSpace(args[0])
			}
			if sel == "" {
				return usageErr("use needs an <agent|address> (the name or /128 of one of your agents)")
			}
			// A /128 is already the canonical form - save it directly. A friendly NAME/id
			// must be resolved to its /128 (Postel: accept a name, store the address) so
			// `connect`/`ip`/`status` bind correctly; without this, `whisper use <name>`
			// saved the name and a later `whisper connect` failed with "no egress". We only
			// reach the control plane for a name, and only when a key is present (so `use`
			// before login still works as a best-effort raw save).
			if !looksLikeV6(sel) {
				if c, cerr := resolveClient(true, false); cerr == nil && c != nil && !c.Credential().IsZero() {
					addr, rerr := resolveAddress(c, sel)
					if rerr != nil {
						return rerr // clear "agent not found", not a confusing later error
					}
					sel = addr
				}
			}
			if err := client.SaveAgent(agentFile, sel); err != nil {
				return fmt.Errorf("could not save the chosen agent: %w", err)
			}
			if g.quiet {
				fmt.Fprintln(os.Stdout, sel)
				return nil
			}
			fmt.Fprintf(os.Stderr, "whisper: using %s\n", sel)
			return nil
		},
	}
	cmd.Flags().StringVar(&agentFile, "agent-file", "", "override the agent file (default ~/.config/whisper/agent)")
	return cmd
}

// --- status ----------------------------------------------------------------------

func newStatusCmd() *cobra.Command {
	var agentFile string
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show your key state, the selected agent, and the connection state",
		Long: "A calm one-glance summary: whether a key is in effect (and from where), which\n" +
			"agent is selected, and the connection state. The key value is NEVER printed.\n\n" +
			"With --json each live session also carries tunnel_key_sha256_16, a short fingerprint of\n" +
			"the public key of its WireGuard tunnel (null without a tunnel). A client makes a new key\n" +
			"each time it starts, so the fingerprint changes then, and a renewal keeps it. To match it\n" +
			"where the tunnel ends: printf %s {public-key} | sha256sum | cut -c1-16",
		Args: cobraNoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cred, _ := client.ResolveCredential(client.KeyLadderOptions{
				FlagKey:       g.key,
				FlagBearer:    g.bearer,
				KeyFile:       g.keyFile,
				AllowEnv:      true,
				AllowFile:     true,
				AllowKeychain: true,
			})
			selected := client.ReadAgentFile(agentFile)

			// The REAL connection state: every held-open egress (an interactive
			// `whisper connect`, the guided hold, the `--ensure` daemon) registers itself
			// in the local session registry after its verify passes; a record whose proxy
			// no longer answers is a crashed holder. Probe each record so status reports
			// what is genuinely serving right now - never a hardcoded guess.
			live := liveStatusSessions()
			conn := connectionWord(live)

			var sensorRow string
			st := statusView{
				KeyPresent: !cred.IsZero(),
				KeySource:  string(cred.Source),
				Selected:   selected,
				Connection: conn,
				Sessions:   live,
			}
			// An optional host-status row, filled in only by a build that
			// installs a reporter. A build with none stays silent rather than
			// reporting on something it could not have installed, or naming a
			// remedy it does not carry.
			if hostSensorStatus != nil {
				st.Sensor, sensorRow = hostSensorStatus()
			}
			inst := instcfg.Current()
			if !inst.IsPublic() || inst.Warning != "" {
				st.Installation = &inst
			}
			if !inst.IsPublic() {
				st.Backend = inst.Backend()
			}

			if g.jsonOut {
				emitJSONValue(st)
				return nil
			}
			keyCell := "not set - " + client.NoKeyHint()
			if st.KeyPresent {
				keyCell = "set (" + st.KeySource + ")"
			}
			rows := [][]string{
				{"key", keyCell},
				{"agent", orVal(selected, "none - run: whisper use {agent}")},
			}
			rows = append(rows, installationRows(inst)...)
			if len(live) == 0 {
				rows = append(rows, []string{"connection", "not connected - run: whisper connect"})
			}
			for _, s := range live {
				rows = append(rows, []string{"connection", connectionCell(s)})
				if s.PIDFileRefused != "" {
					rows = append(rows, []string{"pidfile", s.PIDFileRefused})
				}
			}
			if hostSensorStatus != nil {
				rows = append(rows, []string{"sensor", sensorRow})
			}
			printTable([]string{"SETTING", "VALUE"}, rows)
			return nil
		},
	}
	cmd.Flags().StringVar(&agentFile, "agent-file", "", "override the agent file (default ~/.config/whisper/agent)")
	return cmd
}

// statusView is the JSON shape `whisper status --json` emits (no key value, ever).
type statusView struct {
	KeyPresent bool            `json:"key_present"`
	KeySource  string          `json:"key_source"`
	Selected   string          `json:"selected_agent"`
	Connection string          `json:"connection"`
	Sessions   []statusSession `json:"sessions,omitempty"`
	// Sensor is an optional host-status value. Where a build reports one it is never
	// omitted, because a reader forced to infer a state from a missing field is
	// exactly the absence-read-as-zero mistake this field exists to prevent. A build
	// that installs no reporter has nothing to report, so the field is then absent
	// rather than zero. hostSensorStatus is the seam.
	Sensor any `json:"sensor,omitempty"`
	// Installation is the installation this client belongs to (instcfg), present when it
	// is not the public one, or when a configured document was refused and the public one
	// is in effect instead. A public client's output is exactly what it always was.
	Installation *instcfg.Installation `json:"installation,omitempty"`
	// Backend is the host this client reports to first, set with Installation.
	Backend string `json:"backend,omitempty"`
}

// installationRows are the status lines for the installation in effect: none for the
// public installation, the backend and where it came from for any other, and the reason
// when a configured document was refused.
func installationRows(inst instcfg.Installation) [][]string {
	var rows [][]string
	if !inst.IsPublic() {
		rows = append(rows, []string{"backend", inst.Backend() + " (installation " + inst.Name + ", " + inst.Source + ")"})
	}
	if inst.Warning != "" {
		rows = append(rows, []string{"installation", inst.Warning})
	}
	return rows
}

// hostSensorStatus is an optional host-status reporter for `whisper status`: the value
// marshalled under "sensor", and the cell the human table prints beside it. Nil unless
// a build installs one. Declared beside its only two call sites, so the seam is visible
// from the code that needs it.
var hostSensorStatus func() (value any, cell string)

// statusSession is one live, locally-held egress session as status reports it - the
// bearer/key-free local endpoint, the verified /128, and the tier. No secret, ever
// (the registry records none to begin with).
type statusSession struct {
	Endpoint string `json:"endpoint"`
	Address  string `json:"address"`
	Tier     string `json:"tier"`
	Port     int    `json:"port"`
	// NAT64Prefix / NAT64Source are the tunnel's own answer, empty when the record does
	// not carry one. `whale ip -4` prefers them over anything it could compute for itself.
	NAT64Prefix string `json:"nat64_prefix,omitempty"`
	NAT64Source string `json:"nat64_source,omitempty"`
	// Tunnel / TunnelSince are the holder's own reading of a Tier 1 tunnel (up, handshaking,
	// down, refused), empty for an egress tier and for a record that carries none.
	Tunnel      string    `json:"tunnel,omitempty"`
	TunnelSince time.Time `json:"tunnel_since,omitempty"`
	// TunnelKey is the short fingerprint of the tunnel's public key, as the holder recorded it, and
	// always present: null for a session without a tunnel and for a holder too old to record one,
	// so a reader never infers a state from a missing field. Not in the human table.
	TunnelKey *string `json:"tunnel_key_sha256_16"`
	// TunnelReason is why a fresh session was refused; ReconnectingAt is when a holder that
	// serves nothing right now tries again.
	TunnelReason   string    `json:"tunnel_reason,omitempty"`
	ReconnectingAt time.Time `json:"reconnecting_at,omitempty"`
	// Serving is false for a holder between sessions: alive, but nothing answers its port.
	Serving bool `json:"-"`
	// Service marks the installed service's own session.
	Service bool `json:"-"`
	// Accept / AcceptScope are the ports this session opened on its /128 and who they admit,
	// read from the holder's record so any shell sees them.
	Accept      []acceptRecord `json:"accept,omitempty"`
	AcceptScope string         `json:"accept_scope,omitempty"`
	AcceptFrom  []string       `json:"accept_from,omitempty"`
	// PIDFileRefused is why the holder wrote no pidfile, in its own line, "" when it wrote one.
	PIDFileRefused string `json:"pidfile_refused,omitempty"`
}

// tunnelKeyShape is a fingerprint as wgtun.KeyFingerprint makes one.
var tunnelKeyShape = regexp.MustCompile(`^[0-9a-f]{16}$`)

// recordedTunnelKey is the fingerprint a record carries, or nil. A value of any other shape was not
// written by this client, and is not repeated.
func recordedTunnelKey(rec sessionRecord) *string {
	if !tunnelKeyShape.MatchString(rec.TunnelKey) {
		return nil
	}
	return &rec.TunnelKey
}

// sessionUp reports whether a live session is carrying traffic as far as anyone can tell. A
// session with no tunnel state (an egress tier, or a holder too old to publish one) keeps the
// answer status always gave it: its proxy answers, so it is connected.
func sessionUp(s statusSession) bool { return s.Tunnel == "" || s.Tunnel == tunnelUp }

// connectionWord is the one-word connection state: connected when any session is up, else the
// most hopeful state among the sessions there are (a tunnel still retrying by itself, then one a
// fresh session has not revived, then one the Whisper side refused), else not connected.
func connectionWord(live []statusSession) string {
	if len(live) == 0 {
		return "not connected"
	}
	rank := map[string]int{tunnelHandshaking: 3, tunnelDown: 2, tunnelRefused: 1}
	word, best := tunnelDown, 0
	for _, s := range live {
		if sessionUp(s) {
			return "connected"
		}
		if r := rank[s.Tunnel]; r > best {
			word, best = s.Tunnel, r
		}
	}
	return word
}

// connectionCell is the human row for one live session.
func connectionCell(s statusSession) string {
	where := fmt.Sprintf("%s via %s (%s)", s.Address, s.Endpoint, orVal(s.Tier, "socks5"))
	if sessionUp(s) {
		return "connected - " + where
	}
	return s.Tunnel + " - " + where + ": " + tunnelExplain(s)
}

// tunnelExplain says what a tunnel that is not up is doing, for how long, and what comes next.
func tunnelExplain(s statusSession) string {
	how := ""
	if !s.TunnelSince.IsZero() {
		how = " for " + roughDuration(time.Since(s.TunnelSince))
	}
	switch s.Tunnel {
	case tunnelRefused:
		why := orVal(s.TunnelReason, "no reason given")
		next := "asks again later"
		if d := time.Until(s.ReconnectingAt); !s.ReconnectingAt.IsZero() && d > 0 {
			next = "asks again in " + roughDuration(d)
		}
		return "the Whisper side refused a fresh session (" + why + "); this session " + next +
			". Fix that, or restart it: stop it and run `whisper connect`, or restart the service"
	case tunnelDown:
		next := "still retrying"
		if !s.ReconnectingAt.IsZero() {
			if d := time.Until(s.ReconnectingAt); d > 0 {
				next = "next try in " + roughDuration(d)
			} else {
				next = "trying again now"
			}
		}
		if !s.Serving {
			return "no tunnel" + how + ", and nothing is serving the port meanwhile; " + next
		}
		return "no handshake" + how + ", and a fresh session did not bring it back; " + next
	}
	return "no handshake" + how + "; the tunnel is retrying, and starts a fresh session if that does not help"
}

// tunnelStatusLine is the extra line `whisper service status` prints under a running service
// whose tunnel is not up, or "" when there is nothing to add.
func tunnelStatusLine(s statusSession) string {
	if sessionUp(s) {
		return ""
	}
	return "  tunnel:  " + s.Tunnel + " - " + tunnelExplain(s)
}

// roughDuration renders an age the way a person reads one: 40s, 7m, 2h5m.
func roughDuration(d time.Duration) string {
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d/time.Second))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d/time.Minute))
	default:
		return fmt.Sprintf("%dh%dm", int(d/time.Hour), int(d%time.Hour/time.Minute))
	}
}

// liveStatusSessions reads the session registry and keeps only the records whose
// local proxy still answers a real SOCKS5 handshake (probeWhisperProxy). A record whose
// probe fails is a crashed/stopped holder: it is swept lazily (the same hygiene
// findLiveSession applies) so a stale record never haunts the next status. Fail-open:
// no registry at all is simply "not connected", never an error.
func liveStatusSessions() []statusSession {
	var out []statusSession
	for _, rec := range readSessionRecords() {
		// A holder between sessions is alive and retrying, or was refused: it serves nothing,
		// and it is still the truth about this address, so it is reported rather than swept.
		if !probeWhisperProxy(rec.Port) && !heldWithoutProxy(rec) {
			removeSessionRecordAt(rec.path)
			continue
		}
		out = append(out, statusSession{
			Endpoint:       rec.Endpoint,
			Address:        rec.Addr,
			Tier:           rec.Tier,
			Port:           rec.Port,
			NAT64Prefix:    rec.NAT64Prefix,
			NAT64Source:    rec.NAT64Source,
			Tunnel:         rec.TunnelState,
			TunnelSince:    rec.TunnelSince,
			TunnelKey:      recordedTunnelKey(rec),
			TunnelReason:   rec.TunnelReason,
			ReconnectingAt: rec.ReconnectingAt,
			Serving:        !rec.NoProxy,
			Service:        rec.Service,
			Accept:         rec.Accept,
			AcceptScope:    rec.AcceptScope,
			AcceptFrom:     rec.AcceptFrom,
			PIDFileRefused: rec.PIDFileRefused,
		})
	}
	return out
}
