// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package enforce

import "strings"

// escapes.go is the list of ways out of an enforced run on macOS, each with how this build handles
// it. A process under enforce reaches the network only through its tunnel, and every way around
// that is either closed or stated: the run prints the open rows on start, and the escape suite
// (`open`, AppleScript to a running app, `launchctl submit`, a sync folder, the clipboard) tests
// each row on a real Mac.
//
// The match is the audit session, so a row is closed only when the traffic
// leaves from a process in that session, or never leaves at all. Following the session's
// descendants by exec-time parent and responsible process closes more rows; an Endpoint Security
// client closes the AppleEvent row.

// EscapeHandling is what this build does about one way out.
type EscapeHandling string

const (
	// EscapeCarried: the traffic leaves from the agent's /128 through its tunnel.
	EscapeCarried EscapeHandling = "carried"
	// EscapeRefused: the traffic does not leave at all.
	EscapeRefused EscapeHandling = "refused"
	// EscapeUnverified: built to be handled as How says, not yet measured on a real Mac against this
	// build. Every row the network extension decides stays here until that read is taken.
	EscapeUnverified EscapeHandling = "unverified"
	// EscapeGap: the traffic can leave outside the /128, and the run says so.
	EscapeGap EscapeHandling = "gap"
)

// Escape is one way out and how it is handled.
type Escape struct {
	Name     string // short, as the run's gap line prints it
	Channel  string // what the agent does
	Handling EscapeHandling
	How      string // one sentence: what happens, and why
}

// DarwinEscapes is the table, in the order the coverage page shows it.
var DarwinEscapes = []Escape{
	{"direct TCP", "connect(2) to any address, ignoring the proxy variables", EscapeUnverified,
		"the transparent proxy is built to claim every TCP flow whose audit token names the session and relay it into the run's proxy, which leaves from the /128"},
	{"DNS", "getaddrinfo through mDNSResponder, or a query sent to port 53 itself", EscapeUnverified,
		"the DNS proxy is built to read the asking process's token and send the session's lookups to the tunnel's resolvers through the proxy, every other lookup untouched"},
	{"other UDP", "QUIC, NTP, a UDP socket of its own", EscapeUnverified,
		"the run's proxy carries no UDP, so the extension is built to close the session's other UDP flows; QUIC then falls back to TCP"},
	{"ICMP", "ping, an unprivileged SOCK_DGRAM echo", EscapeRefused,
		"a transparent proxy never sees ICMP, so a pf anchor refuses echo requests host-wide for the run, nothing else; claimed only when, before the command starts, pf reads the anchor back and its main ruleset reaches it (a ruleset another tool reloads during the run can drop it)"},
	{"loopback", "a connection to 127.0.0.1 or ::1", EscapeGap,
		"loopback goes direct (it includes the run's own proxy); a forwarding proxy someone else runs on this Mac is reached that way and leaves as that proxy"},
	{"open", "open(1) or LaunchServices starting an app", EscapeUnverified,
		"designed on the premise that the launched app keeps the session; launchd may start it outside the session instead, and a run on a real Mac decides which"},
	{"AppleScript", "an AppleEvent to an app that is already running", EscapeGap,
		"the app's traffic leaves as that app, outside the session; eslogger has no AppleEvent event, so this waits for Endpoint Security"},
	{"launchctl submit", "a launchd job or login item submitted from the session", EscapeGap,
		"launchd runs the job outside the session, so its traffic leaves as the job"},
	{"sync folder", "a write into iCloud Drive, Dropbox or another synced folder", EscapeGap,
		"the sync client uploads the file as itself, outside the session"},
	{"clipboard", "a copy that another app pastes and sends", EscapeGap,
		"what another app sends leaves as that app; the session never opens a flow"},
	{"CLI killed", "the CLI is killed with SIGKILL, or ends on a fatal runtime error", EscapeUnverified,
		"the extension is built to kill the session when the CLI's heartbeat stops; the run's ICMP anchor and pf reference stay until the next enforced run or the next whisper as root sweeps them"},
	{"system services", "work handed to a system daemon (background URLSession, a helper over XPC)", EscapeUnverified,
		"the daemon opens the flow; whether its token names the session it acts for is measured in the escape suite"},
}

// icmpUnreached is the ICMP row of a run whose pf main ruleset does not reach the run's anchor: the
// block is not in force, so ping leaves from the host's own address, and the row says what pf showed
// (PFReach) and, only where there is one, the remedy.
func icmpUnreached(why PFReach) Escape {
	how := why.String() + ", so the run loads no ICMP block and an echo leaves from this host's own address"
	if a := why.Advice(); a != "" {
		how += "; " + a
	}
	return Escape{"ICMP", "ping, an unprivileged SOCK_DGRAM echo", EscapeGap, how}
}

// DarwinEscapesFor is the table as one run stands: the ICMP row says refused only when the run's
// block is in force (LoadICMPBlock succeeded, PFReached), and is a gap that names the cause otherwise.
func DarwinEscapesFor(icmp PFReach) []Escape {
	out := append([]Escape(nil), DarwinEscapes...)
	if icmp != PFReached {
		for i := range out {
			if out[i].Name == "ICMP" {
				out[i] = icmpUnreached(icmp)
			}
		}
	}
	return out
}

// DarwinEscapeNote is the one line an enforced run prints on start: the rows that can leave outside
// the /128 or are not measured yet, by name, as that run stands (DarwinEscapesFor).
func DarwinEscapeNote(icmp PFReach) string {
	var gaps, unverified []string
	for _, e := range DarwinEscapesFor(icmp) {
		switch e.Handling {
		case EscapeGap:
			gaps = append(gaps, e.Name)
		case EscapeUnverified:
			unverified = append(unverified, e.Name)
		}
	}
	return "not carried on macOS yet (they leave as another process): " + strings.Join(gaps, ", ") +
		"; built but not yet measured on a real Mac: " + strings.Join(unverified, ", ")
}
