// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

// Command whisper is the v2 Whisper CLI: a fully scriptable Cobra surface today, and
// a btop/k9s-grade full-screen TUI when run on a
// terminal with no subcommand. Both ride the ONE internal/client package.
//
// Distribution: cross-compiled static binaries (linux/darwin x amd64/arm64),
// published to GitHub Releases and served by cli.whisper.online for
// `curl -fsSL https://cli.whisper.online | sh`.
package main

import (
	"os"

	"github.com/whisper-sec/whisper-cli/internal/cli"
	"github.com/whisper-sec/whisper-cli/internal/enforce"
	"github.com/whisper-sec/whisper-cli/internal/sysexec"
)

func main() {
	// Privileged, no code in this binary resolves a bare tool name from the user's PATH (macOS
	// sudo keeps it, and a dependency may call exec.Command("launchctl")). This replaces PATH with
	// the trusted system directories before anything runs; `whisper run` gets the inherited PATH
	// back for the user's own command.
	sysexec.HardenProcessPath()
	// `whisper run --enforce` re-executes this binary as the agent's init, inside the agent's namespaces, and
	// `whisper contain` as its probes (whether the kernel tells a cgroup's programs about its sockets, and whether it
	// lets a process place a device in a namespace it holds no capability over). None is a command anyone types, so
	// each is dispatched before the command tree.
	if run := enforce.ReexecEntry(os.Args); run != nil {
		run()
	}
	// A macOS enforced run killed without its teardown leaves its ICMP anchor and pf reference
	// behind; the next whisper run as root cleans up after it. It reads one directory and calls
	// pfctl only for a dead run's record, and does nothing elsewhere or for an ordinary user.
	enforce.SweepICMPBlocks(false)
	os.Exit(cli.Execute())
}
