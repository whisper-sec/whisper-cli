// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

// Package sysexec runs the operating-system tools whisper shells out to (systemctl, launchctl,
// networksetup, sshd, journalctl, curl, sh and the rest).
//
// # Why this is a package and not exec.Command
//
// exec.Command("systemctl", ...) finds systemctl on the PATH the process inherited. For an
// ordinary user that is the right thing: whatever it finds, it runs with the user's own reach.
// For a privileged process it is not. sudo on macOS keeps the invoking user's PATH unless
// secure_path is set, and Homebrew puts /opt/homebrew/bin (a directory the user owns) at the
// front of it, so a privileged process does not look tools up there. A Linux service granted
// ambient capabilities hands them to every binary it execs, so the same rule applies to it.
//
// So when the process is privileged (Privileged), a tool named without a slash is looked up in a
// fixed list of system directories (TrustedPath) and never on the inherited PATH. Whatever is
// found, and every directory above it up to "/", must be owned by root and writable by nobody
// else, or the command refuses to start; the binary that runs is that verified file, by its real
// path, so nothing on the way can be swapped between the check and the exec. The child gets a
// minimal environment whose PATH is the trusted one, so a shell script run this way resolves its
// own commands from the same directories.
//
// An ordinary process is not changed at all: Command is exec.Command, inherited PATH and
// environment included.
//
// Every exec of a tool by a name, or by a path computed at run time, goes through here, and a
// static check over the source fails the build on one that does not.
package sysexec

import (
	"context"
	"os/exec"
)

// Command is exec.Command for a system tool. Privileged, the tool is resolved from TrustedPath
// and verified as described in the package comment; when that fails the returned command's Err
// is set, so Start, Run, Output and CombinedOutput return the reason without running anything.
func Command(name string, arg ...string) *exec.Cmd {
	return build(nil, name, arg)
}

// CommandContext is exec.CommandContext for a system tool, resolved as Command resolves it.
func CommandContext(ctx context.Context, name string, arg ...string) *exec.Cmd {
	if ctx == nil {
		panic("sysexec: nil Context")
	}
	return build(ctx, name, arg)
}

// LookPath is exec.LookPath for a system tool. Privileged, it answers only from TrustedPath (or
// the absolute path given) and only for a file that passes the ownership check; the path it
// returns is the one found, which Command will verify again when it runs it.
func LookPath(name string) (string, error) {
	if !privileged() {
		return exec.LookPath(name)
	}
	found, _, err := resolveTrusted(name)
	return found, err
}

func build(ctx context.Context, name string, arg []string) *exec.Cmd {
	if !privileged() {
		if ctx == nil {
			return exec.Command(name, arg...)
		}
		return exec.CommandContext(ctx, name, arg...)
	}
	_, real, err := resolveTrusted(name)
	target := real
	if err != nil {
		// An absolute placeholder, so exec does no PATH lookup of its own; Err refuses the start.
		target = "/"
	}
	var cmd *exec.Cmd
	if ctx == nil {
		cmd = exec.Command(target, arg...)
	} else {
		cmd = exec.CommandContext(ctx, target, arg...)
	}
	// argv[0] stays the name the caller used: a multi-call binary (busybox's sh) dispatches on
	// it, and a tool's own messages name it.
	cmd.Args[0] = name
	if err != nil {
		cmd.Path = name
		cmd.Err = err
		return cmd
	}
	cmd.Env = minimalEnv()
	return cmd
}

// minimalEnv is the environment a privileged child gets: the trusted PATH and nothing the
// invoking user chose. HOME in particular is left out, so a tool that reads a per-user config
// (curl's .curlrc, a shell's rc file) cannot be pointed at the invoking user's.
func minimalEnv() []string {
	return []string{"PATH=" + TrustedPath()}
}
