// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build darwin

package enforce

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// spawn_darwin.go starts the agent in an audit session of its own, held before it can run a
// single instruction of its own until the extension has confirmed that session.
// The CLI is CGO_ENABLED=0, so instead of posix_spawn with
// POSIX_SPAWN_START_SUSPENDED it starts itself as a helper (InitArg): the helper, still root,
// takes a fresh audit session, reports the id, drops to the agent's account, and then blocks on
// a pipe. The CLI writes "go" only after the confirmation, and the helper execs the agent in
// place, so the agent is the helper's pid and its session. If the CLI dies first the pipe reads
// EOF and the helper exits without running anything.
//
// A new session (POSIX_SPAWN_SETSID) would be the obvious choice. The helper takes a new process
// GROUP instead and, on a terminal, is handed the foreground: a new session would take the
// controlling terminal away, and an interactive agent (claude) needs it. The group is not what
// keeps the agent in; the audit session is, and it is what the kill and the extension both key on.

// AgentSpec is what the helper runs.
type AgentSpec struct {
	Path   string   `json:"path"`
	Args   []string `json:"args"`
	Env    []string `json:"env"`
	Dir    string   `json:"dir"`
	UID    uint32   `json:"uid"`
	GID    uint32   `json:"gid"`
	Groups []uint32 `json:"groups"`
}

// Agent is a held agent: its pid and audit session, not yet running.
type Agent struct {
	cmd        *exec.Cmd
	ASID       int32
	goPipe     *os.File
	foreground bool
}

// StartHeld starts the helper and returns once it is in its fresh session and waiting.
func StartHeld(spec AgentSpec) (*Agent, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("enforce: locating the CLI binary: %w", err)
	}
	specR, specW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	statR, statW, err := os.Pipe()
	if err != nil {
		specR.Close()
		specW.Close()
		return nil, err
	}
	cmd := exec.Command(self, InitArg)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.ExtraFiles = []*os.File{specR, statW} // fd 3, fd 4
	cmd.Env = []string{}
	attr := &syscall.SysProcAttr{Setpgid: true}
	fg := isTerminal(0)
	if fg {
		attr.Foreground = true
		attr.Ctty = 0
	}
	cmd.SysProcAttr = attr
	if err := cmd.Start(); err != nil {
		specR.Close()
		specW.Close()
		statR.Close()
		statW.Close()
		return nil, fmt.Errorf("enforce: starting the agent's helper: %w", err)
	}
	specR.Close()
	statW.Close()
	a := &Agent{cmd: cmd, goPipe: specW, foreground: fg}
	b, _ := json.Marshal(spec)
	if _, err := specW.Write(append(b, '\n')); err != nil {
		a.Abort()
		return nil, errors.New("enforce: the agent's helper exited before it was told what to run")
	}
	_ = statR.SetReadDeadline(time.Now().Add(10 * time.Second))
	line, rerr := bufio.NewReader(statR).ReadString('\n')
	statR.Close()
	line = strings.TrimSpace(line)
	if v, ok := strings.CutPrefix(line, "asid "); ok && rerr == nil {
		n, perr := strconv.ParseInt(v, 10, 32)
		if perr == nil && n > 0 {
			a.ASID = int32(n)
			return a, nil
		}
	}
	a.Abort()
	if msg, ok := strings.CutPrefix(line, "err "); ok {
		return nil, errors.New(msg)
	}
	return nil, errors.New("enforce: the agent's helper did not report its audit session")
}

// Pid is the agent's pid (the helper's, which becomes the agent at exec).
func (a *Agent) Pid() int { return a.cmd.Process.Pid }

// Release lets the held agent run.
func (a *Agent) Release() error {
	_, err := a.goPipe.Write([]byte("go\n"))
	a.goPipe.Close()
	return err
}

// Abort kills everything in the agent's session, the held helper included.
func (a *Agent) Abort() {
	a.goPipe.Close()
	if a.ASID > 0 {
		KillSession(a.ASID)
	}
	_ = a.cmd.Process.Kill()
	_, _ = a.cmd.Process.Wait()
	a.reclaimTerminal()
}

// Signal passes a signal to the agent's process group.
func (a *Agent) Signal(s syscall.Signal) { _ = syscall.Kill(-a.cmd.Process.Pid, s) }

// Wait waits for the agent and returns its exit code (128+signal when killed).
func (a *Agent) Wait() int {
	err := a.cmd.Wait()
	a.reclaimTerminal()
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return 128 + int(ws.Signal())
		}
		return ee.ExitCode()
	}
	return 125
}

// reclaimTerminal gives the foreground back to the CLI's own group after the agent had it.
func (a *Agent) reclaimTerminal() {
	if !a.foreground {
		return
	}
	a.foreground = false
	signal := syscall.SIGTTOU
	old := ignoreSignal(signal)
	_ = unix.IoctlSetPointerInt(0, unix.TIOCSPGRP, syscall.Getpgrp())
	restoreSignal(signal, old)
}

func isTerminal(fd int) bool {
	_, err := unix.IoctlGetTermios(fd, unix.TIOCGETA)
	return err == nil
}

// RunInit is the helper (see the file comment). It never returns.
func RunInit() {
	status := os.NewFile(4, "status")
	fail := func(format string, args ...any) {
		if status != nil {
			fmt.Fprintf(status, "err "+format+"\n", args...)
		} else {
			fmt.Fprintf(os.Stderr, "whisper: enforce: "+format+"\n", args...)
		}
		os.Exit(125)
	}
	specIn := os.NewFile(3, "spec")
	if specIn == nil || status == nil {
		status = nil
		fail("this is an internal entry point of `whisper run --enforce`")
	}
	rd := bufio.NewReader(specIn)
	line, err := rd.ReadBytes('\n')
	if err != nil {
		fail("enforce: no agent was named")
	}
	var spec AgentSpec
	if json.Unmarshal(line, &spec) != nil || !filepath.IsAbs(spec.Path) || spec.UID == 0 {
		fail("enforce: the agent's spec is unreadable, names no absolute path, or names root")
	}
	asid, err := newAuditSession()
	if err != nil {
		fail("%v", err)
	}
	gs := make([]int, len(spec.Groups))
	for i, g := range spec.Groups {
		gs[i] = int(g)
	}
	if err := syscall.Setgroups(gs); err != nil {
		fail("enforce: setting the agent's groups: %v", err)
	}
	if err := syscall.Setgid(int(spec.GID)); err != nil {
		fail("enforce: setting the agent's group: %v", err)
	}
	if err := syscall.Setuid(int(spec.UID)); err != nil {
		fail("enforce: setting the agent's account: %v", err)
	}
	if syscall.Setuid(0) == nil {
		fail("enforce: the agent could take root back; refusing to run it")
	}
	fmt.Fprintf(status, "asid %d\n", asid)
	status.Close()
	goLine, err := rd.ReadString('\n')
	if err != nil || strings.TrimSpace(goLine) != "go" {
		os.Exit(125) // the CLI is gone, or did not confirm: nothing runs
	}
	specIn.Close()
	if spec.Dir != "" {
		_ = os.Chdir(spec.Dir)
	}
	err = syscall.Exec(spec.Path, spec.Args, withASID(spec.Env, asid))
	fmt.Fprintf(os.Stderr, "whisper: enforce: could not run %s: %v\n", spec.Path, err)
	os.Exit(127)
}

// InitArg is the argv[1] that selects the helper in the CLI's main.
const InitArg = "__whisper-enforce-init"
