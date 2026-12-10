// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package sysexec

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

// userpath.go closes the inherited PATH for the whole process, not only for the calls that go
// through this package. A dependency that runs a tool by a bare name with exec.Command
// (kardianos/service runs launchctl and systemctl that way) resolves it from the process's own
// PATH, and macOS sudo keeps the user's, which can put /opt/homebrew/bin first. HardenProcessPath,
// called first thing in main, replaces
// PATH with TrustedPath when the process is privileged, so no code in the binary can reach the
// user's directories by a bare name. The one verb whose job is the user's own command
// (`whisper run`) gets the PATH it started with through UserEnviron and LookUserPath.

var inherited struct {
	sync.Mutex
	captured bool
	value    string
	set      bool
}

// HardenProcessPath records the PATH this process started with and, when it is privileged on
// unix, replaces it with TrustedPath. An ordinary process keeps its PATH untouched. Call it once,
// before any command runs; a second call keeps the first recording.
func HardenProcessPath() {
	inherited.Lock()
	defer inherited.Unlock()
	if !inherited.captured {
		inherited.value, inherited.set = os.LookupEnv("PATH")
		inherited.captured = true
	}
	if runtime.GOOS == "windows" || !privileged() {
		return
	}
	_ = os.Setenv("PATH", TrustedPath())
}

// InheritedPath is the PATH this process started with, before HardenProcessPath, and whether
// it was set at all. Before HardenProcessPath runs it is the current PATH.
func InheritedPath() (string, bool) {
	inherited.Lock()
	defer inherited.Unlock()
	if !inherited.captured {
		return os.LookupEnv("PATH")
	}
	return inherited.value, inherited.set
}

// UserEnviron is os.Environ with PATH put back to what this process inherited: the environment
// for the user's own command under `whisper run`, which must find the tools the user's shell
// would. Nothing else may use it.
func UserEnviron() []string {
	env := os.Environ()
	v, set := InheritedPath()
	out := env[:0:0]
	for _, kv := range env {
		if !envIsPath(kv) {
			out = append(out, kv)
		}
	}
	if set {
		out = append(out, "PATH="+v)
	}
	return out
}

func envIsPath(kv string) bool {
	k, _, _ := strings.Cut(kv, "=")
	if runtime.GOOS == "windows" {
		return strings.EqualFold(k, "PATH")
	}
	return k == "PATH"
}

// LookUserPath is exec.LookPath against the PATH this process inherited: how `whisper run`
// finds the command the user typed, as their shell would. Where HardenProcessPath changed
// nothing it is exec.LookPath itself.
func LookUserPath(name string) (string, error) {
	v, _ := InheritedPath()
	if strings.ContainsRune(name, '/') || runtime.GOOS == "windows" || v == os.Getenv("PATH") {
		return exec.LookPath(name)
	}
	for _, dir := range filepath.SplitList(v) {
		if dir == "" {
			dir = "." // the empty entry is the working directory, as for exec.LookPath
		}
		p := filepath.Join(dir, name)
		st, err := os.Stat(p)
		if err != nil || !st.Mode().IsRegular() || st.Mode()&0o111 == 0 {
			continue
		}
		if !filepath.IsAbs(p) {
			// exec.LookPath refuses a result relative to the working directory; so does this.
			return p, &exec.Error{Name: name, Err: exec.ErrDot}
		}
		return p, nil
	}
	return "", &exec.Error{Name: name, Err: exec.ErrNotFound}
}
