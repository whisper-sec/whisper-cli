// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build !unix

package sysexec

import (
	"errors"
	"os"

	"github.com/whisper-sec/whisper-cli/internal/privilege"
)

// trust_other.go covers the platforms with no unix ownership model (Windows, plan9, js, wasip1).
// The inherited-PATH hazard this package closes is a unix one (a sudo that keeps the user's PATH,
// ambient capabilities passed on through exec), so here Command is exec.Command unchanged.

// privileged is false here (TrustedPathForTools is never true off unix): no privileged lookup
// applies on this platform.
func privileged() bool { return privilege.TrustedPathForTools() }

// TrustedPath is the inherited PATH: this platform resolves tools as exec does.
func TrustedPath() string { return os.Getenv("PATH") }

func resolveTrusted(string) (string, string, error) {
	return "", "", errors.New("sysexec: no privileged lookup on this platform")
}
