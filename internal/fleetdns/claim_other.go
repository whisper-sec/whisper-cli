// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build !darwin && !windows

package fleetdns

// No route is installed on this platform, so there is nothing to claim and nothing to keep: the
// process that binds the listener serves.

func stateDir() string { return "" }

// TakeClaim always succeeds: without a route no process can stand in another's way.
func TakeClaim() (*Claim, error) { return &Claim{}, nil }

// Forget has nothing to remove.
func Forget() {}
