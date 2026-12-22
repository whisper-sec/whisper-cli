// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package client

import "github.com/whisper-sec/whisper-cli/internal/instcfg"

// DefaultReportFallbackBases are the hosts a client falls back to, in order: the
// installation's nameserver pair (instcfg). For the public installation that is
// https://ns1.whisper.online then https://ns2.whisper.online, the active/active pair the
// monitor stream rides: both answer identically, so the first reachable one wins and there
// is nothing to choose between them. An enrolled or managed client gets its own
// installation's pair instead.
func DefaultReportFallbackBases() []string {
	return instcfg.Current().Backends()
}
