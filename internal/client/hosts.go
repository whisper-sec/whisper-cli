// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package client

import (
	"net/url"

	"github.com/whisper-sec/whisper-cli/internal/instcfg"
)

// DefaultReportFallbackBases are the hosts a client falls back to, in order: the
// installation's nameserver pair (instcfg). For the public installation that is
// https://ns1.whisper.online then https://ns2.whisper.online, the active/active pair the
// monitor stream rides: both answer identically, so the first reachable one wins and there
// is nothing to choose between them. An enrolled or managed client gets its own
// installation's pair instead.
func DefaultReportFallbackBases() []string {
	return instcfg.Current().Backends()
}

// DefaultControl is the control endpoint of the installation in effect: DefaultControlURL for the public one, and the
// first nameserver for any other. The key a client holds belongs to its installation, and goes nowhere else.
func DefaultControl() string {
	inst := instcfg.Current()
	if inst.IsPublic() {
		return DefaultControlURL
	}
	return "https://" + inst.Backend() + "/api/query"
}

// DefaultEcho is the source-IP echo to ask when control is the control endpoint in use ("" for the default one):
// DefaultEchoURL for the public installation. In any other it is the node that answers control, which is also the one
// whose tunnel the connect opens. rdap.<base> names every node, and another node cannot answer a host in this tunnel.
func DefaultEcho(control string) string {
	if instcfg.Current().IsPublic() {
		return DefaultEchoURL
	}
	u, err := url.Parse(orDefault(control, DefaultControl()))
	if err != nil || u.Host == "" {
		return DefaultRDAPBase() + echoPath
	}
	return u.Scheme + "://" + u.Host + echoPath
}
