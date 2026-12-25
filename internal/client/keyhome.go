// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package client

import (
	"net/http"

	"github.com/whisper-sec/whisper-cli/internal/instcfg"
)

// keyHome lets a request that carries a credential reach the installation in effect and nothing else. It sits under
// every client that sends a key, so a default, a flag, a fallback or a redirect cannot get past it. The public
// installation, whose services have several domains, passes as it always did.
type keyHome struct{ base http.RoundTripper }

// keepKeyHome returns hc with its transport wrapped in a keyHome. It never modifies hc.
func keepKeyHome(hc *http.Client) *http.Client {
	base := hc.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	kept := *hc
	kept.Transport = &keyHome{base: base}
	return &kept
}

func (k *keyHome) RoundTrip(req *http.Request) (*http.Response, error) {
	if carriesCredential(req) {
		if err := instcfg.Current().Refuses(req.URL.Hostname()); err != nil {
			if req.Body != nil {
				_ = req.Body.Close() // the RoundTripper contract, on an error too
			}
			return nil, err
		}
	}
	return k.base.RoundTrip(req)
}

// CloseIdleConnections passes on what http.Client asks of its transport.
func (k *keyHome) CloseIdleConnections() {
	if c, ok := k.base.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
}

func carriesCredential(req *http.Request) bool {
	return req.Header.Get("X-API-Key") != "" || req.Header.Get("Authorization") != "" || req.URL.User != nil
}
