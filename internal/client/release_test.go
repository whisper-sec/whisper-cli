// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package client

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// A control call says which release sent it, and a version no header can carry changes nothing.
// Every other request keeps the plain name: the reach probe goes to a host that is not ours.
func TestSetReleaseNamesTheReleaseToTheControlPlaneAlone(t *testing.T) {
	before := controlUserAgent
	t.Cleanup(func() { controlUserAgent = before })

	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("User-Agent")
		_, _ = w.Write([]byte("{}"))
	}))
	defer srv.Close()

	SetRelease(" 1.2.3 ")
	for _, bad := range []string{"", "  ", "1.2.3 x", "1.2.3\r\nX-Injected: 1"} {
		SetRelease(bad)
	}
	c := New(Config{ControlURL: srv.URL, Cred: Credential{Value: "whisper_live_test", Source: SourceFlag}})
	_, _ = c.Query(context.Background(), "RETURN 1")
	if got != "whisper-cli/1.2.3" {
		t.Fatalf("User-Agent = %q, want whisper-cli/1.2.3", got)
	}

	if err := reachOnce(context.Background(), srv.URL, nil); err != nil {
		t.Fatal(err)
	}
	if got != userAgent {
		t.Fatalf("User-Agent to a stranger = %q, want %q", got, userAgent)
	}
}
