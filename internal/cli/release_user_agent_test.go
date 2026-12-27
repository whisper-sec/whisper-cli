// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/whisper-sec/whisper-cli/internal/client"
)

// The version the binary reports is the one its control calls name.
func TestControlCallsNameTheVersionOfThisBinary(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("User-Agent")
		_, _ = w.Write([]byte("{}"))
	}))
	defer srv.Close()

	c := client.New(client.Config{ControlURL: srv.URL,
		Cred: client.Credential{Value: "whisper_live_test", Source: client.SourceFlag}})
	_, _ = c.Query(context.Background(), "RETURN 1")
	if want := "whisper-cli/" + Version; got != want {
		t.Fatalf("User-Agent = %q, want %q", got, want)
	}
}
