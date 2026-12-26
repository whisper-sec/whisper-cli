// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package fleetdns

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestTheStandingComesBackAsItWasWritten(t *testing.T) {
	dir := t.TempDir()
	if _, ok := loadStanding(dir); ok {
		t.Fatal("no file, and something was read")
	}
	want := Standing{Domains: []string{"acme.internal", "old.internal"}, Hosts: 4, Notes: []string{"a note"}, PID: 7, Started: "x"}
	if err := saveStanding(dir, want); err != nil {
		t.Fatal(err)
	}
	got, ok := loadStanding(dir)
	if !ok || !slices.Equal(got.Domains, want.Domains) || got.Hosts != 4 || got.PID != 7 || got.Started != "x" || len(got.Notes) != 1 {
		t.Fatalf("%+v %v", got, ok)
	}
}

func TestAStandingThatNamesNoFleetDomainIsNone(t *testing.T) {
	dir := t.TempDir()
	for _, body := range []string{"", "{", `{"domains":[]}`, `{"domains":["a b","\u001b[2J.internal"]}`} {
		if err := os.WriteFile(filepath.Join(dir, standingFile), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if s, ok := loadStanding(dir); ok {
			t.Fatalf("%q was read as %+v", body, s)
		}
	}
}

func TestReleaseIsSafeOnNoneAndTwice(t *testing.T) {
	var none *Claim
	none.Release()
	n := 0
	c := &Claim{release: func() { n++ }}
	c.Release()
	c.Release()
	if n != 1 {
		t.Fatalf("released %d times", n)
	}
}

func TestDoneSaysThatTheListenerNoLongerAnswers(t *testing.T) {
	srv, err := Listen("127.0.0.1:0", &Store{})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-srv.Done():
		t.Fatal("done while it serves")
	default:
	}
	_ = srv.tcp.Shutdown() // one transport is enough: a resolver may ask on either
	<-srv.Done()
	srv.Close()
}
