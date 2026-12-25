// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"errors"
	"net/netip"
	"testing"
	"time"
)

// The client half of a node's Whalenet enrolment: reading it off the peer-map header, carrying
// each peer's lapse into the tunnel, pacing and signing the renewal, and the status cell.

func enrolHeader(fields map[string]any) []map[string]any {
	item := map[string]any{"self": true, "address": "2001:db8:4::9", "state": "ok", "peer_count": 0}
	for k, v := range fields {
		item[k] = v
	}
	return []map[string]any{{"item": item}}
}

func TestEnrolment_TheHeaderIsReadIncludingAJSONNumberLapse(t *testing.T) {
	e, ok := enrolmentFromRecords(enrolHeader(map[string]any{
		"enrolment":          "enrolled",
		"enrol_not_after":    "2027-06-30T00:00:00Z",
		"enrol_not_after_ms": float64(1814313600000), // how encoding/json hands a number to a map
		"enrol_renew_due":    true,
		"enrol_lifetime_s":   float64(15552000),
		"enrol_renewal":      "renewed",
	}))
	if !ok {
		t.Fatal("a header carrying an enrolment was not read")
	}
	want := whaleEnrolment{Address: "2001:db8:4::9", State: "enrolled", NotAfter: "2027-06-30T00:00:00Z",
		NotAfterMs: 1814313600000, RenewDue: true, LifetimeS: 15552000, Renewal: "renewed"}
	if e != want {
		t.Fatalf("read %+v, want %+v", e, want)
	}
}

func TestEnrolment_AHeaderWithoutOneIsNotAnEnrolment(t *testing.T) {
	if _, ok := enrolmentFromRecords(enrolHeader(nil)); ok {
		t.Fatal("a box from before enrolment expiry was read as stating one")
	}
	if _, ok := enrolmentFromRecords(nil); ok {
		t.Fatal("no records read as an enrolment")
	}
	// A peer row is never the header, whatever it carries.
	rows := []map[string]any{{"item": map[string]any{"address": "2001:db8:4::7", "enrolment": "expired"}}}
	if _, ok := enrolmentFromRecords(rows); ok {
		t.Fatal("a peer row was read as this node's enrolment")
	}
}

func TestEnrolment_EachPeerRowCarriesItsLapseIntoTheTunnel(t *testing.T) {
	rows := []map[string]any{
		{"item": map[string]any{"self": true, "address": "2001:db8:4::9", "state": "ok", "peer_count": 2}},
		{"item": map[string]any{
			"address": agentRowAddr, "name": "db-01", "path": "direct-local",
			"public_key":      "YTItcGVlci1rZXktMzItYnl0ZXMtbG9uZy1wYWQhISE=",
			"endpoint":        "192.168.122.31:51820",
			"enrol_not_after": "2027-06-30T00:00:00Z",
		}},
		{"item": map[string]any{
			"address": agentRowAddr2, "name": "db-02", "path": "direct-local",
			"public_key":      "YjEtcGVlci1rZXktMzItYnl0ZXMtbG9uZy1wYWQhISE=",
			"endpoint":        "192.168.122.32:51820",
			"enrol_not_after": "next tuesday", // unreadable: kept as a row without the field would be
		}},
	}
	peers := installable(peersFromRows(rows))
	if len(peers) != 2 {
		t.Fatalf("installed %d peers, want 2: %+v", len(peers), peers)
	}
	byAddr := map[string]time.Time{}
	for _, p := range peers {
		byAddr[p.Address.String()] = p.NotAfter
	}
	if want := time.Date(2027, 6, 30, 0, 0, 0, 0, time.UTC); !byAddr[agentRowAddr].Equal(want) {
		t.Fatalf("the stated lapse was not carried: %v", byAddr[agentRowAddr])
	}
	if !byAddr[agentRowAddr2].IsZero() {
		t.Fatalf("an unreadable lapse must read as not stated, got %v", byAddr[agentRowAddr2])
	}
}

func TestEnrolment_TheRenewalPaceIsA180thOfTheLifetimeAndNeverUnderARefresh(t *testing.T) {
	cases := map[int64]time.Duration{
		180 * 86400: 24 * time.Hour, // a 180-day lifetime: daily
		600:         time.Minute,    // a 10-minute test lifetime: never faster than the refresh
		0:           24 * time.Hour, // unstated: daily
		-5:          24 * time.Hour,
	}
	for life, want := range cases {
		if got := enrolRenewPace(life); got != want {
			t.Errorf("pace for %ds = %v, want %v", life, got, want)
		}
	}
}

type signCall struct {
	addr     netip.Addr
	notAfter int64
}

func recordingSigner(calls *[]signCall, err error) func(netip.Addr, int64, int64) (string, error) {
	return func(a netip.Addr, na, _ int64) (string, error) {
		*calls = append(*calls, signCall{a, na})
		if err != nil {
			return "", err
		}
		return "c2ln", nil
	}
}

func TestEnrolment_ARenewalIsSignedOnlyWhenDueAndAtThePace(t *testing.T) {
	var calls []signCall
	sign := recordingSigner(&calls, nil)
	r := &enrolRenewer{}
	t0 := time.Date(2027, 4, 1, 0, 0, 0, 0, time.UTC)
	if got := r.arg(t0, sign); got != nil {
		t.Fatalf("a renewal before any read stated an enrolment: %v", got)
	}
	r.observe(whaleEnrolment{Address: "2001:db8:4::9", State: "enrolled", NotAfterMs: 1814313600000,
		LifetimeS: 180 * 86400}, t0)
	if got := r.arg(t0, sign); got != nil {
		t.Fatalf("a renewal before one is due: %v", got)
	}
	r.observe(whaleEnrolment{Address: "2001:db8:4::9", State: "enrolled", NotAfterMs: 1814313600000,
		LifetimeS: 180 * 86400, RenewDue: true}, t0)
	got := r.arg(t0, sign)
	if got == nil {
		t.Fatal("no renewal although one is due")
	}
	if got["signature"] != "c2ln" || got["not_after"] != int64(1814313600000) || got["window"] == nil {
		t.Fatalf("the renewal object is %v", got)
	}
	if len(calls) != 1 || calls[0].addr != netip.MustParseAddr("2001:db8:4::9") || calls[0].notAfter != 1814313600000 {
		t.Fatalf("signed %+v, want one signature over this node's address and the stated lapse", calls)
	}
	if again := r.arg(t0.Add(time.Hour), sign); again != nil {
		t.Fatal("a second renewal an hour later; the pace at 180 days is one a day")
	}
	if again := r.arg(t0.Add(24*time.Hour), sign); again == nil {
		t.Fatal("no renewal a day later, still due")
	}
	// A renewal the box wrote clears the pacing, so a failover that lost it is asked again at once.
	r.observe(whaleEnrolment{Address: "2001:db8:4::9", State: "enrolled", NotAfterMs: 1814313600000,
		LifetimeS: 180 * 86400, RenewDue: true, Renewal: "renewed"}, t0.Add(24*time.Hour))
	if again := r.arg(t0.Add(24*time.Hour+time.Minute), sign); again == nil {
		t.Fatal("a box that still says due after a renewal was not asked again")
	}
}

func TestEnrolment_NoRenewalForAnExpiredOrPendingNodeOrWithoutAKey(t *testing.T) {
	var calls []signCall
	t0 := time.Now()
	for _, state := range []string{"expired", "pending_approval"} {
		r := &enrolRenewer{}
		r.observe(whaleEnrolment{Address: "2001:db8:4::9", State: state, NotAfterMs: 5, RenewDue: true}, t0)
		if got := r.arg(t0, recordingSigner(&calls, nil)); got != nil {
			t.Errorf("a %s node asked to renew: %v (an expired node comes back by approval)", state, got)
		}
	}
	r := &enrolRenewer{}
	r.observe(whaleEnrolment{Address: "not an address", State: "enrolled", NotAfterMs: 5, RenewDue: true}, t0)
	if got := r.arg(t0, recordingSigner(&calls, nil)); got != nil {
		t.Errorf("a renewal for an unreadable address: %v", got)
	}
	r = &enrolRenewer{}
	r.observe(whaleEnrolment{Address: "2001:db8:4::9", State: "enrolled", NotAfterMs: 0}, t0)
	if got := r.arg(t0, recordingSigner(&calls, nil)); got != nil {
		t.Errorf("a renewal nobody said was due: %v", got)
	}
	if len(calls) != 0 {
		t.Fatalf("signed %d statements for nodes that may not renew", len(calls))
	}
	r = &enrolRenewer{}
	r.observe(whaleEnrolment{Address: "2001:db8:4::9", State: "enrolled", NotAfterMs: 5, RenewDue: true}, t0)
	if got := r.arg(t0, recordingSigner(&calls, errNoIdentityKeyForRenewal)); got != nil {
		t.Fatalf("a host with no identity key sent a renewal: %v", got)
	}
}

// A node from before enrolment had an expiry has none set, and its first renewal is how it gets one.
func TestEnrolment_ANodeWithNoExpirySetRenewsOverZero(t *testing.T) {
	records := []map[string]any{{"item": map[string]any{"self": true, "address": "2001:db8:4::9", "enrolment": "enrolled",
		"enrol_not_after": "", "enrol_not_after_ms": float64(0), "enrol_renew_due": true,
		"enrol_lifetime_s": float64(180 * 86400)}}}
	e, ok := enrolmentFromRecords(records)
	if !ok || e.NotAfter != "" || e.NotAfterMs != 0 || !e.RenewDue {
		t.Fatalf("read %+v, %v", e, ok)
	}
	var calls []signCall
	r := &enrolRenewer{}
	r.observe(e, time.Now())
	got := r.arg(time.Now(), recordingSigner(&calls, nil))
	if got == nil || got["not_after"] != int64(0) || len(calls) != 1 || calls[0].notAfter != 0 {
		t.Fatalf("renewal %v, signed %+v; want one over a lapse of 0", got, calls)
	}
}

func TestEnrolment_AHostWithNoIdentityKeyCannotSignARenewal(t *testing.T) {
	// The test runs in a scratch home with no identity directory, which is a host that holds no key.
	_, err := signEnrolRenewal(netip.MustParseAddr("2001:db8:4::99"), 5, 1)
	if !errors.Is(err, errNoIdentityKeyForRenewal) {
		t.Fatalf("err = %v, want the no-key error: the API key alone must never renew", err)
	}
}

func TestEnrolment_TheStatusCellSaysExpiredWithItsDate(t *testing.T) {
	cases := []struct {
		e    *whaleEnrolment
		want string
	}{
		{nil, ""},
		{&whaleEnrolment{State: "expired", NotAfter: "2027-06-30T00:00:00Z"}, "expired 2027-06-30T00:00:00Z"},
		{&whaleEnrolment{State: "enrolled", NotAfter: "2027-06-30T00:00:00Z"}, "enrolled until 2027-06-30T00:00:00Z"},
		{&whaleEnrolment{State: "enrolled", NotAfter: "2027-06-30T00:00:00Z", RenewDue: true},
			"enrolled until 2027-06-30T00:00:00Z (renewal due)"},
		{&whaleEnrolment{State: "enrolled", RenewDue: true}, "enrolled, no expiry set"},
		{&whaleEnrolment{State: "pending_approval"}, "pending approval"},
		{&whaleEnrolment{State: "something new"}, "something new"},
	}
	for _, c := range cases {
		if got := enrolmentCell(c.e); got != c.want {
			t.Errorf("cell for %+v = %q, want %q", c.e, got, c.want)
		}
	}
}
