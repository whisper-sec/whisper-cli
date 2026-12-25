// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/whisper-sec/whisper-cli/internal/client"
	"github.com/whisper-sec/whisper-cli/internal/idkey"
)

// whale_enrolment.go is the client half of a node's Whalenet enrolment and its expiry.
//
// An installation may give enrolment a lifetime (180 days is the usual one). The public installation gives
// none: its plane says no renewal is due and nothing here ever lapses. Under a lifetime, enrolment is
// renewed while the node is alive, by the node, with its identity key: a leaked API key alone cannot
// keep a node enrolled. The renewal rides the peer-map read the tunnel
// already makes every minute. The header of that read says when the enrolment lapses and whether a
// renewal is due (a third of a lifetime ahead, day 120 of 180); the next read carries the signed
// renewal. Attempts are paced at one per 180th of the lifetime (daily for a 180-day lifetime), so a node asks on each of
// the last 60 days, and a plane that is down for a while costs nothing: the enrolment it holds has at
// least 60 days left when the asking starts.
//
// An expired node is NOT renewed. It keeps its address, its DNS and its egress, and its registrant
// brings it back into east-west with `whisper whale approve`.
//
// A node that was a member before its installation set a lifetime has no expiry. The plane says so with an
// empty lapse and a renewal due; the renewal signs over a lapse of 0, and from then on the node is like any
// other.

// whaleEnrolment is the node's own enrolment as the peer-map header states it.
type whaleEnrolment struct {
	Address    string `json:"-"`
	State      string `json:"state"` // enrolled | expired | pending_approval
	NotAfter   string `json:"not_after,omitempty"`
	NotAfterMs int64  `json:"-"`
	RenewDue   bool   `json:"renew_due,omitempty"`
	LifetimeS  int64  `json:"-"`
	Renewal    string `json:"renewal,omitempty"` // what became of a renewal this read carried
}

// enrolmentFromRecords reads the enrolment off a peer-map answer's header row. ok is false when the
// header carries none: a box from before enrolment expiry, or a credential that is not a whale node.
func enrolmentFromRecords(records []map[string]any) (whaleEnrolment, bool) {
	for _, rec := range records {
		item := rec
		if m, ok := rec["item"].(map[string]any); ok {
			item = m
		}
		if b, ok := item["self"].(bool); !ok || !b {
			continue
		}
		state := field(item, "enrolment")
		if state == "" {
			return whaleEnrolment{}, false
		}
		e := whaleEnrolment{
			Address:  field(item, "address"),
			State:    state,
			NotAfter: field(item, "enrol_not_after"),
			Renewal:  field(item, "enrol_renewal"),
		}
		e.NotAfterMs, _ = int64Field(item, "enrol_not_after_ms")
		e.LifetimeS, _ = int64Field(item, "enrol_lifetime_s")
		e.RenewDue, _ = item["enrol_renew_due"].(bool)
		return e, true
	}
	return whaleEnrolment{}, false
}

// enrolNotAfterOf is a peer row's enrolment lapse, or zero when the row states none or states it in a
// form this client cannot read (which keeps the peer exactly as a row without the field would).
func enrolNotAfterOf(item map[string]any) time.Time {
	s := strings.TrimSpace(stringField(item, "enrol_not_after"))
	if s == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		debugf("whale: a peer row's enrol_not_after %q is not an RFC 3339 instant; read as not stated", s)
		return time.Time{}
	}
	return t
}

// enrolRenewPaceFloor is the shortest gap between two renewal attempts: the peer-map refresh itself.
const enrolRenewPaceFloor = time.Minute

// enrolRenewPace is the gap between renewal attempts for an enrolment lifetime: a 180th of it, which is
// daily for a 180-day lifetime (and where none is stated), and never shorter than one refresh.
func enrolRenewPace(lifetimeS int64) time.Duration {
	if lifetimeS <= 0 {
		return 24 * time.Hour
	}
	p := time.Duration(lifetimeS) * time.Second / 180
	if p < enrolRenewPaceFloor {
		return enrolRenewPaceFloor
	}
	return p
}

// enrolRenewer remembers the last enrolment a peer-map read stated and when this node last tried to
// renew it, so a renewal is signed only when it is due and at the pace above. One per tunnel.
type enrolRenewer struct {
	mu      sync.Mutex
	last    whaleEnrolment
	have    bool
	lastTry time.Time
}

// observe records the enrolment a read stated. A renewal the box wrote clears the pacing, so a box
// that renewed and then lost the write to a failover is asked again on the next due read.
func (r *enrolRenewer) observe(e whaleEnrolment, now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.last, r.have = e, true
	if e.Renewal == "renewed" {
		r.lastTry = time.Time{}
	}
}

// arg is the enrol_renewal object for the next read, or nil when none is due, the pace has not come
// round, or this host holds no identity key for the node. sign is idkey's signer behind a seam.
func (r *enrolRenewer) arg(now time.Time, sign func(addr netip.Addr, notAfterMs, window int64) (string, error)) map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.have || !r.last.RenewDue || r.last.State != "enrolled" || r.last.NotAfterMs < 0 {
		return nil
	}
	if !r.lastTry.IsZero() && now.Sub(r.lastTry) < enrolRenewPace(r.last.LifetimeS) {
		return nil
	}
	addr, err := netip.ParseAddr(r.last.Address)
	if err != nil || !addr.Is6() {
		return nil
	}
	r.lastTry = now
	window := idkey.EnrolmentWindow(now)
	sig, err := sign(addr, r.last.NotAfterMs, window)
	if err != nil {
		debugf("whale: enrolment renewal due for %s but not signed: %v", addr, err)
		return nil
	}
	return map[string]any{"signature": sig, "window": window, "not_after": r.last.NotAfterMs}
}

// signEnrolRenewal signs a renewal with the identity key this host holds for addr. A host with no key
// for it cannot renew, which is the property: the API key alone never keeps a node enrolled.
func signEnrolRenewal(addr netip.Addr, notAfterMs, window int64) (string, error) {
	kp := hostedSigningKey("", addr)
	if kp == nil {
		return "", errNoIdentityKeyForRenewal
	}
	return kp.SignEnrolRenewal(addr, notAfterMs, window)
}

// errNoIdentityKeyForRenewal is said once in debug output; the node then ages out at its lapse.
var errNoIdentityKeyForRenewal = errors.New("this host holds no identity key for the node, so it cannot renew its enrolment")

// readWhaleEnrolment asks the plane for this node's enrolment: one peer-map read, carrying no renewal
// (status reads, it never writes). addr names the node when the credential holds several. Nil on any
// failure or when the plane states none: status is fail-open and says nothing rather than guess.
func readWhaleEnrolment(cx context.Context, c *client.Client, addr string) *whaleEnrolment {
	if c == nil {
		return nil
	}
	args := map[string]any{"kind": "whale", "view": "peers"}
	if addr != "" {
		args["node"] = addr
	}
	env, err := c.Agents(cx, "list", args)
	if err != nil || env == nil || !env.Ok || env.Result == nil {
		return nil
	}
	e, ok := enrolmentFromRecords(env.Result.Records())
	if !ok {
		return nil
	}
	return &e
}

// enrolmentCell is the NODE table's enrolment cell: "expired <date>" once it has lapsed,
// "enrolled until <date>" (with "renewal due" once it is), "enrolled, no expiry set", or "pending approval".
func enrolmentCell(e *whaleEnrolment) string {
	if e == nil {
		return ""
	}
	date := e.NotAfter
	switch e.State {
	case "expired":
		return strings.TrimSpace("expired " + date)
	case "enrolled":
		cell := "enrolled"
		if date != "" {
			cell += " until " + date
		} else {
			cell += ", no expiry set"
		}
		if e.RenewDue && date != "" {
			cell += " (renewal due)"
		}
		return cell
	case "pending_approval":
		return "pending approval"
	default:
		return e.State
	}
}
