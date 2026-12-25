// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package wgtun

import (
	"net/netip"
	"testing"
	"time"
)

// A direct peer is a lease the pair renews itself. Kept while the far
// node's enrolment has not lapsed and a handshake completed within the lease (24 hours); removed when
// either fails, judged on this node's own clock and data, so a plane outage neither expires nor extends it.
// The verdict is driven here with a fake clock; the removal itself on a real device further down.

const day = 24 * time.Hour

// leaseTunnel is a tunnel with only the lease state, for the verdict: no device is touched.
func leaseTunnel(lease time.Duration) *Tunnel {
	return &Tunnel{peerLease: lease, leaseFrom: map[string]time.Time{}, direct: map[string]*directPeer{}}
}

func TestLease_APeerWithNoHandshakeForTheLeaseIsDue(t *testing.T) {
	t0 := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	tun := leaseTunnel(0) // 0 is the default, 24 hours
	tun.leaseFrom["k"] = t0
	d := &directPeer{peer: Peer{Address: netip.MustParseAddr("2a04:2a01::b")}}
	if why := tun.leaseVerdict("k", d, t0.Add(day-time.Second)); why != "" {
		t.Fatalf("a peer inside its first lease is due: %q", why)
	}
	if why := tun.leaseVerdict("k", d, t0.Add(day)); why == "" {
		t.Fatal("a peer with no handshake for the lease length is not due")
	}
}

func TestLease_AHandshakeInsideTheLeaseKeepsThePeer(t *testing.T) {
	t0 := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	tun := leaseTunnel(0)
	tun.leaseFrom["k"] = t0
	d := &directPeer{peer: Peer{Address: netip.MustParseAddr("2a04:2a01::b")}, provenAt: t0.Add(20 * time.Hour)}
	if why := tun.leaseVerdict("k", d, t0.Add(day+time.Hour)); why != "" {
		t.Fatalf("a handshake 5 h ago did not renew the lease: %q", why)
	}
	if why := tun.leaseVerdict("k", d, t0.Add(20*time.Hour+day)); why == "" {
		t.Fatal("the lease is counted from the last handshake, and a full lease has passed since it")
	}
}

// A plane that cannot be reached for 59 days removes nothing: the pair keeps handshaking (every two
// minutes while it carries traffic), and the enrolment statement it holds still has days left.
func TestLease_ABlockedPlaneFor59DaysRemovesNothing(t *testing.T) {
	t0 := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	tun := leaseTunnel(0)
	tun.leaseFrom["k"] = t0
	d := &directPeer{peer: Peer{Address: netip.MustParseAddr("2a04:2a01::b"), NotAfter: t0.Add(60 * day)}}
	for at := t0; at.Before(t0.Add(59 * day)); at = at.Add(6 * time.Hour) {
		d.provenAt = at.Add(-2 * time.Minute) // the pair's own handshakes, no plane involved
		if why := tun.leaseVerdict("k", d, at); why != "" {
			t.Fatalf("day %.1f of an outage removed a live peer: %q", at.Sub(t0).Hours()/24, why)
		}
	}
}

// Past a statement's not_after, that pair goes and no other does.
func TestLease_PastNotAfterRemovesThatPairOnly(t *testing.T) {
	t0 := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	tun := leaseTunnel(0)
	now := t0.Add(61 * day)
	lapsed := &directPeer{peer: Peer{Address: netip.MustParseAddr("2a04:2a01::b"), NotAfter: t0.Add(60 * day)},
		provenAt: now.Add(-time.Minute)}
	live := &directPeer{peer: Peer{Address: netip.MustParseAddr("2a04:2a01::c"), NotAfter: t0.Add(120 * day)},
		provenAt: now.Add(-time.Minute)}
	unstated := &directPeer{peer: Peer{Address: netip.MustParseAddr("2a04:2a01::d")}, provenAt: now.Add(-time.Minute)}
	tun.leaseFrom["b"], tun.leaseFrom["c"], tun.leaseFrom["d"] = t0, t0, t0
	if why := tun.leaseVerdict("b", lapsed, now); why == "" {
		t.Fatal("a peer whose enrolment lapsed a day ago is kept, though its handshakes are fresh")
	}
	if why := tun.leaseVerdict("c", live, now); why != "" {
		t.Fatalf("a peer enrolled for 59 more days is due: %q", why)
	}
	if why := tun.leaseVerdict("d", unstated, now); why != "" {
		t.Fatalf("a peer whose row states no lapse is due (it must be kept exactly as before): %q", why)
	}
	// The lapse instant itself has passed, like the server's own reading of it.
	if why := tun.leaseVerdict("b", lapsed, t0.Add(60*day)); why == "" {
		t.Fatal("the lapse instant is already expired")
	}
}

func TestLease_AnUnstampedPeerHoldsNoClockToRunOut(t *testing.T) {
	tun := leaseTunnel(0)
	d := &directPeer{peer: Peer{Address: netip.MustParseAddr("2a04:2a01::b")}}
	if why := tun.leaseVerdict("k", d, time.Now().Add(1000*day)); why != "" {
		t.Fatalf("a peer with neither an install stamp nor a handshake must not be expired by a zero clock: %q", why)
	}
}

func TestLease_TheDefaultIsD4(t *testing.T) {
	if got := leaseTunnel(0).leaseLen(); got != 24*time.Hour {
		t.Fatalf("the lease is %v, want the 24h default", got)
	}
	if got := leaseTunnel(time.Minute).leaseLen(); got != time.Minute {
		t.Fatalf("an explicit lease is %v, want 1m", got)
	}
}

// The removal on a real device: a pair that went direct, then had no handshake for the lease, loses the
// direct peer, and its /128 goes back to the box, which carries the traffic.
func TestLease_ALapsedLeaseRemovesTheDirectPeerAndTheBoxCarriesThe128(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping the real-device lease test in -short")
	}
	const port = 7093
	a, b, _ := dataPair(t, port, fastOpts())
	goDirect(t, a, b)
	mustGoDirect(t, "before the lease runs out", a, b, port)

	// A handshake has just completed, so a pass one hour on keeps the peer.
	a.tun.expireLeases(time.Now().Add(time.Hour))
	if _, ok := stateOf(a.tun, b.addr); !ok {
		t.Fatal("a peer an hour after its last handshake was removed")
	}
	// A pass a full lease after the last handshake removes it.
	a.tun.expireLeases(time.Now().Add(day + time.Minute))
	if _, ok := stateOf(a.tun, b.addr); ok {
		t.Fatalf("the lease ran out and the peer is still tracked: %+v", a.tun.DirectPeers())
	}
	if routedTo(t, a.tun, b.pubHex, b.addr) {
		t.Fatal("the device still routes the far /128 to the removed peer")
	}
	if got := a.tun.PathTo(b.addr); got == pathDirectLocal {
		t.Fatalf("the path still reads %q after the lease ran out", got)
	}
	mustGoThroughTheBox(t, "after the lease ran out", a, b, port)
}

// A row whose enrolment has lapsed is not installed, and a peer installed under an earlier row goes.
func TestLease_ARowWithALapsedEnrolmentIsNotInstalledAndRemovesThePeer(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping the real-device lease test in -short")
	}
	const port = 7094
	a, b, _ := dataPair(t, port, fastOpts())
	goDirect(t, a, b)
	row := directRowTo(t, b)
	row.NotAfter = time.Now().Add(-time.Second)
	if err := a.tun.SetDirectPeers([]Peer{row}); err != nil {
		t.Fatal(err)
	}
	if _, ok := stateOf(a.tun, b.addr); ok {
		t.Fatalf("a peer whose row states a lapsed enrolment is still tracked: %+v", a.tun.DirectPeers())
	}
	mustGoThroughTheBox(t, "after the far node's enrolment lapsed", a, b, port)
	// And it is not armed again from the same row.
	if err := a.tun.SetDirectPeers([]Peer{row}); err != nil {
		t.Fatal(err)
	}
	if _, ok := stateOf(a.tun, b.addr); ok {
		t.Fatal("a row with a lapsed enrolment was armed")
	}
}

// The enrolment lapse a row states is enforced on the monitor's own pass, with no plane read at all, and a
// later lapse from a renewal is adopted by a refresh without resetting the working path.
func TestLease_TheLapseIsEnforcedWithNoRefreshAndARenewalIsAdopted(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping the real-device lease test in -short")
	}
	const port = 7095
	a, b, _ := dataPair(t, port, fastOpts())
	goDirect(t, a, b)
	row := directRowTo(t, b)
	soon := time.Now().Add(time.Hour)
	row.NotAfter = soon
	if err := a.tun.SetDirectPeers([]Peer{row}); err != nil {
		t.Fatal(err)
	}
	st, _ := stateOf(a.tun, b.addr)
	epoch := st.RouteEpoch
	renewed := row
	renewed.NotAfter = soon.Add(2 * time.Hour) // still well inside the 24 h handshake lease
	if err := a.tun.SetDirectPeers([]Peer{renewed}); err != nil {
		t.Fatal(err)
	}
	if st, _ := stateOf(a.tun, b.addr); st.RouteEpoch != epoch {
		t.Fatalf("adopting a renewed lapse re-routed a promoted peer (epoch %d -> %d)", epoch, st.RouteEpoch)
	}
	a.tun.expireLeases(soon.Add(time.Minute))
	if _, ok := stateOf(a.tun, b.addr); !ok {
		t.Fatal("the renewed lapse was not adopted: the peer went at the old one")
	}
	// A row without the field (a box mid-upgrade) keeps the lapse already stated.
	unstated := row
	unstated.NotAfter = time.Time{}
	if err := a.tun.SetDirectPeers([]Peer{unstated}); err != nil {
		t.Fatal(err)
	}
	a.tun.expireLeases(soon.Add(2*time.Hour + time.Minute)) // under 24 h since the handshake: only the lapse can end it
	if _, ok := stateOf(a.tun, b.addr); ok {
		t.Fatal("a row with no lapse erased the one already stated, and the peer outlived it")
	}
}
