// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build linux

package enforce

import (
	"errors"
	"testing"

	"golang.org/x/sys/unix"
)

// netlink_routetype_linux_test.go covers awaitLocal's route lookup: how one answer of the
// kernel's is read, unprivileged, and, as root, that a namespace is handed over only once its agent
// address is local.

func rtMsgOfType(typ uint8) []byte {
	b := make([]byte, unix.SizeofRtMsg)
	b[0] = unix.AF_INET6
	b[1] = 128
	b[7] = typ // rtm_type
	return b
}

func TestARouteLookupAnswerIsReadForItsOwnRequestOnly(t *testing.T) {
	const seq = 7
	typ, done, err := routeTypeAnswer(nlMsg(unix.RTM_NEWROUTE, 0, seq, rtMsgOfType(unix.RTN_LOCAL)), seq)
	if err != nil || !done || typ != unix.RTN_LOCAL {
		t.Fatalf("a local route: type %d done %v err %v", typ, done, err)
	}
	typ, done, err = routeTypeAnswer(nlMsg(unix.RTM_NEWROUTE, 0, seq, rtMsgOfType(unix.RTN_UNICAST)), seq)
	if err != nil || !done || typ != unix.RTN_UNICAST {
		t.Fatalf("a unicast route, which awaitLocal keeps waiting on: type %d done %v err %v", typ, done, err)
	}
	if _, done, err := routeTypeAnswer(nlMsg(unix.RTM_NEWROUTE, 0, seq+1, rtMsgOfType(unix.RTN_LOCAL)), seq); done || err != nil {
		t.Fatalf("the answer to another request was taken: done %v err %v", done, err)
	}
}

func TestARouteLookupTheKernelRefusesIsAnError(t *testing.T) {
	const seq = 9
	if _, _, err := routeTypeAnswer(nlMsg(unix.NLMSG_ERROR, 0, seq, nlStatus(-int32(unix.ENETUNREACH))), seq); !errors.Is(err, unix.ENETUNREACH) {
		t.Fatalf("got %v, want the kernel's ENETUNREACH", err)
	}
	if _, done, err := routeTypeAnswer(nlMsg(unix.NLMSG_ERROR, 0, seq, nlStatus(0)), seq); err == nil || done {
		t.Fatal("an acknowledgement in place of the route was taken as an answer")
	}
	if _, done, err := routeTypeAnswer(nlMsg(unix.RTM_NEWROUTE, 0, seq, []byte{1, 2}), seq); err == nil || done {
		t.Fatal("a route answer too short to hold a type was read")
	}
	if _, done, err := routeTypeAnswer(nlMsg(unix.RTM_NEWLINK, 0, seq, rtMsgOfType(unix.RTN_LOCAL)), seq); err == nil || done {
		t.Fatal("an answer of the wrong type was read as a route")
	}
	if _, done, err := routeTypeAnswer(nlMsg(unix.RTM_NEWROUTE, 0, seq, rtMsgOfType(unix.RTN_LOCAL))[:20], seq); err == nil || done {
		t.Fatal("a datagram that is not whole netlink messages was read")
	}
}

// The moment CreateNamespace returns, a packet to the agent's address is delivered, not routed back
// into the tunnel: the kernel's address work has run.
func TestANewNamespaceHoldsTheAgentAddressAsLocal(t *testing.T) {
	needRoot(t)
	l := startNS(t)
	var typ uint8
	if err := l.ns.run(func() error {
		r, err := openRTNL()
		if err != nil {
			return err
		}
		defer r.close()
		typ, err = r.routeType(tSelf)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if typ != unix.RTN_LOCAL {
		t.Fatalf("the route to %s in a namespace just handed over is of type %d, want local (%d)", tSelf, typ, unix.RTN_LOCAL)
	}
}
