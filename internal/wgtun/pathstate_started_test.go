// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build darwin || linux || windows

package wgtun

import (
	"os"
	"testing"
	"time"

	"github.com/whisper-sec/whisper-cli/internal/procalive"
)

// A path record from a tunnel that exited, whose pid the system has since given to another
// process, is swept like a dead holder's, not kept on the board. The holder's own record
// and one written before the start time existed stay.
func TestReadPathStates_SweepsARecordWhosePidNowNamesAnotherProcess(t *testing.T) {
	dir := t.TempDir()
	peers := []PathPeerRecord{{Address: "2001:db8:4::7", Path: "direct-punch", Promoted: true}}
	writeRecord(t, dir, PathStateRecord{Address: "2001:db8:4::9", PID: os.Getpid(), Started: procalive.Self(),
		Updated: time.Now(), Peers: peers})
	writeRecord(t, dir, PathStateRecord{Address: "2001:db8:4::b", PID: os.Getpid(), Updated: time.Now(), Peers: peers})
	writeRecord(t, dir, PathStateRecord{Address: "2001:db8:4::a", PID: os.Getpid(), Started: procalive.Self() + "0",
		Updated: time.Now(), Peers: peers})

	got := ReadPathStates(dir)
	kept := map[string]bool{}
	for _, r := range got {
		kept[r.Address] = true
	}
	if len(got) != 2 || !kept["2001:db8:4::9"] || !kept["2001:db8:4::b"] {
		t.Fatalf("got %+v, want the holder's own record and the one without a start time", got)
	}
	if got[0].Started == "" && got[1].Started == "" {
		t.Fatal("the start time did not survive the record's round trip")
	}
	if _, err := os.Stat(pathRecordPath(dir, "2001:db8:4::a")); !os.IsNotExist(err) {
		t.Fatalf("the reused pid's record was not swept: %v", err)
	}
}
