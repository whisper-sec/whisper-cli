// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package whale

import (
	"errors"
	"fmt"
	"os"

	"github.com/whisper-sec/whisper-cli/internal/secfile"
)

// procident.go is how `funnel off` makes sure the pid in a serve record is still the process
// that wrote it before signalling it.
//
// The record lives under the user's ~/.config/whisper, so its owner can write any pid into it.
// For the owner that changes nothing: they can signal their own processes anyway. A root `off`
// (a sudo that kept the user's HOME) or an elevated one on Windows is different, so the holder
// writes down who it is when it starts (its executable and its start time, read the same way
// the stop reads them), and the stop signals only a process that still matches both. Elevated,
// it also signals only a process that belongs to the record's owner (on Windows: to the
// elevated account itself), so the record can never point a privileged `off` at somebody
// else's process, a system service or another whisper running as root. A recycled pid fails
// the start time for everybody, and is treated as a holder that has gone.

// procIdentity is what the stop compares: the executable a process runs, an opaque token for
// when it started, and who owns it (a uid on unix, a SID on Windows).
type procIdentity struct {
	Exe   string
	Start string
	Owner string
}

// errNoProcIdentity is returned where this platform has no way to read a process' identity.
var errNoProcIdentity = errors.New("cannot read a process' executable and start time on this platform")

// selfIdentity is this process' identity, recorded by the holder in its serve record.
func selfIdentity() (procIdentity, bool) {
	id, err := processIdentity(os.Getpid())
	return id, err == nil
}

// holderCheck decides whether the process st names may be signalled. stale means it is not the
// process that wrote the record (it has gone and its pid was reused), so the record describes
// nothing and is cleared without a signal. A non-nil err refuses the signal and keeps the
// record: the stop is elevated and cannot tell that the pid is the record owner's own holder.
//
// callersOwn says the record file provably belongs to the account running the stop (on unix, a
// file root owns, read by root). A record from a release that did not write the holder's identity
// is then still stopped, as long as the process belongs to that account too: root stopping a
// funnel root started is not the case the identity exists for.
func holderCheck(st ServeState, recordOwner string, elevated, callersOwn bool) (stale bool, err error) {
	id, ierr := processIdentity(st.PID)
	if ierr == nil && st.Started != "" && (id.Start != st.Started || id.Exe != st.Exe) {
		return true, nil
	}
	if !elevated {
		return false, nil
	}
	refuse := func(why string) error {
		return fmt.Errorf("pid %d is not proven to be the whisper %s that wrote this record (%s); "+
			"run `whisper whale %s off` as the user who started it, without sudo or elevation",
			st.PID, st.Scope.Verb(), why, st.Scope.Verb())
	}
	switch {
	case ierr != nil:
		return false, refuse(ierr.Error())
	case recordOwner == "" || id.Owner != recordOwner:
		return false, refuse("it belongs to another account than the record")
	case st.Started == "" && !callersOwn:
		return false, refuse("the record does not say which process wrote it")
	}
	return false, nil
}

// elevatedFn is secfile.Elevated, a variable so a test can take the elevated side.
var elevatedFn = secfile.Elevated
