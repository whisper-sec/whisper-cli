// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build !unix

package secfile

import (
	"errors"
	"os"

	"github.com/whisper-sec/whisper-cli/internal/privilege"
)

// nofollow_nounix.go is the side of nofollow_unix.go for every platform without unix permissions:
// Windows, and the js/wasm and wasip1 builds the test matrix compiles. It is short on purpose.
//
// The unix walk exists for one situation: root acting inside a directory another user
// controls, because a sudo kept that user's HOME. None of these platforms has that mode, so the
// guard passes through to the plain os calls rather than refusing; refusing would only break
// the ordinary path where nothing can cross a privilege boundary. Windows elevation keeps the
// elevated account's own profile, there is no SUDO_UID to hand a file back to (ReownForSudo is a
// no-op), and secfile's private files get an explicit protected DACL rather than mode bits.
// js/wasm and wasip1 have no users at all (os.Geteuid is -1 there). So privileged is false and
// the no-follow paths below are never reached; they exist so the shared code compiles. An elevated
// Windows process has its own guard with a different mechanism (opening with
// FILE_FLAG_OPEN_REPARSE_POINT, reading the handle's final path back, and owning and locking the
// directories it writes in under %ProgramData%), in machine_windows.go.

func privileged() bool { return privilege.FollowsNoLinks() }

var errNoFollowUnreachable = errors.New("secfile: the no-follow path is unix only")

func openPrivateNoFollow(string, int) (*os.File, error)         { return nil, errNoFollowUnreachable }
func writeFileNoFollow(string, []byte) error                    { return errNoFollowUnreachable }
func writeFileAtomicNoFollow(string, []byte, os.FileMode) error { return errNoFollowUnreachable }
func mkdirAllNoFollow(string) error                             { return errNoFollowUnreachable }
func readFileNoFollow(string) ([]byte, error)                   { return nil, errNoFollowUnreachable }
func renameNoFollow(string, string) error                       { return errNoFollowUnreachable }
func linkNoFollow(string, string) error                         { return errNoFollowUnreachable }
func removeNoFollow(string) error                               { return errNoFollowUnreachable }
func syncDirNoFollow(string)                                    {}
func hardenNoFollow(string, bool) error                         { return errNoFollowUnreachable }

// keepOwner has nothing to do here, where no file changes hands.
func keepOwner(string, os.FileInfo) {}

// reownNoFollow has nothing to do here, where no file changes hands.
func reownNoFollow(string) {}

func openReadNoFollow(string) (*os.File, error)      { return nil, errNoFollowUnreachable }
func removeIfSameNoFollow(string, os.FileInfo) error { return errNoFollowUnreachable }
