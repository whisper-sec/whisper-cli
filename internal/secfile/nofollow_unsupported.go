// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build unix && !(linux || darwin || freebsd || netbsd || openbsd)

package secfile

import (
	"errors"
	"os"

	"github.com/whisper-sec/whisper-cli/internal/privilege"
)

// nofollow_unsupported.go covers the unix systems the root walk does not reach: aix, solaris,
// illumos, dragonfly and hurd, none of which whisper ships for (platforms.txt). Their
// golang.org/x/sys/unix lacks linkat or readlinkat, which the walk needs.
//
// These systems do have root and sudo, so the situation the walk exists for can happen on them,
// and passing the plain os calls through would reopen exactly what it closes. So root REFUSES
// here, with a message that says why, rather than writing through a link it cannot check. An
// ordinary user is unaffected: privileged is false for them and the plain os calls run, as on
// every other platform.

func privileged() bool { return privilege.FollowsNoLinks() }

var errNoFollowUnsupported = errors.New("secfile: writing as root is not supported on this platform, " +
	"which cannot open paths without following links; run whisper as an ordinary user")

func openPrivateNoFollow(string, int) (*os.File, error)         { return nil, errNoFollowUnsupported }
func writeFileNoFollow(string, []byte) error                    { return errNoFollowUnsupported }
func writeFileAtomicNoFollow(string, []byte, os.FileMode) error { return errNoFollowUnsupported }
func mkdirAllNoFollow(string) error                             { return errNoFollowUnsupported }
func readFileNoFollow(string) ([]byte, error)                   { return nil, errNoFollowUnsupported }
func renameNoFollow(string, string) error                       { return errNoFollowUnsupported }
func linkNoFollow(string, string) error                         { return errNoFollowUnsupported }
func removeNoFollow(string) error                               { return errNoFollowUnsupported }
func hardenNoFollow(string, bool) error                         { return errNoFollowUnsupported }
func syncDirNoFollow(string)                                    {}

// keepOwner and reownNoFollow change no owner here: a chown by path is what the walk replaces.
func keepOwner(string, os.FileInfo) {}
func reownNoFollow(string)          {}

func openReadNoFollow(string) (*os.File, error)      { return nil, errNoFollowUnsupported }
func removeIfSameNoFollow(string, os.FileInfo) error { return errNoFollowUnsupported }
