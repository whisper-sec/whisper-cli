// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build windows

package fleetdns

import (
	"errors"
	"os"
	"path/filepath"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/whisper-sec/whisper-cli/internal/privilege"
	"github.com/whisper-sec/whisper-cli/internal/secfile"
)

// claimSDDL lets LocalSystem and Administrators in and nobody else, from the instant the file is
// created. Any account that could open the file could hold it against us.
const claimSDDL = "D:P(A;;FA;;;SY)(A;;FA;;;BA)"

func stateDir() string { return filepath.Join(secfile.ProgramDataDir(), "Whisper") }

// TakeClaim takes the right to serve this host's fleet names, without waiting for its holder.
func TakeClaim() (*Claim, error) {
	if r := privilege.Current(); r != privilege.WindowsElevated && r != privilege.LocalSystem {
		return nil, ErrNeedsAdmin
	}
	if err := secfile.EnsureMachineDir(stateDir()); err != nil {
		return nil, err
	}
	return openAlone(filepath.Join(stateDir(), claimFile))
}

// openAlone opens path sharing it with nobody, and has the system delete it when the handle closes.
// A scanner that looks at the file for a moment refuses the open the way a holder does, so a
// refusal is tried again for half a second before it counts.
func openAlone(path string) (*Claim, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	sd, err := windows.SecurityDescriptorFromString(claimSDDL)
	if err != nil {
		return nil, err
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	for try := 0; ; try++ {
		h, err := windows.CreateFile(name, windows.GENERIC_READ|windows.DELETE, 0, sa, windows.OPEN_ALWAYS,
			windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_DELETE_ON_CLOSE|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
		if err == nil {
			return &Claim{release: func() { _ = windows.CloseHandle(h) }}, nil
		}
		// A file whose holder is just closing it is pending deletion, and opens as access denied.
		busy := errors.Is(err, windows.ERROR_SHARING_VIOLATION) || errors.Is(err, windows.ERROR_ACCESS_DENIED)
		if !busy {
			return nil, &os.PathError{Op: "open", Path: path, Err: err}
		}
		if try >= 5 {
			if errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
				return nil, ErrServed
			}
			return nil, &os.PathError{Op: "open", Path: path, Err: err}
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// Forget removes what this package keeps on the host besides its rules. The claim's own file goes
// with its handle, and the directory is shared with the rest of the client.
func Forget() { ForgetStanding() }
