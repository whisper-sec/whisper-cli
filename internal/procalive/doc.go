// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

// Package procalive answers two questions about a pid: is its process still running, and is it
// still the process a record was written by? The first needs code only on Windows; the second,
// the start token in started.go, is read on Windows, Linux and macOS.
//
// os.FindProcess cannot answer the first on Windows. It opens the process, and OpenProcess
// succeeds for a process that has EXITED for as long as anyone holds a handle to its process
// object. Whoever that is need not be us: an antivirus scanner, a job-object monitor, a debugger
// or a parent that is not written in Go can each keep an exited process's object, and so its
// pid, open after it ends. A record naming that pid then read as alive. Alive asks the object
// whether it is signalled, which is the kernel's own word for "has exited", so a handle held
// anywhere no longer changes the answer.
//
// Unix has kill(pid, 0) and needs none of that, so Alive is Windows-only. What no liveness
// check can say on any platform is whether a live pid is still the SAME process, since a pid is
// reused once its process ends; Started, Self and SameStart (started.go) are the fence for that,
// and AliveCreatedAt is the Windows check that reads the creation time internal/enforce stamps
// on its filters.
package procalive
