// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build linux

package secfile

import "golang.org/x/sys/unix"

// walkDirFlags opens each directory the root walk passes through. O_PATH needs only search
// permission, as the path-based calls it replaces did, so a root without CAP_DAC_OVERRIDE (a
// hardened unit, a squashed NFS root) still walks a 0711 directory. The few operations that need
// a readable descriptor (fchmod, fchown, fsync) reopen the directory for that alone.
const walkDirFlags = unix.O_PATH | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC

// onProcfs reports whether the directory open on fd is on procfs, the only place a magic link
// (pipe:[123], anon_inode:...) is the kernel's rather than an ordinary link that reads like one.
func onProcfs(fd int) bool {
	var fs unix.Statfs_t
	return unix.Fstatfs(fd, &fs) == nil && int64(fs.Type) == unix.PROC_SUPER_MAGIC
}

// kernelTrusted reports whether a directory the ownership rule does not trust is one no user can
// change all the same: a directory on procfs, closed to group and other. The kernel owns every name
// in procfs; nobody can create, rename or replace one. Root in a user namespace whose outer root is
// not mapped (rootless containers, Kubernetes user namespaces, CI runners) sees /proc as owned by
// the overflow uid, and judging it by its owner would refuse /proc/self and /dev/stdout there.
//
// /proc/<pid> of a user's process is the user's, and trusted here too. That only reaches the
// kernel for a magic link (pipe:[...], socket:[...], anon_inode:...), which root opens only when
// it named that path itself; every link that names a path (cwd, root, exe, an fd on a file) is
// re-resolved as text from "/", where the ownership rule applies again.
//
// Nothing else owned by the overflow uid is trusted. That uid only says the owner is not mapped
// into this namespace; whoever owns it outside (the host, another container sharing a volume) may
// still change it, and inside a namespace that maps a real "nobody" it is that user.
func kernelTrusted(fd int, st *unix.Stat_t) bool {
	return privileged() && uint32(st.Mode)&0o022 == 0 && onProcfs(fd)
}
