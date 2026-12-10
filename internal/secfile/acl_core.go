// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package secfile

import "strings"

// acl_core.go is the PURE half of the Windows read-back: the access-mask table
// and the per-ACE decision, carrying no syscall and no build tag, so the
// judgement is exercised by every platform rather than only by the one Windows
// runner. Only the walk that resolves a principal needs Windows.
//
// A second caller asks the same question about the same objects, so the table
// lives here rather than in two copies: one table, one decision, one place to
// change it.

// ACE types from winnt.h. Pinned to the SDK constants in secfile_windows.go, so
// a drift between this table and the header is a compile error on the Windows
// build rather than a silent mis-judgement everywhere.
const (
	aceTypeAllowed byte = 0 // ACCESS_ALLOWED_ACE_TYPE
	aceTypeDenied  byte = 1 // ACCESS_DENIED_ACE_TYPE
)

// ExposureMask is the set of access rights that count as "can read or alter"
// for a private file. An ALLOW ace granting any of these to a principal that is
// not the owner, SYSTEM or Administrators means the file is exposed.
//
// It deliberately covers the WRITE rights as well as the read ones. A principal
// holding WRITE_DAC or WRITE_OWNER can grant itself the read at any moment, so
// on a file whose risk is disclosure those two ARE disclosure, one call later.
const ExposureMask uint32 = 0x80000000 | // GENERIC_READ
	0x40000000 | // GENERIC_WRITE
	0x20000000 | // GENERIC_EXECUTE (FILE_EXECUTE implies FILE_READ_DATA on a data file)
	0x10000000 | // GENERIC_ALL
	0x00000001 | // FILE_READ_DATA / FILE_LIST_DIRECTORY
	0x00000002 | // FILE_WRITE_DATA / FILE_ADD_FILE
	0x00000004 | // FILE_APPEND_DATA / FILE_ADD_SUBDIRECTORY
	0x00000008 | // FILE_READ_EA
	0x00000010 | // FILE_WRITE_EA
	0x00000100 | // FILE_WRITE_ATTRIBUTES
	0x00010000 | // DELETE
	0x00040000 | // WRITE_DAC
	0x00080000 //   WRITE_OWNER

// ACEJudgment is the verdict on one DACL ace, reached from the ace TYPE and
// MASK alone. Resolving the principal an ace names needs Windows; deciding
// whether the principal even matters does not, and that split is what keeps the
// table testable on every platform.
type ACEJudgment uint8

const (
	// ACEHarmless: this ace cannot widen access, whoever it names. A deny, or
	// an allow whose mask grants nothing this gate cares about.
	ACEHarmless ACEJudgment = iota
	// ACENeedsPrincipal: this ace grants exposing rights, so the verdict now
	// turns on WHO it names, which only the Windows binding can answer.
	ACENeedsPrincipal
	// ACEUnjudgeable: an ace shape this walk cannot parse. Terminal, and it
	// fails toward "exposed" on purpose.
	ACEUnjudgeable
)

// JudgeACE is the decision table behind the DACL read-back. Its three fail
// directions each have a reason:
//
//   - a DENY ace can only ever tighten access, so it is harmless to trust;
//   - a plain ALLOW ace is judged by its mask and then by the principal it
//     names, which only the Windows binding can resolve;
//   - any OTHER ace type, a callback (conditional) allow, an object allow, or
//     whatever winnt.h grows next, can still GRANT read while keeping its SID
//     at a type-specific offset this walk does not know. It is unjudgeable and
//     the gate fails toward "exposed". Without that last row a single
//     conditional-allow ace would slip a grant-Everyone-read DACL past as
//     private.
func JudgeACE(aceType byte, mask uint32) ACEJudgment {
	switch aceType {
	case aceTypeDenied:
		return ACEHarmless
	case aceTypeAllowed:
		if mask&ExposureMask == 0 {
			return ACEHarmless
		}
		return ACENeedsPrincipal
	default:
		return ACEUnjudgeable
	}
}

// ChangeMask is the set of rights that let a principal change what a directory
// holds or who may: add or remove an entry (including a link at a name a
// privileged writer uses), or rewrite the DACL or the owner, which grants
// the rest one call later. A directory an elevated writer works in must grant
// none of these to anyone but SYSTEM, Administrators and the owner.
const ChangeMask uint32 = 0x40000000 | // GENERIC_WRITE
	0x10000000 | // GENERIC_ALL
	0x00000002 | // FILE_ADD_FILE
	0x00000004 | // FILE_ADD_SUBDIRECTORY
	0x00000040 | // FILE_DELETE_CHILD
	0x00010000 | // DELETE
	0x00040000 | // WRITE_DAC
	0x00080000 //   WRITE_OWNER

// ReplaceMask is the part of ChangeMask that lets a principal take away or
// re-point an entry that already exists: delete or rename it, delete any child,
// or rewrite the DACL or the owner (which grant the rest). Adding a new entry is
// left out on purpose: the volume root and %ProgramData% let every user create a
// directory, which cannot touch an existing one, and a name somebody else
// created first is caught by its owner.
const ReplaceMask uint32 = 0x10000000 | // GENERIC_ALL
	0x00000040 | // FILE_DELETE_CHILD
	0x00010000 | // DELETE
	0x00040000 | // WRITE_DAC
	0x00080000 //   WRITE_OWNER

// aceInheritOnly is INHERIT_ONLY_ACE: the ace is a template for children and
// grants nothing on the object that carries it.
const aceInheritOnly byte = 0x08

// JudgeRightsACE asks whether an ace grants its principal any right in want on
// the object that carries it. An inherit-only ace grants nothing there; the
// other fail directions are JudgeACE's.
func JudgeRightsACE(aceType, aceFlags byte, mask, want uint32) ACEJudgment {
	if aceFlags&aceInheritOnly != 0 {
		return ACEHarmless
	}
	switch aceType {
	case aceTypeDenied:
		return ACEHarmless
	case aceTypeAllowed:
		if mask&want == 0 {
			return ACEHarmless
		}
		return ACENeedsPrincipal
	default:
		return ACEUnjudgeable
	}
}

// DirAction is what an elevated writer does with one directory on its way to a
// file, decided by DecideChainDir.
type DirAction int

const (
	// DirKeep: nobody else can change the directory; walk on.
	DirKeep DirAction = iota
	// DirTighten: it is whisper's own (or this walk made it) and others can
	// change it, so it gets the machine DACL.
	DirTighten
	// DirSetAside: it is whisper's own name but somebody else made it (or put a
	// link there), so it is renamed out of the way and made again.
	DirSetAside
	// DirRefuseLink, DirRefuseOwner and DirRefuseChange refuse a directory that
	// is not whisper's own: a link, someone else's directory, or one someone
	// else can change.
	DirRefuseLink
	DirRefuseOwner
	DirRefuseChange
)

// DecideChainDir is the rule for one directory on the chain from the volume
// root down to the one an elevated writer works in. ours says it is
// %ProgramData%\Whisper, %ProgramData%\WhisperSensor or below; created says
// this walk just made it; create says the caller asked for missing directories
// to be made, which is also when a squatted one of ours may be set aside.
// Outside whisper's own tree nothing is ever moved or re-permissioned: the
// directory is judged and the write refused.
func DecideChainDir(ours, created, create, link, ownerTrusted, othersCanChange bool) DirAction {
	switch {
	case ours && create && !ownerTrusted:
		return DirSetAside
	case link:
		return DirRefuseLink
	case !ownerTrusted:
		return DirRefuseOwner
	case othersCanChange && (ours || created):
		return DirTighten
	case othersCanChange:
		return DirRefuseChange
	}
	return DirKeep
}

// ChainMask is the set of rights nobody but a trusted principal may hold on a
// directory of that chain. The directory the file sits in, and every one of
// whisper's own, must be closed to new entries too (ChangeMask); an ancestor
// above them only has to keep its existing entries where they are
// (ReplaceMask).
func ChainMask(last, ours bool) uint32 {
	if last || ours {
		return ChangeMask
	}
	return ReplaceMask
}

// JudgeChangeACE is JudgeACE asked about ChangeMask instead of ExposureMask:
// whether an ace lets its principal change a directory's entries, DACL or owner.
// The fail directions are JudgeACE's, for the same reasons.
func JudgeChangeACE(aceType byte, mask uint32) ACEJudgment {
	switch aceType {
	case aceTypeDenied:
		return ACEHarmless
	case aceTypeAllowed:
		if mask&ChangeMask == 0 {
			return ACEHarmless
		}
		return ACENeedsPrincipal
	default:
		return ACEUnjudgeable
	}
}

// reparseTagNameSurrogate is the bit winnt.h's IsReparseTagNameSurrogate tests:
// set on every reparse tag that stands in for another name (symlinks, junctions
// and their kin), clear on the ones that only change how data is stored (cloud
// placeholders, deduplication). Pure, so the rule is tested on every platform.
const reparseTagNameSurrogate uint32 = 0x20000000

// isNameSurrogate reports whether a reparse tag redirects a name to another one.
func isNameSurrogate(tag uint32) bool { return tag&reparseTagNameSurrogate != 0 }

// sameFinalPath reports whether the final path Windows reports for an open
// handle names the path the caller meant. The comparison is case-insensitive,
// as NTFS names are, and ignores the \\?\ prefix GetFinalPathNameByHandle puts
// in front (\\?\UNC\ for a share). Pure string work, kept out of the Windows
// file so every platform tests it.
func sameFinalPath(final, want string) bool {
	norm := func(p string) string {
		switch {
		case len(p) >= 8 && strings.EqualFold(p[:8], `\\?\UNC\`):
			p = `\\` + p[8:]
		case len(p) >= 4 && p[:4] == `\\?\`:
			p = p[4:]
		}
		for len(p) > 3 && (p[len(p)-1] == '\\' || p[len(p)-1] == '/') {
			p = p[:len(p)-1]
		}
		out := make([]byte, len(p))
		for i := 0; i < len(p); i++ {
			c := p[i]
			if c == '/' {
				c = '\\'
			}
			out[i] = c
		}
		return string(out)
	}
	return strings.EqualFold(norm(final), norm(want))
}
