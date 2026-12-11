// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package secfile

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/whisper-sec/whisper-cli/internal/privilege"
)

// removeifsame_test.go: RemoveIfSame removes the file that was read and nothing that took its
// name afterwards, as an ordinary user here and as root in removeifsame_unix_test.go.

func removeIfSameCases(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(p, []byte("first"), 0o600); err != nil {
		t.Fatal(err)
	}

	// The file read is the file removed.
	b, fi, err := ReadFileInfo(p)
	if err != nil || string(b) != "first" {
		t.Fatalf("ReadFileInfo: %q %v", b, err)
	}
	if err := RemoveIfSame(p, fi); err != nil {
		t.Fatalf("RemoveIfSame of the file read: %v", err)
	}
	if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the file read is still there: %v", err)
	}

	// A file that replaced it after the read is left alone.
	if err := os.WriteFile(p, []byte("first"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, fi, err = ReadFileInfo(p)
	if err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, "other")
	if err := os.WriteFile(other, []byte("second"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(other, p); err != nil {
		t.Fatal(err)
	}
	if err := RemoveIfSame(p, fi); !errors.Is(err, ErrChangedUnderneath) {
		t.Fatalf("RemoveIfSame after a replacement: %v, want ErrChangedUnderneath", err)
	}
	if b, _ := os.ReadFile(p); string(b) != "second" {
		t.Fatalf("the replacement was removed or changed: %q", b)
	}

	// A name that is already gone reports ErrNotExist.
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := RemoveIfSame(p, fi); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("RemoveIfSame of a missing name: %v", err)
	}
	if err := RemoveIfSame(p, nil); err == nil {
		t.Fatal("RemoveIfSame with nothing read must refuse")
	}
}

func TestRemoveIfSameRemovesOnlyTheFileRead(t *testing.T) {
	privilege.SetForTest(t, privilege.None)
	removeIfSameCases(t)
}

// An ordinary user's key may be a link they made themselves; the read follows it, and the
// removal must still recognise the file it read and remove the link, not refuse it as replaced.
func TestRemoveIfSameRemovesAUsersOwnLinkToTheFileRead(t *testing.T) {
	if privilege.TrustedPathsForFiles() {
		t.Skip("as root or elevated the link is refused before it is read")
	}
	d := t.TempDir()
	real := filepath.Join(d, "real")
	if err := os.WriteFile(real, []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(d, "key")
	if err := os.Symlink(real, link); err != nil {
		t.Skipf("symlink: %v", err)
	}
	_, fi, err := ReadFileInfo(link)
	if err != nil {
		t.Fatal(err)
	}
	if err := RemoveIfSame(link, fi); err != nil {
		t.Fatalf("RemoveIfSame through the user's own link: %v", err)
	}
	if _, err := os.Lstat(link); !os.IsNotExist(err) {
		t.Fatalf("the link is still there: %v", err)
	}
	if _, err := os.Stat(real); err != nil {
		t.Fatalf("the file the link named was removed: %v", err)
	}
}
