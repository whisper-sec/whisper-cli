// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build darwin

package keychain

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// toolBound is how long any one call of the real tool may take in these tests. Every call here
// is local and needs no user, so it answers in well under a second; one that runs this long is
// waiting on a dialog, and the test says so instead of hanging.
const toolBound = 10 * time.Second

// runTool runs the real tool with stdin, bounded by toolBound, and returns its combined output.
// A call that hits the bound fails the test with a message naming the assumption it broke.
func runTool(t *testing.T, assumption, stdin string, args ...string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), toolBound)
	defer cancel()
	c := exec.CommandContext(ctx, SecurityTool, args...)
	if stdin != "" {
		c.Stdin = strings.NewReader(stdin)
	}
	out, err := c.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("macOS assumption failed: %s; `security %s` was still running after %v (waiting on a dialog?)", assumption, args[0], toolBound)
	}
	return string(out), err
}

// throwawayKeychain creates an unlocked keychain in a temp dir for this test alone and deletes
// it afterwards. It never touches the login keychain: every call names this file.
func throwawayKeychain(t *testing.T) string {
	t.Helper()
	if _, err := os.Stat(SecurityTool); err != nil {
		t.Skipf("no %s: %v", SecurityTool, err)
	}
	kc := filepath.Join(t.TempDir(), "whisper-test.keychain-db")
	const pw = "whisper-throwaway"
	sec := func(args ...string) string {
		t.Helper()
		out, err := runTool(t, "managing a throwaway keychain needs no user", "", args...)
		if err != nil {
			t.Fatalf("security %s: %v %s", args[0], err, out)
		}
		return out
	}
	sec("create-keychain", "-p", pw, kc)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_ = exec.CommandContext(ctx, SecurityTool, "delete-keychain", kc).Run()
	})
	sec("unlock-keychain", "-p", pw, kc)
	// No flags means no auto-lock timeout and no lock on sleep. Read it back rather than trust it:
	// a keychain that locks mid-test would turn the next call into an unlock dialog.
	sec("set-keychain-settings", kc)
	if info := sec("show-keychain-info", kc); !strings.Contains(info, "no-timeout") {
		t.Fatalf("macOS assumption failed: set-keychain-settings with no flags should turn auto-lock off, but show-keychain-info says %q", strings.TrimSpace(info))
	}
	return kc
}

// readOnlyKeychain makes kc unwritable on disk, the one failure the tool reports without
// wanting user interaction ("Write permissions error", -61): an absent or locked keychain
// asks to create or unlock it, which is a dialog on a desktop session. It restores the
// modes before the keychain is deleted.
func readOnlyKeychain(t *testing.T, kc string) {
	t.Helper()
	dir := filepath.Dir(kc)
	if err := os.Chmod(kc, 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755); _ = os.Chmod(kc, 0o644) })
}

// noPromptRead reads the item the way any process running as the user would, straight
// through the tool, with no terminal and a short deadline. A read that would prompt fails
// ("user interaction is not allowed") or runs out the deadline, so success means no prompt.
func noPromptRead(t *testing.T, kc, svc, acct string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, SecurityTool, "find-generic-password", "-a", acct, "-s", svc, "-w", kc)
	c.Stdin = nil
	out, err := c.Output()
	return strings.TrimSpace(string(out)), err
}

func TestDarwinKeychain_RealToolRoundTrip(t *testing.T) {
	kc := throwawayKeychain(t)
	it := Item{Service: Service + ".test", Account: fmt.Sprintf("t%d", time.Now().UnixNano()), Keychain: kc, Run: platformRunner()}
	ctx := context.Background()

	if _, err := it.Read(ctx); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Read before any write = %v, want ErrNotFound", err)
	}
	if err := it.Write(ctx, "whisper_live_darwin1"); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if got, err := it.Read(ctx); err != nil || got != "whisper_live_darwin1" {
		t.Fatalf("Read = %q, %v", got, err)
	}
	// Read without prompting, as a plain `security find-generic-password` from any process.
	if got, err := noPromptRead(t, kc, it.Service, it.Account); err != nil || got != "whisper_live_darwin1" {
		t.Fatalf("a prompt-free read through the tool = %q, %v; the item must trust %s", got, err, SecurityTool)
	}
	// A second write updates in place and still reads without a prompt.
	if err := it.Write(ctx, "whisper_live_darwin2"); err != nil {
		t.Fatalf("second Write: %v", err)
	}
	if got, err := noPromptRead(t, kc, it.Service, it.Account); err != nil || got != "whisper_live_darwin2" {
		t.Fatalf("read after the update = %q, %v", got, err)
	}
	// The key never went on an argv; the item's attributes name no other application.
	if out, err := exec.Command(SecurityTool, "find-generic-password", "-a", it.Account, "-s", it.Service, kc).CombinedOutput(); err != nil {
		t.Fatalf("attribute read: %v %s", err, out)
	} else if strings.Contains(string(out), "whisper_live_darwin") {
		t.Fatal("an attribute read (no -w) printed the key")
	}

	if removed, err := it.Delete(ctx); err != nil || !removed {
		t.Fatalf("Delete = %v, %v; want true", removed, err)
	}
	if removed, err := it.Delete(ctx); err != nil || removed {
		t.Fatalf("second Delete = %v, %v; want false, nil", removed, err)
	}
	if _, err := it.Read(ctx); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Read after Delete = %v, want ErrNotFound", err)
	}
}

// A keychain the tool cannot write to fails the write with a clear error, and the earlier
// key is still there: a failed store never loses the key it was replacing.
func TestDarwinKeychain_RealToolFailure(t *testing.T) {
	kc := throwawayKeychain(t)
	it := Item{Service: Service + ".test", Account: fmt.Sprintf("f%d", time.Now().UnixNano()), Keychain: kc, Run: platformRunner()}
	ctx := context.Background()
	if err := it.Write(ctx, "whisper_live_keepme"); err != nil {
		t.Fatalf("Write: %v", err)
	}
	readOnlyKeychain(t, kc)
	// The assumption first, against the bare tool: a read-only keychain refuses the add at
	// once with a write-permission error (-61), and asks the user nothing.
	const assumption = "a keychain made read-only on disk fails a write fast with no dialog"
	out, _ := runTool(t, assumption, "add-generic-password -U -a "+it.Account+" -s "+it.Service+" -T "+SecurityTool+" -w whisper_live_probe "+kc+"\n", "-i")
	if !strings.Contains(out, "-61") && !strings.Contains(strings.ToLower(out), "write permissions") {
		t.Fatalf("macOS assumption failed: %s; the tool said %q, not a write-permission error (-61)", assumption, strings.TrimSpace(out))
	}
	// Then the package, under the same bound.
	wctx, cancel := context.WithTimeout(ctx, toolBound)
	defer cancel()
	start := time.Now()
	if err := it.Write(wctx, "whisper_live_lost"); err == nil {
		t.Fatal("a write to a read-only keychain must fail")
	}
	if wctx.Err() != nil {
		t.Fatalf("macOS assumption failed: %s; Write ran into its %v bound (%v)", assumption, toolBound, time.Since(start))
	}
	if got, err := noPromptRead(t, kc, it.Service, it.Account); err != nil || got != "whisper_live_keepme" {
		t.Fatalf("the earlier item = %q, %v; want it untouched", got, err)
	}
}

// The second write once hung: it passed -T on an existing item, which asks macOS to
// rewrite the item's access list, and that change wants the keychain's password in a dialog
// however trusted the caller is. Headless, the call sat out its deadline; a macOS runner showed
// the -T update killed after 10 s with the keychain answering nothing afterwards. The package
// no longer sends that line (TestUpdateLeavesTheAccessListAlone holds it to that). This test
// holds the bare tool to what the fix relies on: an update without -T answers at once and
// changes the password. It is the last of the real-tool tests.
func TestDarwinKeychain_PasswordOnlyUpdateAsksNothing(t *testing.T) {
	kc := throwawayKeychain(t)
	svc, acct := Service+".probe", fmt.Sprintf("p%d", time.Now().UnixNano())
	add := func(secret string, withT bool) string {
		l := "add-generic-password -U -a " + acct + " -s " + svc
		if withT {
			l += " -T " + SecurityTool
		}
		return l + " -w " + secret + " " + kc + "\n"
	}
	if out, err := runTool(t, "creating an item in an unlocked throwaway keychain asks nothing", add("whisper_live_p1", true), "-i"); err != nil {
		t.Fatalf("create: %v %s", err, out)
	}
	if got, err := noPromptRead(t, kc, svc, acct); err != nil || got != "whisper_live_p1" {
		t.Fatalf("created item = %q, %v", got, err)
	}

	// The update the package sends now: password only.
	if out, err := runTool(t, "updating an item's password, access list untouched, asks nothing", add("whisper_live_p2", false), "-i"); err != nil {
		t.Fatalf("password-only update: %v %s", err, out)
	}
	if got, err := noPromptRead(t, kc, svc, acct); err != nil || got != "whisper_live_p2" {
		t.Fatalf("after a password-only update = %q, %v; want the new password", got, err)
	}
}
