// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package keychain

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// fakeSecurity is an in-memory keychain that answers the three command lines the package
// sends, the way /usr/bin/security does: exit 44 for a missing item, the password and a
// newline on stdout for `find-generic-password -w`, and an add read from stdin under -i
// (which, with -U, updates an existing item in place).
type fakeSecurity struct {
	items     map[string]string // service/account -> password
	acl       map[string][]string
	calls     [][]string
	stdins    []string
	failRead  bool
	dropAdd   bool
	failDel   bool
	keychains []string // the trailing keychain argument of each call, "" for none
}

func newFake() *fakeSecurity {
	return &fakeSecurity{items: map[string]string{}, acl: map[string][]string{}}
}

// trailing is the keychain argument after the last option pair, if any.
func trailing(a []string, flagsWithValue map[string]bool) string {
	for i := 1; i < len(a); i++ {
		switch {
		case flagsWithValue[a[i]]:
			i++
		case strings.HasPrefix(a[i], "-"):
		default:
			return strings.Trim(a[i], `"`)
		}
	}
	return ""
}

// tokens splits an -i line the way the tool does: on spaces, with a double-quoted run as one
// token (quotes dropped).
func tokens(line string) []string {
	var out []string
	var cur strings.Builder
	inQ, have := false, false
	for _, r := range line {
		switch {
		case r == '"':
			inQ, have = !inQ, true
		case r == ' ' && !inQ:
			if have {
				out = append(out, cur.String())
				cur.Reset()
				have = false
			}
		default:
			cur.WriteRune(r)
			have = true
		}
	}
	if have {
		out = append(out, cur.String())
	}
	return out
}

var valued = map[string]bool{"-a": true, "-s": true, "-w": true, "-T": true}

func (f *fakeSecurity) run(_ context.Context, stdin string, args ...string) ([]byte, int, error) {
	f.calls = append(f.calls, args)
	f.stdins = append(f.stdins, stdin)
	opt := func(a []string, name string) string {
		for i := 0; i+1 < len(a); i++ {
			if a[i] == name {
				return a[i+1]
			}
		}
		return ""
	}
	notFound := func() ([]byte, int, error) { return nil, 44, errors.New("exit status 44") }
	switch args[0] {
	case "find-generic-password":
		f.keychains = append(f.keychains, trailing(args, map[string]bool{"-a": true, "-s": true})) // -w is a switch here
		if f.failRead {
			return nil, 51, errors.New("exit status 51 user interaction is not allowed")
		}
		v, ok := f.items[opt(args, "-s")+"/"+opt(args, "-a")]
		if !ok {
			return notFound()
		}
		return []byte(v + "\n"), 0, nil
	case "delete-generic-password":
		f.keychains = append(f.keychains, trailing(args, valued))
		if f.failDel {
			return nil, 51, errors.New("exit status 51")
		}
		k := opt(args, "-s") + "/" + opt(args, "-a")
		if _, ok := f.items[k]; !ok {
			return notFound()
		}
		delete(f.items, k)
		delete(f.acl, k)
		return nil, 0, nil
	case "-i":
		line := tokens(strings.TrimSuffix(stdin, "\n"))
		if len(line) == 0 || line[0] != "add-generic-password" || f.dropAdd {
			return nil, 0, nil
		}
		f.keychains = append(f.keychains, trailing(line, valued))
		k := opt(line, "-s") + "/" + opt(line, "-a")
		update := false
		for _, a := range line {
			update = update || a == "-U"
		}
		if _, ok := f.items[k]; ok && !update {
			return nil, 0, nil // an add over an existing item fails without -U
		}
		f.items[k] = opt(line, "-w")
		if _, ok := f.acl[k]; !ok {
			for i := 0; i+1 < len(line); i++ {
				if line[i] == "-T" {
					f.acl[k] = append(f.acl[k], line[i+1])
				}
			}
		}
		return nil, 0, nil
	}
	return nil, 2, errors.New("unknown command")
}

func item(f *fakeSecurity) Item {
	return Item{Service: Service, Account: Account, Run: f.run}
}

func TestReadMissingItemIsNotFound(t *testing.T) {
	f := newFake()
	if _, err := item(f).Read(context.Background()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Read on an empty keychain = %v, want ErrNotFound", err)
	}
}

// The access list is /usr/bin/security alone: the only process that ever touches the item.
func TestWriteThenReadRoundTrips(t *testing.T) {
	f := newFake()
	it := item(f)
	if err := it.Write(context.Background(), "  whisper_live_abc123  "); err != nil {
		t.Fatalf("Write: %v", err)
	}
	got, err := it.Read(context.Background())
	if err != nil || got != "whisper_live_abc123" {
		t.Fatalf("Read = %q, %v; want the trimmed key", got, err)
	}
	if acl := f.acl[Service+"/"+Account]; len(acl) != 1 || acl[0] != SecurityTool {
		t.Fatalf("access list = %v, want only %s", acl, SecurityTool)
	}
}

// The key must never appear on an argv, where a process listing would show it: it goes on
// the stdin of `security -i` only.
func TestKeyNeverOnTheCommandLine(t *testing.T) {
	f := newFake()
	if err := item(f).Write(context.Background(), "whisper_live_secret9"); err != nil {
		t.Fatalf("Write: %v", err)
	}
	sawStdin := false
	for i, args := range f.calls {
		for _, a := range args {
			if strings.Contains(a, "whisper_live_secret9") {
				t.Fatalf("call %d put the key on the argv: %v", i, args)
			}
		}
		if strings.Contains(f.stdins[i], "whisper_live_secret9") {
			sawStdin = true
			if args[0] != "-i" {
				t.Fatalf("the key went to stdin of %v, want only security -i", args)
			}
		}
	}
	if !sawStdin {
		t.Fatal("the key never reached security -i")
	}
}

// A second write updates the item in place: no delete is ever sent, so the earlier key is
// never gone before the new one is stored.
func TestWriteUpdatesInPlaceWithoutDeleting(t *testing.T) {
	f := newFake()
	ctx := context.Background()
	if err := item(f).Write(ctx, "whisper_live_one"); err != nil {
		t.Fatal(err)
	}
	if err := item(f).Write(ctx, "whisper_live_two"); err != nil {
		t.Fatal(err)
	}
	if got, _ := item(f).Read(ctx); got != "whisper_live_two" {
		t.Fatalf("Read = %q, want the second key", got)
	}
	for _, c := range f.calls {
		if c[0] == "delete-generic-password" {
			t.Fatalf("Write sent a delete: %v", f.calls)
		}
	}
}

// A write that does not land leaves the earlier key readable.
func TestFailedWriteKeepsTheEarlierKey(t *testing.T) {
	f := newFake()
	ctx := context.Background()
	if err := item(f).Write(ctx, "whisper_live_old"); err != nil {
		t.Fatal(err)
	}
	f.dropAdd = true
	if err := item(f).Write(ctx, "whisper_live_new"); err == nil {
		t.Fatal("a dropped add must fail the write")
	}
	if got, err := item(f).Read(ctx); err != nil || got != "whisper_live_old" {
		t.Fatalf("Read = %q, %v; want the earlier key untouched", got, err)
	}
}

func TestWriteThatDoesNotReadBackFails(t *testing.T) {
	f := newFake()
	f.dropAdd = true
	err := item(f).Write(context.Background(), "whisper_live_lost")
	if err == nil || !strings.Contains(err.Error(), "not stored") {
		t.Fatalf("Write with a dropped add = %v, want a not-stored error", err)
	}
}

func TestDeleteReportsWhatItRemoved(t *testing.T) {
	f := newFake()
	ctx := context.Background()
	it := item(f)
	if removed, err := it.Delete(ctx); err != nil || removed {
		t.Fatalf("Delete with no item = %v, %v; want false, nil", removed, err)
	}
	if err := it.Write(ctx, "whisper_live_x"); err != nil {
		t.Fatal(err)
	}
	reads := 0
	for _, c := range f.calls {
		if c[0] == "find-generic-password" {
			reads++
		}
	}
	if removed, err := it.Delete(ctx); err != nil || !removed {
		t.Fatalf("Delete = %v, %v; want true, nil", removed, err)
	}
	n := 0
	for _, c := range f.calls {
		if c[0] == "find-generic-password" {
			n++
		}
	}
	if n != reads {
		t.Fatal("Delete must not read the secret to report its outcome")
	}
	if _, err := it.Read(ctx); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Read after Delete = %v, want ErrNotFound", err)
	}
	f.failDel = true
	if removed, err := it.Delete(ctx); err == nil || removed {
		t.Fatalf("a refused delete = %v, %v; want an error", removed, err)
	}
}

func TestReadFailureIsNotMistakenForAbsence(t *testing.T) {
	f := newFake()
	f.failRead = true
	_, err := item(f).Read(context.Background())
	if err == nil || errors.Is(err, ErrNotFound) {
		t.Fatalf("Read with a refused access = %v, want a real error, not ErrNotFound", err)
	}
}

func TestUnsafeValuesAreRefusedBeforeAnyCall(t *testing.T) {
	for _, tc := range []struct {
		name     string
		key      string
		keychain string
	}{
		{"space in key", "whisper live", ""},
		{"quote in key", `whisper"x`, ""},
		{"newline in key", "whisper\nadd-generic-password", ""},
		{"backslash in key", `whisper\x`, ""},
		{"empty key", "   ", ""},
		{"relative keychain path", "whisper_live_ok", "test.keychain-db"},
		{"quote in keychain path", "whisper_live_ok", `/tmp/k"x.keychain-db`},
		{"newline in keychain path", "whisper_live_ok", "/tmp/a\n-w x"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake()
			it := item(f)
			it.Keychain = tc.keychain
			if err := it.Write(context.Background(), tc.key); err == nil {
				t.Fatal("want a refusal")
			}
			if len(f.calls) != 0 {
				t.Fatalf("refused value still ran security: %v", f.calls)
			}
		})
	}
}

// A named keychain goes on every call, and a spaced path is quoted on the -i line.
func TestNamedKeychainOnEveryCall(t *testing.T) {
	f := newFake()
	it := item(f)
	it.Keychain = "/tmp/Whisper Test/t.keychain-db"
	ctx := context.Background()
	if err := it.Write(ctx, "whisper_live_q"); err != nil {
		t.Fatal(err)
	}
	if _, err := it.Delete(ctx); err != nil {
		t.Fatal(err)
	}
	for i, k := range f.keychains {
		if k != it.Keychain {
			t.Fatalf("call %d used keychain %q, want %q", i, k, it.Keychain)
		}
	}
	for i, c := range f.calls {
		if c[0] == "-i" && !strings.Contains(f.stdins[i], `"/tmp/Whisper Test/t.keychain-db"`) {
			t.Fatalf("add line = %q, want the spaced path quoted", f.stdins[i])
		}
	}
}

func TestNoRunnerIsUnsupported(t *testing.T) {
	it := Item{Service: Service, Account: Account}
	ctx := context.Background()
	if _, err := it.Read(ctx); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("Read = %v", err)
	}
	if err := it.Write(ctx, "whisper_live_x"); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("Write = %v", err)
	}
	if _, err := it.Delete(ctx); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("Delete = %v", err)
	}
}

// The first write puts SecurityTool on the new item's access list; a later write changes the
// password only. Asking for -T again on an existing item makes macOS rewrite the access list,
// which wants the keychain password in a dialog and hangs a headless caller.
func TestUpdateLeavesTheAccessListAlone(t *testing.T) {
	f := newFake()
	ctx := context.Background()
	if err := item(f).Write(ctx, "whisper_live_one"); err != nil {
		t.Fatal(err)
	}
	if err := item(f).Write(ctx, "whisper_live_two"); err != nil {
		t.Fatal(err)
	}
	var adds []string
	for i, c := range f.calls {
		if c[0] == "-i" {
			adds = append(adds, f.stdins[i])
		}
	}
	if len(adds) != 2 {
		t.Fatalf("want two adds, got %q", adds)
	}
	if !strings.Contains(adds[0], " -T "+SecurityTool+" ") {
		t.Fatalf("first add = %q, want the new item to trust %s", adds[0], SecurityTool)
	}
	if strings.Contains(adds[1], "-T") {
		t.Fatalf("update = %q, want no -T: rewriting the access list asks for the keychain password", adds[1])
	}
	if got, _ := item(f).Read(ctx); got != "whisper_live_two" {
		t.Fatalf("Read = %q, want the updated key", got)
	}
	// The lookup that decides it never prints the secret.
	for _, c := range f.calls {
		if c[0] == "find-generic-password" {
			for _, a := range c {
				if a == "whisper_live_one" || a == "whisper_live_two" {
					t.Fatalf("a lookup carried the key: %v", c)
				}
			}
		}
	}
}

// hangingRunner behaves like /usr/bin/security waiting on a dialog: it answers only when its
// deadline kills it, and then the way exec does.
func hangingRunner(calls *int) Runner {
	return func(ctx context.Context, _ string, _ ...string) ([]byte, int, error) {
		*calls++
		<-ctx.Done()
		return nil, -1, errors.New("signal: killed")
	}
}

// A keychain that does not answer is named as locked or waiting on a dialog, never as the
// child process's death.
func TestNoAnswerIsNamed(t *testing.T) {
	calls := 0
	it := Item{Service: Service, Account: Account, Run: hangingRunner(&calls)}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err := it.Read(ctx)
	if !errors.Is(err, ErrNoAnswer) || errors.Is(err, ErrNotFound) {
		t.Fatalf("Read on a keychain that never answers = %v, want ErrNoAnswer", err)
	}
	if !strings.Contains(err.Error(), "locked") || strings.Contains(err.Error(), "signal: killed") {
		t.Fatalf("error = %q, want it to name a locked keychain, not a killed child", err)
	}
}

// A write to a keychain that does not answer stops at the lookup: no add is sent into it,
// so the caller waits one bound, not three.
func TestWriteToAnUnansweringKeychainStopsEarly(t *testing.T) {
	calls := 0
	it := Item{Service: Service, Account: Account, Run: hangingRunner(&calls)}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	err := it.Write(ctx, "whisper_live_x")
	if !errors.Is(err, ErrNoAnswer) || !strings.Contains(err.Error(), "not stored") {
		t.Fatalf("Write = %v, want a not-stored ErrNoAnswer", err)
	}
	if calls != 1 {
		t.Fatalf("Write made %d calls into an unanswering keychain, want 1", calls)
	}
}

// macOS saying no (a locked keychain that may not ask, a wrong password, a dismissed dialog)
// is ErrRefused, distinct from absence.
func TestRefusalIsNamed(t *testing.T) {
	for _, exit := range []int{exitInteractionNotAllowed, exitAuthFailed, exitUserCanceled} {
		run := func(context.Context, string, ...string) ([]byte, int, error) {
			return nil, exit, fmt.Errorf("exit status %d", exit)
		}
		it := Item{Service: Service, Account: Account, Run: run}
		if _, err := it.Read(context.Background()); !errors.Is(err, ErrRefused) || errors.Is(err, ErrNotFound) {
			t.Fatalf("exit %d: Read = %v, want ErrRefused", exit, err)
		}
		if err := it.Write(context.Background(), "whisper_live_x"); !errors.Is(err, ErrRefused) {
			t.Fatalf("exit %d: Write = %v, want ErrRefused", exit, err)
		}
		if _, err := it.Delete(context.Background()); !errors.Is(err, ErrRefused) {
			t.Fatalf("exit %d: Delete = %v, want ErrRefused", exit, err)
		}
	}
}

// An add that runs out its bound is ErrNoAnswer, not a read-back mismatch: the lookup and the
// read answer, only the add hangs, the way a password dialog holds it.
func TestAddThatHangsIsNoAnswer(t *testing.T) {
	f := newFake()
	if err := item(f).Write(context.Background(), "whisper_live_old"); err != nil {
		t.Fatal(err)
	}
	hangAdd := func(ctx context.Context, stdin string, args ...string) ([]byte, int, error) {
		if args[0] == "-i" {
			<-ctx.Done()
			return nil, -1, errors.New("signal: killed")
		}
		return f.run(ctx, stdin, args...)
	}
	it := Item{Service: Service, Account: Account, Run: hangAdd}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	err := it.Write(ctx, "whisper_live_new")
	if !errors.Is(err, ErrNoAnswer) || strings.Contains(err.Error(), "read back") {
		t.Fatalf("Write with a hanging add = %v, want ErrNoAnswer", err)
	}
	if got, _ := item(f).Read(context.Background()); got != "whisper_live_old" {
		t.Fatalf("Read = %q, want the earlier key untouched", got)
	}
}
