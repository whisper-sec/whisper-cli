// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

// Package keychain keeps the user's Whisper API key in the macOS login keychain when the user
// asks for it with `whisper login --keychain`. The key file stays the default
// store, for the reasons below.
//
// It goes through /usr/bin/security rather than linking the Security framework: the darwin
// release binaries are cross-compiled with CGO_ENABLED=0, so the CLI cannot
// call SecItemAdd itself. That fixes what the item can promise. macOS checks an item's access
// list against the process that calls the Security framework, and that process is always
// /usr/bin/security, never whisper. So the item trusts exactly one application,
// /usr/bin/security, and nothing else:
//
//   - The key is encrypted at rest in the login keychain, not a plaintext file under ~/.config
//     that a backup or a careless copy carries.
//   - Any process running as the user can read it without a prompt, through `security
//     find-generic-password`, exactly as it could read a mode-600 key file. It is not
//     protected from the user's own programs, and this package never claims it is.
//   - No read ever prompts, so a polled or headless caller (the Whisper app runs the CLI with
//     no terminal) never blocks on a dialog, and there is no "Always Allow" that widens access.
//
// The key is never on an argv. A new item is added through `security -i`, which reads its
// command line from standard input, so no process listing shows it; a read prints it to our
// own pipe.
//
// Everything except the runner is platform independent, so the command lines and the
// answers to every exit status are tested on any OS with a fake runner; the darwin test
// (keychain_darwin_test.go) runs the real tool against a throwaway keychain.
package keychain

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	// Service and Account name the login-keychain item that holds the API key. The app
	// and the CLI read the same item, so these are a contract, not a detail.
	Service = "security.whisper.api-key"
	Account = "default"

	// exitNotFound is errSecItemNotFound as `security` reports it in its exit status (the low
	// byte of the OSStatus, -25300).
	exitNotFound = 44
	// Statuses that mean macOS refused the keychain rather than found nothing:
	// errSecInteractionNotAllowed (-25308, a locked keychain with no way to ask), errSecAuthFailed
	// (-25293) and errSecUserCanceled (-128, the user dismissed the dialog).
	exitInteractionNotAllowed = 36
	exitAuthFailed            = 51
	exitUserCanceled          = 128

	callTimeout = 20 * time.Second
)

var (
	// ErrNotFound means there is no item: the keyless state, not a failure.
	ErrNotFound = errors.New("keychain: no Whisper key in the login keychain")
	// ErrUnsupported means this OS has no login keychain we use (everything but macOS).
	ErrUnsupported = errors.New("keychain: the login keychain is macOS only")
	// ErrNoAnswer means the tool did not answer within its bound. Every call here is local and
	// needs no user, so one that runs this long is waiting on something only a person can
	// give: a locked keychain asking to be unlocked, or a dialog asking for its password.
	ErrNoAnswer = errors.New("keychain: the keychain did not answer in time; it is locked or macOS is waiting on a password dialog (unlock it, for example with 'security unlock-keychain', and try again)")
	// ErrRefused means macOS answered and refused: the keychain is locked and cannot ask, the
	// password was wrong, or the dialog was dismissed.
	ErrRefused = errors.New("keychain: macOS refused access to the keychain; it is locked or access was denied (unlock it and try again)")
)

// failure turns a failed tool call into an error that says why: ErrNoAnswer when the call ran
// out of time (the runner reports that only as the child being killed), ErrRefused when macOS
// said no, and the tool's own words otherwise. what names the step ("reading the Whisper key").
func failure(ctx context.Context, what string, exit int, err error) error {
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return fmt.Errorf("%w (while %s)", ErrNoAnswer, what)
	case ctx.Err() != nil:
		return fmt.Errorf("keychain: %s: %w", what, ctx.Err())
	case exit == exitInteractionNotAllowed || exit == exitAuthFailed || exit == exitUserCanceled:
		return fmt.Errorf("%w (while %s: %v)", ErrRefused, what, err)
	}
	return fmt.Errorf("keychain: %s: %w", what, err)
}

// SecurityTool is the one application on the item's access list: the tool every read and
// write goes through. See the package doc for what that does and does not protect.
const SecurityTool = "/usr/bin/security"

// Runner runs /usr/bin/security with args, feeding stdin when it is not empty. It returns
// what the tool printed on stdout and its exit status; err is set only when the tool could
// not be run at all or exited non-zero (exit then says how).
type Runner func(ctx context.Context, stdin string, args ...string) (stdout []byte, exit int, err error)

// Item is one generic-password item in a keychain.
type Item struct {
	Service string
	Account string
	// Keychain is the path of the keychain file to use; empty means the user's default
	// (login) keychain. Tests name a throwaway keychain here, never the login one.
	Keychain string
	// Run is the tool runner; nil means this OS has no keychain (ErrUnsupported).
	Run Runner
}

// Default is the API-key item in the login keychain, with this platform's runner.
func Default() Item {
	return Item{Service: Service, Account: Account, Run: platformRunner()}
}

// Supported reports whether this OS keeps the key in a keychain.
func Supported() bool { return platformRunner() != nil }

// target is the trailing keychain argument, or nothing for the default keychain.
func (it Item) target() []string {
	if it.Keychain == "" {
		return nil
	}
	return []string{it.Keychain}
}

// Read returns the stored key, ErrNotFound when there is none, or the failure.
func (it Item) Read(ctx context.Context) (string, error) {
	if it.Run == nil {
		return "", ErrUnsupported
	}
	if it.Keychain != "" {
		if err := checkPath(it.Keychain); err != nil {
			return "", err
		}
	}
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	args := append([]string{"find-generic-password", "-a", it.Account, "-s", it.Service, "-w"}, it.target()...)
	out, exit, err := it.Run(ctx, "", args...)
	if exit == exitNotFound {
		return "", ErrNotFound
	}
	if err != nil {
		return "", failure(ctx, "reading the Whisper key", exit, err)
	}
	v := strings.TrimSpace(string(out))
	if v == "" {
		return "", ErrNotFound
	}
	return v, nil
}

// Write stores secret as the item, then reads it back. An existing item is updated in place
// (-U), never deleted first, so a write that fails leaves the earlier key exactly where it was.
//
// A new item is created with SecurityTool alone on its access list. An existing one keeps the
// access list it has: only its password changes. Passing -T on an update asks macOS to rewrite
// the access list, and that needs the keychain's password in a dialog even when the caller is
// already trusted. Headless, that dialog is a hang until the call's deadline (the second
// write in the darwin test sat out two 20 s bounds and came back as "signal: killed").
func (it Item) Write(ctx context.Context, secret string) error {
	if it.Run == nil {
		return ErrUnsupported
	}
	secret = strings.TrimSpace(secret)
	if err := checkToken("the key", secret); err != nil {
		return err
	}
	if err := checkToken("the service", it.Service); err != nil {
		return err
	}
	if err := checkToken("the account", it.Account); err != nil {
		return err
	}
	if it.Keychain != "" {
		if err := checkPath(it.Keychain); err != nil {
			return err
		}
	}
	exists, err := it.exists(ctx)
	if err != nil {
		return fmt.Errorf("keychain: the Whisper key was not stored: %w", err)
	}
	line := []string{"add-generic-password", "-U", "-a", it.Account, "-s", it.Service}
	if !exists {
		line = append(line, "-T", SecurityTool)
	}
	line = append(line, "-w", secret)
	if it.Keychain != "" {
		line = append(line, quote(it.Keychain))
	}

	cctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	// The outcome is judged by the read below, never by the exit status of -i, which
	// reports the interactive session rather than the command inside it.
	_, _, _ = it.Run(cctx, strings.Join(line, " ")+"\n", "-i")
	// An add that ran out its bound was killed waiting on the keychain; say so, rather than
	// read back the earlier key and report a mismatch.
	if cctx.Err() != nil {
		return fmt.Errorf("keychain: the Whisper key was not stored: %w", failure(cctx, "storing the Whisper key", -1, cctx.Err()))
	}
	got, err := it.Read(ctx)
	if err != nil {
		return fmt.Errorf("keychain: the Whisper key was not stored: %w", err)
	}
	if got != secret {
		return errors.New("keychain: the stored Whisper key does not read back as written")
	}
	return nil
}

// exists reports whether the item is there, through an attribute lookup that never prints
// the secret (no -w).
func (it Item) exists(ctx context.Context) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	args := append([]string{"find-generic-password", "-a", it.Account, "-s", it.Service}, it.target()...)
	_, exit, err := it.Run(ctx, "", args...)
	switch {
	case exit == exitNotFound:
		return false, nil
	case err != nil:
		return false, failure(ctx, "looking for the Whisper key", exit, err)
	}
	return true, nil
}

// Delete removes the item and reports whether there was one. No item is not an error:
// signing out twice is fine. It never reads the secret to find out.
func (it Item) Delete(ctx context.Context) (removed bool, err error) {
	if it.Run == nil {
		return false, ErrUnsupported
	}
	if it.Keychain != "" {
		if err := checkPath(it.Keychain); err != nil {
			return false, err
		}
	}
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	args := append([]string{"delete-generic-password", "-a", it.Account, "-s", it.Service}, it.target()...)
	_, exit, err := it.Run(ctx, "", args...)
	switch {
	case exit == exitNotFound:
		return false, nil
	case err == nil:
		return true, nil
	}
	return false, failure(ctx, "removing the Whisper key", exit, err)
}

// checkToken refuses a value that could change the meaning of the `security -i` line it is
// placed on: anything empty, or holding whitespace, a quote, a backslash or a control
// character. API keys are letters, digits and underscores, so nothing real is refused.
func checkToken(what, v string) error {
	if v == "" {
		return fmt.Errorf("keychain: %s is empty", what)
	}
	for _, r := range v {
		if r <= ' ' || r == 0x7f || r == '"' || r == '\'' || r == '\\' {
			return fmt.Errorf("keychain: %s holds a character the keychain tool cannot take safely", what)
		}
	}
	return nil
}

// checkPath accepts an absolute keychain path that may hold spaces (it is quoted on the -i
// line) but no quote, backslash or control character.
func checkPath(p string) error {
	if !strings.HasPrefix(p, "/") {
		return fmt.Errorf("keychain: keychain path %q is not absolute", p)
	}
	for _, r := range p {
		if r < ' ' || r == 0x7f || r == '"' || r == '\\' {
			return fmt.Errorf("keychain: keychain path %q holds a character the keychain tool cannot take safely", p)
		}
	}
	return nil
}

// quote wraps a path holding a space in double quotes, which `security -i` reads as one
// argument; a path without one goes as it is.
func quote(p string) string {
	if strings.ContainsRune(p, ' ') {
		return `"` + p + `"`
	}
	return p
}
