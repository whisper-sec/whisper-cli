// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package client

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/whisper-sec/whisper-cli/internal/keychain"
	"github.com/whisper-sec/whisper-cli/internal/privilege"
	"github.com/whisper-sec/whisper-cli/internal/secfile"
)

// DefaultKeyFile is the on-disk key location, mirroring the shell CLI + installer:
// $HOME/.config/whisper/key (mode 600).
func DefaultKeyFile() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return filepath.Join(".config", "whisper", "key")
	}
	return filepath.Join(home, ".config", "whisper", "key")
}

// DefaultAgentFile is the on-disk location of the CHOSEN agent id, mirroring
// DefaultKeyFile: $HOME/.config/whisper/agent (mode 600). install.sh writes the agent
// the user picked/created here so `connect` binds egress to THAT identity with zero extra
// config; absent ⇒ the server's reuse-most-recent default applies (still zero-config).
func DefaultAgentFile() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return filepath.Join(".config", "whisper", "agent")
	}
	return filepath.Join(home, ".config", "whisper", "agent")
}

// ReadAgentFile returns the persisted CHOSEN agent id (trimmed), or "" when the file is
// absent/empty/unreadable. Liberal + fail-soft: a missing agent file is NOT an error - it
// simply means "no pinned agent", and the caller falls back to the most-recent default.
// When path is empty, DefaultAgentFile() is used.
//
// It is for a caller that only SHOWS the pin. A caller about to act on it (connect, enroll,
// the pickers that decide whether to save a new pin) uses ReadAgentFileChecked, because an
// elevated read the guard refused is not "no pin": treating it as one connects as another
// agent or pins a new one over the file the refusal protected.
func ReadAgentFile(path string) string {
	v, _ := ReadAgentFileChecked(path)
	return v
}

// ReadAgentFileChecked is ReadAgentFile that reports a refusal. A missing or empty file is
// still "" and no error. Elevated (root on unix, an elevated token or LocalSystem on
// Windows), a file that exists but that the guarded read refused (a link or junction on the
// path, an owner the guard does not trust, a directory others can change) is an error naming
// the path and the reason, the same rule the key read in ResolveCredential follows. An
// ordinary user's unreadable file stays fail-soft, as before.
func ReadAgentFileChecked(path string) (string, error) {
	if path == "" {
		path = DefaultAgentFile()
	}
	b, err := secfile.ReadFileTrusted(path)
	if err != nil {
		return "", elevatedRefusal("agent", path, err)
	}
	return strings.TrimSpace(string(b)), nil
}

// elevatedRefusal turns a failed read of one of the identity files into the error an
// elevated caller must see, or nil when the failure means "absent" (the file is not there,
// or the process is not elevated and keeps the fail-soft read). The error names the file and
// the reason and never its content.
func elevatedRefusal(what, path string, err error) error {
	if err == nil || errors.Is(err, os.ErrNotExist) || !privilege.TrustedPathsForFiles() {
		return nil
	}
	if privilege.FollowsNoLinks() {
		return fmt.Errorf("could not read the %s file %s as root: %w (move the real file into place, or run without sudo)", what, path, err)
	}
	return fmt.Errorf("could not read the %s file %s while elevated: %w (move the real file into place, or run without elevation)", what, path, err)
}

// SaveAgent writes the chosen agent id to an owner-only file in an owner-only directory,
// creating parents as needed - mirrors SaveKey. An empty id removes the pin (so a later
// reuse-most-recent default applies) rather than persisting a blank.
//
// The agent id is not a secret the way the key is, but it names the /128 this host answers
// as, and a file that tells every account on the box which identity to impersonate is a
// reconnaissance gift. It rides the same writer for the same reason.
func SaveAgent(path, agent string) error {
	if path == "" {
		path = DefaultAgentFile()
	}
	agent = strings.TrimSpace(agent)
	if agent == "" {
		// No pin to persist: remove any stale file so the most-recent default takes over.
		if err := secfile.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	dir := filepath.Dir(path)
	if err := secfile.MkdirAll(dir); err != nil {
		return err
	}
	return secfile.WriteFileAtomic(path, []byte(agent))
}

// KeySource describes where a resolved credential came from - surfaced in `config`/
// diagnostics so an operator can see WHICH key the CLI will use (zero-config clarity).
type KeySource string

const (
	SourceFlag     KeySource = "flag"        // --key
	SourceBearer   KeySource = "bearer-flag" // --bearer (an et_ monitor token)
	SourceEnvKey   KeySource = "WHISPER_API_KEY"
	SourceEnvAlt   KeySource = "WHISPER_KEY"
	SourceFile     KeySource = "key-file"
	SourceKeychain KeySource = "keychain" // the macOS login keychain
	SourcePrompt   KeySource = "prompt"
	SourceNone     KeySource = "none"
)

// Credential is a resolved principal: either an X-API-Key (owner key) or an et_ Bearer
// (a read-only monitor token from op:token). Exactly one auth header is sent.
type Credential struct {
	Value  string
	Bearer bool // true => send "Authorization: Bearer <Value>"; false => "X-API-Key: <Value>"
	Source KeySource
}

// IsZero reports an unresolved credential.
func (c Credential) IsZero() bool { return c.Value == "" }

// KeyLadderOptions carries the explicit, highest-precedence inputs (the flags) plus a
// switch to disable the interactive prompt (for non-TTY / scriptable runs).
type KeyLadderOptions struct {
	FlagKey    string // --key (an owner key, sent as X-API-Key)
	FlagBearer string // --bearer (an et_ monitor token, sent as Authorization: Bearer)
	KeyFile    string // override the on-disk key path; empty => DefaultKeyFile()
	AllowEnv   bool   // consult WHISPER_API_KEY / WHISPER_KEY (default true)
	AllowFile  bool   // consult the key file (default true)
	// AllowKeychain consults the macOS login keychain after the key file, where
	// `whisper login --keychain` keeps the key when the user opts in. It is off on other systems,
	// and never consulted by a process beyond its user's reach, whose login keychain is not the user's.
	AllowKeychain bool
	// Prompt, when non-nil and a usable terminal exists, is called as the LAST resort.
	// It must return the entered key (or "" if none). Leave nil for non-interactive runs.
	Prompt func() (string, error)
}

// NoKeyFileEnv names the switch that turns the key-file and keychain rungs off for the whole
// ladder.
// On a shared host an automated agent with no key of its own would otherwise pick
// up the account owner's key from DefaultKeyFile() without the command ever naming the path.
// With the switch set the key file is never opened, the login keychain is never read and
// the prompt never runs: the credential comes from a flag or the environment, or there is
// none.
const NoKeyFileEnv = "WHISPER_NO_KEY_FILE"

// NoKeyFileDetail is the one line a command that needs a key prints when the switch is set
// and no key was found. It names the switch, so the reason is never a mystery.
const NoKeyFileDetail = "no API key: " + NoKeyFileEnv + " is set, so neither the key file nor the keychain is read; set WHISPER_API_KEY"

// KeyFileDisabled reports whether WHISPER_NO_KEY_FILE is set. Liberal in what it accepts:
// "1", "true", "yes", "on" (any case) and any other non-empty value turn it on; unset,
// empty, "0", "false", "no" and "off" leave it off. An unrecognised value fails closed,
// because the switch exists to keep a key out of reach.
func KeyFileDisabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(NoKeyFileEnv))) {
	case "", "0", "false", "no", "off":
		return false
	}
	return true
}

// NoKeyAdvice returns usual, a sentence's own advice to sign in, or the one thing that helps
// while the switch is set: signing in would save the key where the switch forbids reading it.
func NoKeyAdvice(usual string) string {
	if KeyFileDisabled() {
		return "put a key in WHISPER_API_KEY (" + NoKeyFileEnv + " is set)"
	}
	return usual
}

// NoKeyHint is the advice a status line shows beside a missing key.
func NoKeyHint() string { return NoKeyAdvice("run: whisper login") }

// noKeyError is the refusal of a call that needs a key; need opens its sentence.
func noKeyError(need string) *ProblemError {
	return &ProblemError{Status: 401, Title: "no key",
		Detail: need + " - " + NoKeyAdvice("run 'whisper login', set WHISPER_API_KEY, or pass --key-file")}
}

// readKeyFileFn is the key-file read, a variable so a test can prove the file is never
// opened while the switch is set.
var readKeyFileFn = secfile.ReadFileTrusted

// ResolveCredential walks the key ladder in strict precedence order and returns the
// first credential it finds:
//
// 1. --bearer flag (et_ monitor token -> Authorization: Bearer)
// 2. --key flag (owner key -> X-API-Key)
// 3. WHISPER_API_KEY env
// 4. WHISPER_KEY env (the alias the shell CLI also honoured)
// 5. ~/.config/whisper/key (mode-600 file)
// 6. the macOS login keychain (only when opts.AllowKeychain)
// 7. interactive prompt (only when opts.Prompt != nil AND it yields a value)
//
// Conservative+liberal: try every place a key could legitimately live; prompt only
// when one is offered, never an opaque hang. Returns a SourceNone credential (not an
// error) when nothing is found - the caller renders the helpful "no key" guidance.
//
// WHISPER_NO_KEY_FILE (KeyFileDisabled) removes rungs 5, 6 and 7 whatever the caller asked
// for: the file is not opened, the keychain is not read and nobody is prompted. The
// keychain goes with the file because `whisper login --keychain` moves the same owner key
// there; leaving it on would make the switch a no-op on such a Mac. A keyless command
// still runs; one that needs a key renders NoKeyFileDetail.
func ResolveCredential(opts KeyLadderOptions) (Credential, error) {
	if KeyFileDisabled() {
		opts.AllowFile = false
		opts.AllowKeychain = false
		opts.Prompt = nil
	}
	// 1. --bearer (an explicit monitor token wins; it pins a read-only stream).
	if v := strings.TrimSpace(opts.FlagBearer); v != "" {
		return Credential{Value: v, Bearer: true, Source: SourceBearer}, nil
	}
	// 2. --key.
	if v := strings.TrimSpace(opts.FlagKey); v != "" {
		return Credential{Value: v, Source: SourceFlag}, nil
	}
	// 3 & 4. environment.
	if opts.AllowEnv {
		if v := strings.TrimSpace(os.Getenv("WHISPER_API_KEY")); v != "" {
			return Credential{Value: v, Source: SourceEnvKey}, nil
		}
		if v := strings.TrimSpace(os.Getenv("WHISPER_KEY")); v != "" {
			return Credential{Value: v, Source: SourceEnvAlt}, nil
		}
	}
	// 5. the key file.
	if opts.AllowFile {
		path := opts.KeyFile
		if path == "" {
			path = DefaultKeyFile()
		}
		b, err := readKeyFileFn(path)
		if err == nil {
			if v := strings.TrimSpace(string(b)); v != "" {
				return Credential{Value: v, Source: SourceFile}, nil
			}
		} else if privilege.TrustedPathsForFiles() && !errors.Is(err, os.ErrNotExist) {
			// Acting as root the key file is read without following a link and only as a
			// regular file with one name; elevated on Windows, through secfile's closed chain
			// (see secfile.ReadFileTrusted). A refusal is reported, never passed over in silence:
			// falling through would hide the reason and send the run off without its key.
			if privilege.FollowsNoLinks() {
				return Credential{}, fmt.Errorf("could not read the key file %s as root: %w (point --key-file at the real file, or run without sudo)", path, err)
			}
			return Credential{}, fmt.Errorf("could not read the key file %s while elevated: %w (point --key-file at the real file, or run without elevation)", path, err)
		}
	}
	// 6. the login keychain. No item, or no keychain on this OS, falls through; any other
	// failure (a locked keychain over SSH, say) is a *KeychainError, which a caller that
	// needs no key treats as keyless (resolveClient) and one that needs a key reports.
	if opts.AllowKeychain && !privilege.Current().BeyondUserReach() {
		v, err := keychainRead()
		switch {
		case err == nil && strings.TrimSpace(v) != "":
			return Credential{Value: strings.TrimSpace(v), Source: SourceKeychain}, nil
		case err != nil && !errors.Is(err, keychain.ErrNotFound) && !errors.Is(err, keychain.ErrUnsupported):
			return Credential{}, &KeychainError{Err: err}
		}
	}
	// 7. interactive prompt (last resort).
	if opts.Prompt != nil {
		v, err := opts.Prompt()
		if err != nil {
			return Credential{Source: SourceNone}, err
		}
		if v = strings.TrimSpace(v); v != "" {
			return Credential{Value: v, Source: SourcePrompt}, nil
		}
	}
	return Credential{Source: SourceNone}, nil
}

// KeychainError is a login-keychain read that failed for a reason other than "no item".
// Only a command that needs the key should fail on it; a keyless one carries on without.
type KeychainError struct{ Err error }

func (e *KeychainError) Error() string {
	return fmt.Sprintf("could not read the Whisper key from the login keychain: %v (unlock the keychain, sign in again with 'whisper login', or pass --key-file)", e.Err)
}

func (e *KeychainError) Unwrap() error { return e.Err }

// keychainRead reads the API key from the login keychain; a test replaces it.
var keychainRead = cachedKeychainRead

// keychainCacheTTL bounds how long one keychain answer is reused, so a command that walks the
// ladder several times spawns /usr/bin/security once, while a long-lived process (whisper mcp)
// still sees a sign-in or a sign-out within half a minute.
const keychainCacheTTL = 30 * time.Second

var keychainCache struct {
	sync.Mutex
	at  time.Time
	v   string
	err error
}

func cachedKeychainRead() (string, error) {
	keychainCache.Lock()
	defer keychainCache.Unlock()
	if !keychainCache.at.IsZero() && time.Since(keychainCache.at) < keychainCacheTTL {
		return keychainCache.v, keychainCache.err
	}
	v, err := keychain.Default().Read(context.Background())
	keychainCache.at, keychainCache.v, keychainCache.err = time.Now(), v, err
	return v, err
}

// ForgetKeychainRead drops the cached keychain answer; login and logout call it after they
// change the item so the same process never reads a stale one.
func ForgetKeychainRead() {
	keychainCache.Lock()
	keychainCache.at = time.Time{}
	keychainCache.Unlock()
}

// SetKeychainReaderForTest replaces the login-keychain read for a whole test binary and
// returns the restore. Another package's TestMain calls it so a suite run on a Mac, under
// a scratch HOME, never asks the real keychain. Never called from production code.
func SetKeychainReaderForTest(fn func() (string, error)) (restore func()) {
	saved := keychainRead
	keychainRead = fn
	return func() { keychainRead = saved }
}

// LooksLikeKey reports whether v can be an API key. It is the form the control plane accepts, no
// narrower: 20 to 256 characters with no space or control character. Not every key begins with
// whisper_live_, so a prefix is not asked for. NAME=value, a URL and an MCP token are never keys
// (the = that ends some encodings is fine). It says nothing about whether the key is valid.
func LooksLikeKey(v string) bool {
	if n := utf8.RuneCountInString(v); n < 20 || n > 256 {
		return false
	}
	for _, r := range v {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return false
		}
	}
	if _, value, found := strings.Cut(v, "="); found && strings.Trim(value, "=") != "" {
		return false
	}
	return !strings.Contains(v, "://") && !strings.HasPrefix(strings.ToLower(v), "wmcp")
}

// ReplacedKeyFile is where KeepReplacedKey keeps the key that was replaced at path ("" is the
// default file).
func ReplacedKeyFile(path string) string {
	if path == "" {
		path = DefaultKeyFile()
	}
	return path + ".replaced"
}

// KeepReplacedKey is called before key is saved to path ("" is the default file). When another key
// is saved there, it goes to the owner-only ReplacedKeyFile, whose path is returned. There is one
// such copy, the last key that was replaced, so old keys do not gather in files. With no key there,
// the same key, or something that is no key, nothing is written and "" is returned. A file that
// cannot be read, such as one an earlier sudo run left as root's, is moved there whole, and the rights
// of other accounts on it are taken away; ReplacedKeyOpen says when that failed. An error means
// that the old key could not be kept, and is still in its place.
func KeepReplacedKey(path, key string) (string, error) {
	if path == "" {
		path = DefaultKeyFile()
	}
	b, err := secfile.ReadFileTrusted(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	kept := ReplacedKeyFile(path)
	if err != nil {
		if fi, serr := os.Lstat(path); serr != nil || fi.IsDir() {
			return "", err
		}
		if err := secfile.Rename(path, kept); err != nil {
			return "", err
		}
		if ReplacedKeyOpen(kept) {
			_ = secfile.Harden(kept)
		}
		return kept, nil
	}
	old := strings.TrimSpace(string(b))
	if old == strings.TrimSpace(key) || !LooksLikeKey(old) {
		return "", nil
	}
	if err := secfile.WriteFileAtomic(kept, []byte(old)); err != nil {
		return "", err
	}
	return kept, nil
}

// ReplacedKeyOpen reports whether another account may read or change the copy at kept. A link has no
// rights of its own, so it says false for one.
func ReplacedKeyOpen(kept string) bool {
	fi, err := os.Lstat(kept)
	return err == nil && fi.Mode().IsRegular() && secfile.Verify(kept) != nil
}

// SaveKey writes key to the key file as an owner-only file in an owner-only
// directory, creating parents as needed - used by `whisper login`.
//
// This is the one file on the machine that holds a live API key, so the write
// goes through secfile rather than through os.WriteFile at 0o600: the
// mode argument is the whole control on unix and controls nothing at all on
// Windows, where the file would otherwise inherit the containing directory's
// DACL and, under %ProgramData%, be readable by every interactive account.
func SaveKey(path, key string) error {
	if path == "" {
		path = DefaultKeyFile()
	}
	dir := filepath.Dir(path)
	if err := secfile.MkdirAll(dir); err != nil {
		return err
	}
	// Temp-then-rename: a crash in the middle of replacing a key never leaves an empty key file.
	return secfile.WriteFileAtomic(path, []byte(strings.TrimSpace(key)))
}

// SaveServiceKey and SaveServiceAgent are SaveKey and SaveAgent for the copies a
// machine-wide service reads from its own account's profile, written there by an
// administrator. On Windows the ACL names LocalSystem and Administrators only;
// on unix they are SaveKey and SaveAgent. The path is required: there is no default
// "service" location this package could know.
func SaveServiceKey(path, key string) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("refusing to save a service key with no path")
	}
	if err := secfile.MkdirAllMachine(filepath.Dir(path)); err != nil {
		return err
	}
	return secfile.WriteMachineFile(path, []byte(strings.TrimSpace(key)))
}

// SaveServiceAgent pins the service's chosen agent; see SaveServiceKey.
func SaveServiceAgent(path, agent string) error {
	agent = strings.TrimSpace(agent)
	if strings.TrimSpace(path) == "" || agent == "" {
		return errors.New("refusing to save a service agent with no path or no agent")
	}
	if err := secfile.MkdirAllMachine(filepath.Dir(path)); err != nil {
		return err
	}
	return secfile.WriteMachineFile(path, []byte(agent))
}
