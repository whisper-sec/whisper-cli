// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/whisper-sec/whisper-cli/internal/client"
	"github.com/whisper-sec/whisper-cli/internal/instcfg"
	"github.com/whisper-sec/whisper-cli/internal/keychain"
	"github.com/whisper-sec/whisper-cli/internal/secfile"
)

// --- login -----------------------------------------------------------------------

// deviceFlowFn is the seam the login command calls to run the browser device flow. It
// returns the issued API key. It is a package var so a test can inject a fake without a
// real browser or console (the real implementation calls the console over HTTPS). It
// MUST never return the key in an error and never log it.
var deviceFlowFn = runDeviceFlow

func newLoginCmd() *cobra.Command {
	var (
		web        bool
		manual     bool
		toKeychain bool
		migrate    bool
		noBrowser  bool
	)
	cmd := &cobra.Command{
		Use:   "login [key]",
		Short: "Sign in at " + hostOf(client.DefaultConsoleURL) + " (or save an API key) to ~/.config/whisper/key",
		Long: "Sign in to Whisper. With NO key argument on a terminal you can just press Enter to\n" +
			"open " + hostOf(client.DefaultConsoleURL) + " in your browser and approve the login (the\n" +
			"device flow, RFC 8628) - or paste an API key instead, which you can get at\n" +
			client.APIKeysURL + " for the public installation. Pass the key as an argument to skip\n" +
			"the prompt entirely. The key is saved to the key file (mode 600) so every later\n" +
			"command uses it with no further config, then verified with a quick op:list. When another\n" +
			"key is saved there, that one is first kept beside it, in key.replaced (one copy, the last\n" +
			"key that was replaced).\n\n" +
			"  whisper login                 # press Enter to sign in via browser, or paste a key\n" +
			"  whisper login {key}           # save a key non-interactively\n" +
			"  whisper login -               # read the key from stdin (keeps it off the command line)\n" +
			"  whisper login --web           # force the browser device flow (no prompt)\n" +
			"  whisper login --manual        # force the manual key prompt\n\n" +
			"On macOS, --keychain keeps the key in your login keychain instead of the key file,\n" +
			"and removes the key file, and key.replaced, once the keychain holds the key. That keeps it encrypted at\n" +
			"rest; like the key file, any program running as you can still read it (through\n" +
			"/usr/bin/security), with no prompt. If the keychain will not take the key, it goes to\n" +
			"the key file and login says so. --migrate moves a key file you already have into the\n" +
			"keychain without signing in again. With --json, sign-in\n" +
			"reports each step as one JSON object per line on stdout (the Whisper app reads them);\n" +
			"the key itself is never printed.\n\n" +
			"  whisper login --web --json --no-browser              # what the Whisper app runs\n" +
			"  whisper login --migrate                              # key file -> login keychain",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) (err error) {
			lo = loginOptions{keychain: toKeychain || migrate, noBrowser: noBrowser, json: g.jsonOut, out: cmd.OutOrStdout()}
			defer func() {
				if err != nil {
					lo.emitError(err)
				}
				lo = loginOptions{}
			}()
			if web && manual {
				return usageErr("choose at most one of --web / --manual")
			}
			if migrate && (len(args) == 1 || web || manual) {
				return usageErr("--migrate moves the key you already have; it takes no key, --web or --manual")
			}
			if lo.keychain && !keychainSupported() {
				return usageErr("--keychain and --migrate keep the key in the macOS login keychain, which this system does not have; plain 'whisper login' saves it to the key file")
			}
			if migrate {
				return migrateKeyFile()
			}

			// A managed host can switch interactive sign-in off. Saving a key you
			// were handed is still allowed, because that is configuration rather than a
			// sign-in; every path that would open a browser or prompt is not.
			if len(args) == 0 && !interactiveLoginAllowed() {
				return sysPolicyLoginRefusal()
			}

			// 1) An explicit key argument always wins (scriptable, unchanged behaviour). "-"
			// reads it from stdin instead, so an installer or a script can hand the key over
			// without putting it on a command line, which process auditing and EDR record.
			if len(args) == 1 {
				if strings.TrimSpace(args[0]) == "-" {
					k, err := readKeyStdin(cmd.InOrStdin())
					if err != nil {
						return err
					}
					return saveGivenKey(k)
				}
				return saveGivenKey(strings.TrimSpace(args[0]))
			}

			// 2) --web forces the device flow even with no TTY (e.g. paste the URL by hand).
			if web {
				key, err := deviceFlowFn(g.consoleURL, g.timeout)
				if err != nil {
					return err
				}
				return saveAndVerify(key)
			}

			// 3) --manual forces the bare key prompt (interactive) or errors with guidance.
			if manual {
				if !isInteractive() {
					return usageErr("no key supplied - usage: whisper login <key> (%s)", keyAdvice())
				}
				k, err := promptForKey()
				if err != nil {
					return err
				}
				return saveGivenKey(strings.TrimSpace(k))
			}

			// 4) Default interactive path: offer the browser sign-in, accept a pasted key.
			if isInteractive() {
				k, err := promptLoginChoice()
				if err != nil {
					return err
				}
				if k == "" {
					// Empty (Enter pressed) -> the browser device flow.
					key, err := deviceFlowFn(g.consoleURL, g.timeout)
					if err != nil {
						return err
					}
					return saveAndVerify(key)
				}
				// A pasted key -> the manual save+verify path.
				return saveGivenKey(k)
			}

			// 5) No TTY and no key: a clear, helpful error (never an opaque hang).
			if keyFromOperator() { // the browser sign-in is refused there
				return usageErr("no key supplied - usage: whisper login <key> (%s)", keyAdvice())
			}
			return usageErr("no key supplied - usage: whisper login <key>, or 'whisper login --web' to sign in via browser (%s)", keyAdvice())
		},
	}
	cmd.Flags().BoolVar(&web, "web", false, "force the browser sign-in (device flow) - useful with no key on hand")
	cmd.Flags().BoolVar(&web, "device", false, "alias for --web (the RFC 8628 device flow)")
	cmd.Flags().BoolVar(&manual, "manual", false, "force the manual API-key prompt instead of the browser sign-in")
	cmd.Flags().BoolVar(&toKeychain, "keychain", false, "macOS: keep the key in the login keychain (encrypted at rest; readable by your own programs) and remove the key file")
	cmd.Flags().BoolVar(&migrate, "migrate", false, "macOS: move the existing key file into the login keychain (no sign-in)")
	cmd.Flags().BoolVar(&noBrowser, "no-browser", false, "do not open a browser for the device flow; print (or, with --json, report) the URL only")
	_ = cmd.Flags().MarkHidden("device") // keep --help tidy; --web is the documented name
	return cmd
}

// promptLoginChoice asks the user to either press Enter (browser sign-in) or paste a
// key. It returns "" for the Enter case and the trimmed key otherwise. Reading from
// stdin mirrors promptForKey (the key-ladder last rung) so it behaves identically on a
// terminal.
func promptLoginChoice() (string, error) {
	if keyFromOperator() {
		fmt.Fprintf(os.Stderr, "Paste your API key (%s): ", keyAdvice())
	} else {
		fmt.Fprintf(os.Stderr, "Press Enter to sign in at %s (opens your browser), or paste your API key: ", hostOf(effectiveConsoleURL()))
	}
	sc := bufio.NewScanner(os.Stdin)
	if sc.Scan() {
		return strings.TrimSpace(sc.Text()), nil
	}
	return "", sc.Err()
}

// effectiveConsoleURL is the console this run signs in at: the --console-url override, else
// the default. The device flow dials exactly this, so every line that tells a person where to
// sign in or where to get a key is built from it too, and the two can never name different
// consoles.
func effectiveConsoleURL() string {
	if u := strings.TrimRight(strings.TrimSpace(g.consoleURL), "/"); u != "" {
		return u
	}
	return client.DefaultConsoleURL
}

// apiKeysURL is the keys page on that console: where a person who wants to paste a key
// instead of signing in through the browser gets one.
func apiKeysURL() string {
	if u := effectiveConsoleURL(); u != client.DefaultConsoleURL {
		return u + client.APIKeysPath
	}
	return client.APIKeysURL
}

// anotherInstallation reports whether this client is not known to belong to the public installation: it belongs to
// another one, or its document was refused (Warning) and may be of another one too.
func anotherInstallation() bool {
	in := instcfg.Current()
	return !in.IsPublic() || in.Warning != ""
}

// keyFromOperator reports whether a key comes from the operator of this installation and not from our console. A key of
// the public console is of no use there, and it would be sent to that installation's server. A console named with
// --console-url is the person's own choice and stays the one named.
func keyFromOperator() bool {
	return effectiveConsoleURL() == client.DefaultConsoleURL && anotherInstallation()
}

// keyAdvice says where a person gets a key. Every line that asks for one uses it.
func keyAdvice() string {
	if keyFromOperator() {
		return "the operator of this installation makes one for you"
	}
	return "get one at " + apiKeysURL()
}

// hostOf is a console URL's bare host, for prose that names where to go ("sign in at
// console.whisper.security") rather than linking it. A value that does not parse is
// returned as given, so a bad override still prints what the user typed.
func hostOf(u string) string {
	if p, err := url.Parse(u); err == nil && p.Host != "" {
		return p.Host
	}
	return u
}

// runDeviceFlow runs the RFC 8628 device-authorization grant against the console: start
// the authorization, show + best-effort open the verification URL, then poll for the
// issued key until approved/expired/timeout. The api_key and device_code are never
// logged. consoleURL "" => the default; timeout bounds each HTTP call (the overall flow
// lifetime comes from the console's expires_in).
func runDeviceFlow(consoleURL string, timeout time.Duration) (string, error) {
	hc := client.DeviceHTTPClient()
	if timeout > 0 {
		hc.Timeout = timeout
	}

	authCtx, cancel := context.WithTimeout(context.Background(), deviceCallTimeout(timeout))
	auth, err := client.DeviceAuthorize(authCtx, hc, consoleURL)
	cancel()
	if err != nil {
		return "", err
	}

	// Tell the user exactly what to do (on stderr - stdout stays clean), then make a
	// best-effort attempt to open the browser. A failed open is fine: the URL is printed.
	// The device_code is the secret half and is never reported; the user code is meant to
	// be shown.
	openURL := auth.OpenURL()
	lo.emit(loginEvent{Event: "code", UserCode: auth.UserCode, VerificationURI: auth.VerificationURI,
		OpenURL: openURL, ExpiresIn: int(auth.Lifetime().Seconds()), Interval: int(auth.PollInterval().Seconds())})
	fmt.Fprintf(os.Stderr, "whisper: open %s to authorize (code: %s)\n", openURL, auth.UserCode)
	if lo.noBrowser {
		// The caller (the Whisper app) opens the page itself, in the user's own session.
	} else if err := openBrowser(openURL); errors.Is(err, errBrowserWhilePrivileged) {
		fmt.Fprintln(os.Stderr, privilegedNoBrowserNote)
	} else if err != nil {
		fmt.Fprintln(os.Stderr, "whisper: couldn't open a browser automatically - open the URL above by hand")
	}
	lo.emit(loginEvent{Event: "waiting"})
	fmt.Fprintln(os.Stderr, "whisper: waiting for approval…")

	// Poll until the console approves (the deadline is its expires_in, not our per-call
	// timeout). A SIGINT-style ctx cancel would abort promptly; here we use Background so
	// the poll runs for the full device-code lifetime.
	pollCtx, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	key, err := client.PollDeviceToken(pollCtx, hc, consoleURL, auth.DeviceCode, auth.PollInterval(), auth.Lifetime())
	if err != nil {
		return "", err
	}
	return key, nil
}

// deviceCallTimeout bounds the single authorize call: the global per-call timeout when
// positive, else a sane default.
func deviceCallTimeout(timeout time.Duration) time.Duration {
	if timeout > 0 {
		return timeout
	}
	return client.DeviceClientTimeout
}

// readKeyStdin reads the key `whisper login -` was given on stdin: the first non-blank line,
// trimmed. A key is short, so the read is bounded; nothing it reads is ever echoed back.
func readKeyStdin(r io.Reader) (string, error) {
	raw, err := io.ReadAll(io.LimitReader(r, 4097))
	if err != nil {
		return "", usageErr("could not read the key from stdin: %v", err)
	}
	if len(raw) > 4096 {
		return "", usageErr("what came on stdin is too long to be an API key")
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if k := strings.TrimSpace(line); k != "" {
			return k, nil
		}
	}
	return "", usageErr("no key on stdin - usage: echo {key} | whisper login - (%s)", keyAdvice())
}

// saveGivenKey is saveAndVerify for a key a person or a script gave us: a word that does not have
// the form of a key is refused before anything is written, and it is not repeated, because it may
// be a key with a mistake in it. A key the console just issued does not come through here.
func saveGivenKey(key string) error {
	if key != "" && !client.LooksLikeKey(key) {
		return usageErr("that is not an API key, so nothing was changed (a key has 20 to 256 characters and no spaces, and usually begins with whisper_live_; %s)", keyAdvice())
	}
	return saveKey(key, false)
}

// saveAndVerify saves a key the console just issued. It is shown once, so it is saved even when
// the key it replaces cannot be kept; the run says so.
func saveAndVerify(key string) error { return saveKey(key, true) }

// saveKey writes the key to the key file (mode 600), or with --keychain to the login
// keychain, and verifies it with a quick op:list. A saved-but-unverified key is still saved
// (fail-soft) - verification failure is reported but is not fatal.
func saveKey(key string, issued bool) error {
	if key == "" {
		return usageErr("no key supplied - usage: whisper login <key> (%s)", keyAdvice())
	}
	path := g.keyFile
	if path == "" {
		path = client.DefaultKeyFile()
	}
	ev := loginEvent{Event: "signed_in", Store: "key-file"}
	stored := false
	if lo.keychain {
		removed, err := storeInKeychain(key, path)
		if err == nil {
			stored = true
			ev.Store, ev.KeyFileRemoved = "keychain", removed
			fmt.Fprintln(os.Stderr, "whisper: key saved to your login keychain")
			if removed {
				fmt.Fprintf(os.Stderr, "whisper: removed the old key file %s\n", path)
			}
		} else {
			// The keychain would not take it. A key that was just minted must not be lost, so
			// it goes to the key file instead and the run says so (and keeps exit 0).
			ev.Warning, ev.Message = "keychain_unavailable", err.Error()
			fmt.Fprintf(os.Stderr, "whisper: %v; keeping the key in the key file instead\n", err)
		}
	}
	if !stored {
		kept, err := "", error(nil)
		if heldAgentKey(path) == "" { // an enrolled host's own agent key has its place in agent-key already
			kept, err = client.KeepReplacedKey(path, key)
		}
		switch {
		case err != nil && !issued:
			return fmt.Errorf("another key is saved in %s and could not be kept, so it was not replaced: %w", path, err)
		case err != nil:
			fmt.Fprintf(os.Stderr, "whisper: another API key was saved here: it is replaced, and could not be kept: %v\n", err)
		case kept != "":
			fmt.Fprintf(os.Stderr, "whisper: another API key was saved here: it is kept in %s\n", kept)
			if client.ReplacedKeyOpen(kept) {
				fmt.Fprintf(os.Stderr, "whisper: other accounts may be able to read %s, and this run could not change that; remove it if you do not need it\n", kept)
			}
		}
		if err := client.SaveKey(path, key); err != nil {
			return fmt.Errorf("could not save the key to %s: %w", path, err)
		}
		fmt.Fprintf(os.Stderr, "whisper: key saved to %s\n", path)
	}

	// Verify (fail-soft: a saved-but-unverified key is still saved).
	c := client.New(client.Config{
		ControlURL: g.controlURL,
		Cred:       client.Credential{Value: key, Source: client.SourceFile},
		Timeout:    g.timeout,
	})
	cx, cancel := ctx()
	defer cancel()
	if _, err := accountListing(c, cx); err != nil {
		fmt.Fprintln(os.Stderr, "whisper: saved - but the control plane didn't accept it yet (check the key / connectivity)")
		lo.emit(ev)
		return nil
	}
	ev.Verified = true
	lo.emit(ev)
	fmt.Fprintln(os.Stderr, "whisper: key saved and verified")
	return nil
}

// --- the login keychain ------------------------------------------------

// keychainSupported and loginKeychain are seams: a test on any OS stands in an in-memory
// keychain. In production the item is the login keychain's API-key item, which only
// /usr/bin/security is trusted to read: encrypted at rest, readable by the user's own
// processes without a prompt, never protected from them.
var (
	keychainSupported = keychain.Supported
	loginKeychain     = keychain.Default
)

// storeInKeychain writes key to the login keychain and, once it reads back, removes the key
// file at path so the Mac holds the key in one place. It reports whether a file was removed.
// A failed write leaves the earlier keychain item and the key file as they were. A key file
// that cannot be removed is an error: the point is that it is gone. For the same reason another
// key that was here is replaced without a copy, and a copy of an earlier one goes; the run says both.
func storeInKeychain(key, path string) (bool, error) {
	cx, cancel := context.WithTimeout(context.Background(), keychainCallBudget)
	defer cancel()
	defer client.ForgetKeychainRead()
	item, _ := loginKeychain().Read(cx)
	file, _ := secfile.ReadFileTrusted(path)
	if err := loginKeychain().Write(cx, key); err != nil {
		return false, fmt.Errorf("could not keep the key in your login keychain: %w", err)
	}
	for _, old := range []string{item, strings.TrimSpace(string(file))} {
		if old != key && client.LooksLikeKey(old) {
			fmt.Fprintln(os.Stderr, "whisper: another API key was saved here: it is replaced, and no copy of it is kept")
			break
		}
	}
	copied := client.ReplacedKeyFile(path)
	switch err := secfile.Remove(copied); {
	case err == nil:
		fmt.Fprintf(os.Stderr, "whisper: removed %s, a key that was replaced before\n", copied)
	case !errors.Is(err, os.ErrNotExist):
		return false, fmt.Errorf("the key is in your login keychain, but an earlier one in %s could not be removed: %w", copied, err)
	}
	switch err := secfile.Remove(path); {
	case err == nil:
		return true, nil
	case errors.Is(err, os.ErrNotExist):
		return false, nil
	default:
		return false, fmt.Errorf("the key is in your login keychain, but the old key file %s could not be removed: %w", path, err)
	}
}

// keychainCallBudget bounds one keychain step. No read prompts (the item trusts the tool
// that reads it), but a locked keychain may ask to be unlocked during a write.
const keychainCallBudget = 2 * time.Minute

// migrateKeyFile moves an existing key file into the login keychain with no sign-in: the
// first run of the Whisper app on a Mac that signed in from the terminal before.
func migrateKeyFile() error {
	path := g.keyFile
	if path == "" {
		path = client.DefaultKeyFile()
	}
	raw, err := secfile.ReadFileTrusted(path)
	if errors.Is(err, os.ErrNotExist) {
		return usageErr("no key file at %s to move into the keychain; sign in with 'whisper login --keychain'", path)
	}
	if err != nil {
		return fmt.Errorf("could not read the key file %s: %w", path, err)
	}
	key := strings.TrimSpace(string(raw))
	if key == "" {
		return usageErr("the key file %s is empty; sign in with 'whisper login --keychain'", path)
	}
	removed, err := storeInKeychain(key, path)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "whisper: moved the key from %s into your login keychain\n", path)
	lo.emit(loginEvent{Event: "migrated", Store: "keychain", KeyFileRemoved: removed})
	return nil
}

// --- machine-readable sign-in (--json) ---------------------------------------------------

// loginOptions is one login run's choices. It is package state, like g, set at the top of
// RunE and cleared when it returns.
type loginOptions struct {
	keychain  bool
	noBrowser bool
	json      bool
	out       io.Writer
}

var lo loginOptions

// loginEvent is one line of `whisper login --json`. It never carries the API key or the
// device_code; the user code is the half meant to be shown.
type loginEvent struct {
	Event           string `json:"event"`
	UserCode        string `json:"user_code,omitempty"`
	VerificationURI string `json:"verification_uri,omitempty"`
	OpenURL         string `json:"open_url,omitempty"`
	ExpiresIn       int    `json:"expires_in,omitempty"`
	Interval        int    `json:"interval,omitempty"`
	Store           string `json:"store,omitempty"`
	KeyFileRemoved  bool   `json:"key_file_removed,omitempty"`
	Verified        bool   `json:"verified,omitempty"`
	KeychainRemoved bool   `json:"keychain_item_removed,omitempty"`
	// Warning names a step that degraded without failing the run: "keychain_unavailable"
	// when --keychain could not store the key and it went to the key file instead.
	Warning string `json:"warning,omitempty"`
	Code    string `json:"code,omitempty"`
	Message string `json:"message,omitempty"`
}

func (o loginOptions) emit(ev loginEvent) {
	if !o.json || o.out == nil {
		return
	}
	b, err := json.Marshal(ev)
	if err != nil {
		return
	}
	_, _ = o.out.Write(append(b, '\n'))
}

// emitError reports a failed run as its last line, with a stable code the app can branch on.
func (o loginOptions) emitError(err error) {
	code := "failed"
	var pe *client.ProblemError
	var ue *usageError
	switch {
	case errors.As(err, &pe) && pe.Status == 410:
		code = "expired"
	case errors.As(err, &pe) && pe.Status == 408:
		code = "timeout"
	case errors.As(err, &ue):
		code = "usage"
	}
	o.emit(loginEvent{Event: "error", Code: code, Message: err.Error()})
}

// --- config ----------------------------------------------------------------------

func newConfigCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "config",
		Short: "Show the resolved configuration (endpoints + which key source is in effect)",
		Long: "Print the effective configuration: the control/monitor/RDAP endpoints and WHICH\n" +
			"rung of the key ladder is providing the credential - so an operator can see at a\n" +
			"glance what the CLI will use (zero-config clarity). The key value is NEVER printed.",
		Args: cobraNoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			opts := client.KeyLadderOptions{
				FlagKey:       g.key,
				FlagBearer:    g.bearer,
				KeyFile:       g.keyFile,
				AllowEnv:      true,
				AllowFile:     true,
				AllowKeychain: true,
			}
			cred, _ := client.ResolveCredential(opts)
			keyFile := g.keyFile
			if keyFile == "" {
				keyFile = client.DefaultKeyFile()
			}
			cfg := map[string]any{
				"control_url": orVal(g.controlURL, client.DefaultControl()),
				"monitor_url": orVal(g.monitorURL, client.DefaultMonitorURLs()[0]),
				"rdap_url":    orVal(g.rdapURL, client.DefaultRDAPBase()),
				"console_url": orVal(g.consoleURL, client.DefaultConsoleURL),
				"key_file":    keyFile,
				"key_source":  string(cred.Source),
				"key_present": !cred.IsZero(),
				"auth_scheme": authScheme(cred),
				"version":     Version,
			}
			// Named only when there IS one, so an unmanaged host's output is unchanged and
			// a managed one explains itself: without this row, an operator seeing a
			// control_url that is not the default has no way to tell why.
			if activeSysPolicy.Origin != "" {
				cfg["managed_policy"] = activeSysPolicy.Origin
			}
			// Named only when the switch is set, like managed_policy, so a key_source of none
			// beside a key file that is right there explains itself.
			if client.KeyFileDisabled() {
				cfg["key_file_read"] = false
			}
			if g.jsonOut {
				emitJSONValue(cfg)
				return nil
			}
			rows := [][]string{
				{"control_url", cfg["control_url"].(string)},
				{"monitor_url", cfg["monitor_url"].(string)},
				{"rdap_url", cfg["rdap_url"].(string)},
				{"console_url", cfg["console_url"].(string)},
				{"key_file", cfg["key_file"].(string)},
				{"key_source", cfg["key_source"].(string)},
				{"key_present", fmt.Sprintf("%v", cfg["key_present"])},
				{"auth_scheme", cfg["auth_scheme"].(string)},
				{"version", cfg["version"].(string)},
			}
			if p, ok := cfg["managed_policy"].(string); ok {
				rows = append(rows, []string{"managed_policy", p})
			}
			if _, ok := cfg["key_file_read"]; ok {
				rows = append(rows, []string{"key_file_read", "false (" + client.NoKeyFileEnv + " is set)"})
			}
			printTable([]string{"SETTING", "VALUE"}, rows)
			return nil
		},
	}
	return cmd
}

func authScheme(c client.Credential) string {
	if c.IsZero() {
		return "none"
	}
	if c.Bearer {
		return "Authorization: Bearer"
	}
	return "X-API-Key"
}

// privilegedNoBrowserNote is what login says when it will not open a browser because the process
// holds more than its user's reach. That is root, a Linux process holding only capabilities, or on
// Windows an elevated token or LocalSystem, none of which is necessarily root, so the note says
// "elevated rights" rather than naming root.
const privilegedNoBrowserNote = "whisper: running with elevated rights, so no browser is opened - open the URL above in your own session"
