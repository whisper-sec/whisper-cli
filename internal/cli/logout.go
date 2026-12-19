// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/whisper-sec/whisper-cli/internal/client"
)

// newLogoutCmd signs this computer out: the login-keychain item goes (on macOS) and so does
// the key file, wherever the key was kept. Afterwards every command is keyless: the keyless
// checks still work and the control plane asks for a key again. Signing out twice is fine.
func newLogoutCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "logout",
		Short: "Sign out: remove the saved API key (login keychain and key file)",
		Long: "Remove the API key this computer keeps: the item in your macOS login keychain and\n" +
			"the key file (~/.config/whisper/key, or --key-file). A key you pass with --key or in\n" +
			"WHISPER_API_KEY is yours to unset; logout says so when one is still in effect. The key\n" +
			"itself stays valid at the console until you revoke it there.\n\n" +
			"  whisper logout\n" +
			"  whisper logout --json   # one JSON object on stdout (the Whisper app reads it)",
		Args: cobraNoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			lo = loginOptions{json: g.jsonOut, out: cmd.OutOrStdout()}
			defer func() { lo = loginOptions{} }()
			ev := loginEvent{Event: "signed_out"}
			var kcErr error

			if keychainSupported() {
				cx, cancel := context.WithTimeout(context.Background(), keychainCallBudget)
				defer cancel()
				// Delete reports its own outcome; the secret is never read just to say whether
				// there was one.
				removed, err := loginKeychain().Delete(cx)
				client.ForgetKeychainRead()
				if err != nil {
					// The key file still goes: a locked keychain must not keep the other copy too.
					kcErr = fmt.Errorf("could not remove the key from your login keychain: %w", err)
				}
				ev.KeychainRemoved = removed
			}

			path := g.keyFile
			if path == "" {
				path = client.DefaultKeyFile()
			}
			switch err := os.Remove(path); {
			case err == nil:
				ev.KeyFileRemoved = true
			case !errors.Is(err, os.ErrNotExist):
				lo.emitError(err)
				return fmt.Errorf("could not remove the key file %s: %w", path, err)
			}
			if kcErr != nil {
				if ev.KeyFileRemoved {
					fmt.Fprintf(os.Stderr, "whisper: removed %s\n", path)
				}
				lo.emitError(kcErr)
				return kcErr
			}

			switch {
			case ev.KeychainRemoved && ev.KeyFileRemoved:
				fmt.Fprintf(os.Stderr, "whisper: signed out (removed the key from your login keychain and %s)\n", path)
			case ev.KeychainRemoved:
				fmt.Fprintln(os.Stderr, "whisper: signed out (removed the key from your login keychain)")
			case ev.KeyFileRemoved:
				fmt.Fprintf(os.Stderr, "whisper: signed out (removed %s)\n", path)
			default:
				fmt.Fprintln(os.Stderr, "whisper: already signed out (no saved key)")
			}
			if g.key != "" {
				fmt.Fprintln(os.Stderr, "whisper: --key still supplies a key to this command line")
			} else if os.Getenv("WHISPER_API_KEY") != "" || os.Getenv("WHISPER_KEY") != "" {
				fmt.Fprintln(os.Stderr, "whisper: a key is still set in your environment (WHISPER_API_KEY / WHISPER_KEY); unset it to be fully keyless")
			}
			lo.emit(ev)
			return nil
		},
	}
}
