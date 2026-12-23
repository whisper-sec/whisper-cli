// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/whisper-sec/whisper-cli/internal/client"
	"github.com/whisper-sec/whisper-cli/internal/idkey"
)

// maxMessageBytes bounds a signed message. Its token, about four thirds of it plus the header,
// must stay under what `whisper verify --signature` reads (maxSignatureBytes).
const maxMessageBytes = 256 << 10

// `whisper sign message`: a short text signed with the agent's OWN identity key, the key held on
// this host, as a compact ES256 JWS. Anyone checks it with `whisper verify <agent> --signature`,
// keylessly, against the key the agent publishes in DNSSEC-signed DNS. No control-plane call is
// made: the key is local and the signature is local.
func newSignMessageCmd() *cobra.Command {
	var as, fqdn, out string
	cmd := &cobra.Command{
		Use:   "message [text|-] --as <address>",
		Short: "Sign a text message with your agent's own identity key (compact ES256 JWS)",
		Long: "Sign a short text with the identity key this host holds for an agent, and print a\n" +
			"compact ES256 JWS. The payload names the signer (its /128 and, with --fqdn, its name)\n" +
			"and the kid, and carries the time and the message; the exact payload is printed on\n" +
			"stderr before the token, so you see precisely what you signed.\n\n" +
			"Anyone can check it, with no API key:\n" +
			"  whisper verify {address} --signature {file}\n\n" +
			"With no text, or with -, the message is read from stdin. For a file or binary content\n" +
			"use `whisper sign file`.",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			msg, err := readMessage(args)
			if err != nil {
				return &client.ProblemError{Status: 400, Detail: err.Error()}
			}
			sm, err := signMessage(as, fqdn, msg, time.Now())
			if err != nil {
				return err
			}
			return emitSignedMessage(sm, out, as)
		},
	}
	cmd.Flags().StringVar(&as, "as", "", "the agent to sign as: its /128 (the handle its identity key is held under)")
	cmd.Flags().StringVar(&fqdn, "fqdn", "", "also name the signer by its agent FQDN in the payload")
	cmd.Flags().StringVarP(&out, "out", "o", "", "write the token here instead of stdout")
	return cmd
}

// readMessage takes the message from the argument, or from stdin when there is none or it is -.
func readMessage(args []string) (string, error) {
	if len(args) == 1 && args[0] != "-" {
		if len(args[0]) > maxMessageBytes {
			return "", fmt.Errorf("the message is larger than %d KiB; sign a file with `whisper sign file`", maxMessageBytes>>10)
		}
		return args[0], nil
	}
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, maxMessageBytes+1))
	if err != nil {
		return "", fmt.Errorf("read the message from stdin: %w", err)
	}
	if len(raw) > maxMessageBytes {
		return "", fmt.Errorf("the message is larger than %d KiB; sign a file with `whisper sign file`", maxMessageBytes>>10)
	}
	return string(raw), nil
}

// signMessage loads the identity key held for the agent and signs msg as it. The handle is the
// agent's /128, which is also the address claim; a handle that is not an address is accepted
// when --fqdn names the signer, since the key file is still found by it.
func signMessage(as, fqdn, msg string, now time.Time) (*idkey.SignedMessage, error) {
	as = strings.TrimSpace(as)
	if as == "" {
		return nil, &client.ProblemError{Status: 400, Detail: "--as <address> is required: the agent whose" +
			" identity key signs (see `whisper list` for your agents' addresses)"}
	}
	if strings.TrimSpace(msg) == "" {
		return nil, &client.ProblemError{Status: 400, Detail: "the message is empty; give the text as an" +
			" argument or on stdin"}
	}
	claims := idkey.MessageClaims{Signer: fqdn, IssuedAt: now.Unix(), Message: msg}
	if a, err := netip.ParseAddr(as); err == nil {
		if !a.Is6() || a.Is4In6() || a.Zone() != "" {
			return nil, &client.ProblemError{Status: 400, Detail: fmt.Sprintf("%q is not an agent's IPv6"+
				" address; an agent signs as its /128", as)}
		}
		claims.Address = a.String()
	} else if strings.TrimSpace(fqdn) == "" {
		return nil, &client.ProblemError{Status: 400, Detail: fmt.Sprintf("%q is not an address; name the"+
			" agent by its /128, or add --fqdn so the payload names its signer", as)}
	}
	kp, err := loadIdentity(as)
	if err != nil || kp == nil {
		return nil, &client.ProblemError{Status: 404, Detail: fmt.Sprintf("this host holds no identity key"+
			" for %s; the key is created when the agent connects on this machine (`whisper connect`),"+
			" and a hosted agent's key is held by Whisper, so sign with `whisper sign file` instead", as)}
	}
	sm, err := idkey.SignMessageAs(kp, claims)
	if err != nil {
		return nil, &client.ProblemError{Status: 400, Detail: strings.TrimPrefix(err.Error(), "idkey: ")}
	}
	return sm, nil
}

// emitSignedMessage writes the token (stdout, or --out) and shows the exact signed payload on
// stderr. With --json, stdout carries one object (token, payload, kid, store) instead of the bare
// token; --out still receives the token.
func emitSignedMessage(sm *idkey.SignedMessage, out, as string) error {
	target := strings.TrimSpace(out)
	toFile := target != "" && target != "-"
	if toFile {
		if err := writeNamedOutput(target, []byte(sm.Token+"\n")); err != nil {
			return fmt.Errorf("write %s: %w", target, err)
		}
	}
	if g.jsonOut {
		emitJSONValue(map[string]any{"token": sm.Token, "payload": string(sm.Payload), "kid": sm.Kid,
			"store": sm.Store})
		return nil
	}
	if !g.quiet {
		fmt.Fprintf(os.Stderr, "whisper: signed with the %s-held key %s, over exactly these bytes:\n%s\n",
			sm.Store, sm.Kid, sm.Payload)
	}
	if !toFile {
		fmt.Fprintln(os.Stdout, sm.Token)
		return nil
	}
	if !g.quiet {
		fmt.Fprintf(os.Stderr, "whisper: token -> %s\n         verify (no key): whisper verify %s --signature %s\n",
			target, strings.TrimSpace(as), target)
	}
	return nil
}
