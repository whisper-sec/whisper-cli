// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"fmt"
	"net/netip"
	"net/url"
	"strings"

	"github.com/spf13/cobra"

	"github.com/whisper-sec/whisper-cli/internal/client"
)

// identityShare is what `whisper identity share` hands over: the card a person copies or sends.
// Every field is public: the address, the names DNS already publishes, and a link anyone can
// open to run the keyless check themselves. No key, no tenant secret.
type identityShare struct {
	Address   string `json:"address"`
	Name      string `json:"name"`
	FQDN      string `json:"fqdn"`
	Reverse   string `json:"reverse"`
	State     string `json:"state"`
	VerifyURL string `json:"verify_url"`
	Text      string `json:"text"`
}

func newIdentityShareCmd() *cobra.Command {
	var agentFile string
	cmd := &cobra.Command{
		Use:   "share [agent|address]",
		Short: "A card for this identity that anyone can check: address, name and a verify link",
		Long: "Print a short card for an identity, to copy or send: its address, its name and a link\n" +
			"that runs the keyless verify-identity check for whoever opens it. With no argument it is\n" +
			"this computer's agent (the agent file). The check behind the card is keyless, so it works\n" +
			"signed out; a name or agent id needs a key to look up its address. The link points at\n" +
			"the same verify endpoint this run used, so a --verify-url override goes on the card too.\n\n" +
			"  whisper identity share\n" +
			"  whisper identity share {address} --json",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			target := ""
			if len(args) == 1 {
				target = strings.TrimSpace(args[0])
			}
			c, err := resolveClient(false, false)
			if err != nil {
				return err
			}
			addr, err := selectedIdentityAddr(c, target, agentFile, "whisper identity share {address}")
			if err != nil {
				return err
			}
			cx, cancel := ctx()
			defer cancel()
			v, _, status, verr := c.VerifyIdentity(cx, addr.String())
			share := buildIdentityShare(addr, verifyBase(), v, status, verr)
			if g.jsonOut {
				emitJSONValue(share)
				return nil
			}
			fmt.Fprintln(cmd.OutOrStdout(), share.Text)
			return nil
		},
	}
	cmd.Flags().StringVar(&agentFile, "agent-file", "", "override the agent file (default ~/.config/whisper/agent)")
	return cmd
}

// verifyBase is the verify-identity endpoint this run checks against, so the link on the card
// runs the same check this command just ran.
func verifyBase() string {
	if u := strings.TrimRight(strings.TrimSpace(g.verifyURL), "/"); u != "" {
		return u
	}
	return client.DefaultRDAPBase()
}

// buildIdentityShare assembles the card. The state is what the check said at this moment:
// verified, unverified, or unknown when the check could not run; the text never claims more
// than the state, and the link lets the reader see for themselves either way.
func buildIdentityShare(addr netip.Addr, base string, v *client.VerifyVerdict, status int, verr error) identityShare {
	s := identityShare{
		Address:   addr.String(),
		Reverse:   panelReverseName(addr.String()),
		VerifyURL: strings.TrimRight(base, "/") + "/verify-identity/" + url.PathEscape(addr.String()),
		State:     panelUnknown,
	}
	// Only an answer the check gave about the address (200, or 404 for "not an agent") grades
	// it; a 5xx or any other status is the check failing to run, which is unknown, never an
	// accusation.
	if verr == nil && v != nil && (status == 200 || status == 404) {
		s.FQDN = trimDot(v.FQDN)
		s.Name = panelFirstLabel(s.FQDN)
		s.State = panelUnverified
		if status == 200 && v.IsWhisperAgent && v.DaneOK {
			s.State = panelVerified
		}
	}
	who := s.Address
	if s.FQDN != "" {
		who = s.FQDN + " (" + s.Address + ")"
	}
	switch s.State {
	case panelVerified:
		s.Text = who + " is a Whisper agent: its reverse DNS, forward name and DNSSEC-pinned key agreed just now. Check it yourself: " + s.VerifyURL
	case panelUnverified:
		s.Text = who + " did not pass the Whisper identity check just now. See what the check says: " + s.VerifyURL
	default:
		s.Text = who + " could not be checked just now. Run the Whisper identity check yourself: " + s.VerifyURL
	}
	return s
}
