// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"fmt"
	"io"
	"net/netip"
	"strings"

	"github.com/spf13/cobra"

	"github.com/whisper-sec/whisper-cli/internal/client"
	"github.com/whisper-sec/whisper-cli/internal/trustverify"
)

// newIdentityRecordCmd prints an identity's public record: its five
// published key records and its RDAP object, each with the DNSSEC state this computer worked
// out, its issuance and revocation chain in the transparency log with the inclusion proof, and
// the live ledger checkpoint with the claim and the witness count the ledger itself states.
// Keyless: everything read is public, and nothing is taken from the service on trust.
func newIdentityRecordCmd() *cobra.Command {
	var agentFile, resolver string
	cmd := &cobra.Command{
		Use:   "record [address|name|agent]",
		Short: "The identity's public record, each part checked on this computer; no API key needed",
		Long: "Read what anyone can check about an identity and check each part here:\n\n" +
			"  records       DANE (TLSA), S/MIME (SMIMEA), OpenPGP (OPENPGPKEY), SSH (SSHFP) and the\n" +
			"                agent key (_whisper-agentkey TXT), each validated from the DNSSEC root\n" +
			"  rdap          the RDAP objects of the address and the name, held against DNSSEC\n" +
			"  transparency  the issuance and revocation chain, its signature and its inclusion proof\n" +
			"  checkpoint    the live ledger checkpoint: signature, the ledger's own claim, witnesses\n\n" +
			"Each part is validated, absent (DNSSEC proves none is published), failed or unchecked.\n" +
			"A checkpoint whose signing key DNSSEC did not anchor reads \"Key not anchored\", never\n" +
			"validated: it verified only under the key the service publishes itself.\n" +
			"With no argument it is this computer's identity (the agent file). The resolver only\n" +
			"carries the lookups; validation is local. Exit 0 whenever a record was read: the states\n" +
			"in it are the verdict.\n\n" +
			"  whisper identity record\n" +
			"  whisper identity record {address} --json",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			target := ""
			if len(args) == 1 {
				target = strings.TrimSpace(args[0])
			}
			target, err := recordTarget(target, agentFile)
			if err != nil {
				return err
			}
			rdapBase := strings.TrimSpace(g.rdapURL)
			if rdapBase == "" {
				rdapBase = client.DefaultRDAPBase()
			}
			cx, cancel := ctx()
			defer cancel()
			rec, err := trustverify.ReadPublicRecord(cx, target, trustverify.Options{
				RDAPBase:     rdapBase,
				ResolverAddr: strings.TrimSpace(resolver),
			})
			if err != nil {
				return &client.ProblemError{Status: 400, Detail: err.Error()}
			}
			if g.jsonOut {
				emitJSONValue(rec)
				return nil
			}
			renderPublicRecord(cmd.OutOrStdout(), rec)
			return nil
		},
	}
	cmd.Flags().StringVar(&agentFile, "agent-file", "", "override the agent file (default ~/.config/whisper/agent)")
	cmd.Flags().StringVar(&resolver, "resolver", "", "DNS resolver to fetch records through (validation is local)")
	return cmd
}

// recordTarget is what to read: an address or a name as given (both public, no key), or for an
// agent id the address the account holds, or with nothing given this computer's identity.
func recordTarget(target, agentFile string) (string, error) {
	if target != "" {
		if _, err := netip.ParseAddr(target); err == nil || strings.Contains(target, ".") {
			return target, nil
		}
	}
	c, err := resolveClient(false, false)
	if err != nil {
		return "", err
	}
	addr, err := selectedIdentityAddr(c, target, agentFile, "whisper identity record {address}")
	if err != nil {
		return "", err
	}
	return addr.String(), nil
}

// recordStateWord is the one word a state is shown as, the card's own words. An unanchored
// checkpoint reads "Key not anchored", never "Passed".
func recordStateWord(state string) string {
	switch state {
	case trustverify.RecordValidated:
		return "Passed"
	case trustverify.RecordFailed:
		return "Failed"
	case trustverify.RecordUnanchored:
		return "Key not anchored"
	case trustverify.RecordAbsent:
		return "None published"
	default:
		return "Not checked"
	}
}

// recordKindWords names each record kind the way the card does.
func recordKindWords(kind string) string {
	switch kind {
	case "dane":
		return "Key pin (DANE)"
	case "smime":
		return "Mail key (S/MIME)"
	case "openpgp":
		return "OpenPGP key"
	case "ssh":
		return "SSH fingerprint"
	case "agent_key":
		return "Agent key"
	}
	return kind
}

func renderPublicRecord(w io.Writer, rec *trustverify.PublicRecord) {
	fmt.Fprintf(w, "%s  %s\n", rec.FQDN, rec.Address)
	fmt.Fprintf(w, "checked %s through %s (validation is local)\n\n", rec.CheckedAt, rec.Resolver)
	rows := [][]string{{"Name signed from the root", recordStateWord(rec.Name.State), "", rec.Name.Detail}}
	for _, r := range rec.Records {
		value := strings.Join(r.Values, "\n")
		if value == "" {
			value = r.Detail
		}
		rows = append(rows, []string{recordKindWords(r.Kind), recordStateWord(r.State), r.Owner + " " + r.Type, value})
	}
	rows = append(rows, []string{"Registry record (RDAP)", recordStateWord(rec.RDAP.State), rec.RDAP.URL, rec.RDAP.Detail})
	printTableTo(w, []string{"RECORD", "STATE", "WHERE", "VALUE"}, rows)

	fmt.Fprintf(w, "\nPublic record  %s\n", recordStateWord(rec.Transparency.State))
	for _, e := range rec.Transparency.Events {
		fmt.Fprintf(w, "  %s  %s\n", e.Time, e.Action)
	}
	fmt.Fprintf(w, "  inclusion: %s (%d leaf/leaves in a tree of %d)\n", recordStateWord(rec.Transparency.Inclusion),
		rec.Transparency.IncludedLeaves, rec.Transparency.TreeSize)
	if rec.Transparency.Inclusion != trustverify.RecordValidated && rec.Transparency.Detail != "" {
		fmt.Fprintf(w, "    %s\n", rec.Transparency.Detail)
	}
	cp := rec.Checkpoint
	claim := cp.Claim
	if claim == "" {
		claim = "(the ledger stated no claim)"
	}
	fmt.Fprintf(w, "  checkpoint: %s, tree of %d\n", recordStateWord(cp.State), cp.TreeSize)
	if cp.State != trustverify.RecordValidated && cp.Detail != "" {
		fmt.Fprintf(w, "    %s\n", cp.Detail)
	}
	fmt.Fprintf(w, "  The ledger says: %q  Witnesses: %d\n", claim, cp.Cosigners)
	if cp.Cosigners != cp.CosignersVerified {
		fmt.Fprintf(w, "  %d of the %d cosignature(s) are from independent witnesses verified here\n",
			cp.CosignersVerified, cp.Cosigners)
	}
}
