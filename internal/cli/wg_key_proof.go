// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"strings"
	"time"

	"github.com/whisper-sec/whisper-cli/internal/client"
	"github.com/whisper-sec/whisper-cli/internal/kel"
)

// proveWgKey adds to a connect that names this host's WireGuard key the proof that this host holds
// it. Without a key pair, an API key or a match between the two it adds nothing, and the service
// treats the connect as it does one from a client older than the proof.
func proveWgKey(args map[string]any, keys *connectKeys, apiKey string, now time.Time) {
	stripWgKeyProof(args) // a renewal or a resend never carries an older one
	if keys == nil || keys.wg == nil || keys.wgProofUnread || strings.TrimSpace(apiKey) == "" {
		return
	}
	if pub, _ := args["public_key"].(string); pub == "" || pub != keys.wg.PublicKeyBase64 {
		return
	}
	window := now.Unix() / 300
	proof, err := keys.wg.ProvePossession(kel.BirthCallerKey(apiKey), window)
	if err != nil {
		debugf("no possession proof for the WireGuard key: %v", err)
		return
	}
	args["public_key_proof"] = proof
	args["public_key_proof_window"] = window
}

func stripWgKeyProof(args map[string]any) bool {
	_, had := args["public_key_proof"]
	delete(args, "public_key_proof")
	delete(args, "public_key_proof_window")
	return had
}

// dropWgKeyProof answers a 400 about the proof itself, reporting whether there was one to drop: a
// service older than it, which refuses an argument it does not read, or one this host's clock is
// too far off for. The connect goes again without it, and what a connect without a proof may do
// stays the service's decision.
func dropWgKeyProof(perr error, args map[string]any, keys *connectKeys) bool {
	pe, ok := client.AsProblem(perr)
	if !ok || pe.Status != 400 || args["public_key_proof"] == nil {
		return false
	}
	invalid := problemCode(pe) == "WG_KEY_PROOF_INVALID"
	if !invalid && !strings.Contains(pe.Detail+" "+pe.Title, "public_key_proof") {
		return false
	}
	if !invalid && keys != nil {
		keys.wgProofUnread = true // the same service refuses the next renewal's too
	}
	return stripWgKeyProof(args)
}
