// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/whisper-sec/whisper-cli/internal/rulepack"
	"github.com/whisper-sec/whisper-cli/internal/secfile"
)

// rulepack.go is the publisher's half of the central rule channel. The
// signing key lives with the operator, never on the control plane: a pack is
// signed here, offline, and the sensors trust the key through the
// installation's DNSSEC-signed _whisper-rulepack TXT record (or a pinned
// copy). A compromised control plane can therefore withhold a pack, never
// forge one. Sensors pull nothing until their config opts in: the channel is
// off by default.

// packEffect is what a pack does to the rules a host ships with.
type packEffect struct {
	loaded, foreign            int
	overrides, disables, skips []string
}

// inspectPack loads a pack's files the way a host would and reports the effect.
// It is nil in a build without the rule engine, which cannot tell.
var inspectPack func(files map[string][]byte) packEffect

func newRulePackCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "rulepack",
		Short: "Build and sign the rule pack your sensors run (Sigma rules and watch profiles)",
		Long: "One signed pack carries your Sigma rules (sigma/*.yml) and ransomware watch\n" +
			"profiles (watch/*.json) under one version, so every sensor reports the same\n" +
			"number when it runs the same rules.\n\n" +
			"  whisper rulepack keygen --out rulepack.key     make a signing key, print the DNS record\n" +
			"  whisper rulepack sign ./pack --account {tenant}  sign a directory into pack.json\n\n" +
			"  whisper rulepack register {public-key}         let that key publish for your account\n" +
			"  whisper rulepack publish pack.json             hand the pack to your sensors\n" +
			"  whisper rulepack hosts                         which hosts run it, and which do not\n\n" +
			"The key never leaves your machine. Sensors trust it through the\n" +
			"_whisper-rulepack TXT record keygen prints (published in your DNSSEC-signed zone),\n" +
			"or through \"sensor\":{\"rulepack\":{\"keys\":[...]}} in their config.\n\n" +
			"Sensors do not pull packs by default. Each one opts in with\n" +
			"\"sensor\":{\"rulepack\":{\"enabled\":true,\"keys\":[...]}} (or \"zone\" in place of \"keys\").",
	}
	cmd.AddCommand(newRulePackKeygenCmd(), newRulePackSignCmd())
	addRuleChannelCmds(cmd, ruleChannel{kind: "rulepack", what: "rule pack",
		waitNote: "An agent whose sensor has\nnever asked is shown and not counted, because it may have no sensor."})
	return asParent(cmd)
}

func newRulePackKeygenCmd() *cobra.Command {
	var out, zone string
	cmd := &cobra.Command{
		Use:   "keygen",
		Short: "Make an Ed25519 rule-pack signing key and print its DNS record",
		Args:  cobraNoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runRulePackKeygen(cmd.OutOrStdout(), out, zone)
		},
	}
	cmd.Flags().StringVar(&out, "out", "rulepack.key", "where to write the private key (PEM, mode 0600; refuses to overwrite)")
	cmd.Flags().StringVar(&zone, "zone", "", "your DNSSEC-signed zone, to print the full record name (default: a placeholder)")
	return cmd
}

func runRulePackKeygen(w io.Writer, out, zone string) error {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	// secfile, not os: a mode closes nothing on Windows, and this file is the signing key.
	f, err := secfile.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("%s already exists; refusing to overwrite a signing key (pick another --out)", out)
	}
	if err != nil {
		return err
	}
	if err := pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: der}); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return err
	}
	b64 := base64.StdEncoding.EncodeToString(spki)
	owner := "_whisper-rulepack.{your-zone}."
	if z := strings.TrimSuffix(strings.TrimSpace(zone), "."); z != "" {
		owner = "_whisper-rulepack." + z + "."
	}
	fmt.Fprintf(w, "signing key written to %s (key id %s)\n\n", out, rulepack.KeyID(pub))
	fmt.Fprintf(w, "Publish this record in your DNSSEC-signed zone:\n\n  %s IN TXT \"v=whisper1; k=ed25519; p=%s\"\n\n", owner, b64)
	fmt.Fprintf(w, "Or pin the key in a sensor's config:\n\n  \"sensor\": {\"rulepack\": {\"enabled\": true, \"keys\": [\"%s\"]}}\n\n", b64)
	fmt.Fprintf(w, "Sensors pull packs only once their config says \"enabled\": true beside a pinned key or a \"zone\".\n")
	return nil
}

func newRulePackSignCmd() *cobra.Command {
	var keyPath, out, account string
	var epoch, version uint64
	cmd := &cobra.Command{
		Use:   "sign <dir>",
		Short: "Sign a directory of sigma/*.yml and watch/*.json into a rule pack",
		Long: "Reads <dir>/sigma/*.yml|*.yaml and <dir>/watch/*.json and writes one signed pack.\n" +
			"--account names whose sensors may run it: the tenant `whisper whoami` prints. Sensors\n" +
			"of any other account refuse the pack, even when they trust the key.\n\n" +
			"The version defaults to the current time in Unix seconds, so a later pack is always\n" +
			"newer; sensors refuse a pack older than the one they run, and one dated more than\n" +
			"24 hours ahead.\n\n" +
			"The pack lists the shipped rules it replaces, the watch profiles it empties and the\n" +
			"new roles that take hosts from a shipped one, and signing prints them: a sensor\n" +
			"refuses a pack that does any of it without saying so.\n\n" +
			"The epoch outranks the version. Raise it when you replace the signing key, or to get\n" +
			"past a version published by mistake, and keep it there from then on.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runRulePackSign(cmd.OutOrStdout(), args[0], keyPath, out, rulepack.Release{Account: account, Epoch: epoch, Version: version, Published: time.Now()})
		},
	}
	cmd.Flags().StringVar(&keyPath, "key", "rulepack.key", "the signing key keygen wrote")
	cmd.Flags().StringVarP(&out, "out", "o", "pack.json", "where to write the signed pack")
	cmd.Flags().StringVar(&account, "account", "", "the account whose sensors may run the pack: the tenant that whisper whoami prints (required)")
	cmd.Flags().Uint64Var(&epoch, "epoch", 1, "the signing key's generation: a higher one is newer than any version of a lower one")
	cmd.Flags().Uint64Var(&version, "version", 0, "the pack version, in Unix seconds, at most 24 hours ahead (default: now)")
	return cmd
}

// runRulePackSign signs dir as r. A zero Version means the time in r.Published.
func runRulePackSign(w io.Writer, dir, keyPath, out string, r rulepack.Release) error {
	if strings.TrimSpace(r.Account) == "" {
		return errors.New("--account is required: the tenant `whisper whoami` prints, so no other account's sensors run this pack")
	}
	priv, err := readRulePackKey(keyPath)
	if err != nil {
		return err
	}
	files, err := collectRulePackFiles(dir)
	if err != nil {
		return err
	}
	if r.Version == 0 {
		r.Version = uint64(r.Published.Unix())
	}
	// What the pack switches off goes into the manifest: a sensor refuses one that
	// does it without saying so.
	var does packEffect
	if inspectPack != nil {
		does = inspectPack(files)
		if does.loaded == 0 && does.foreign == 0 {
			return fmt.Errorf("none of the %d file(s) in %s load: %s", len(files), dir, strings.Join(does.skips, "; "))
		}
	} else {
		fmt.Fprintln(w, "note: this build has no rule engine, so it did not check the rules or list what they replace; sign with the released binary for that")
	}
	r.Overrides, r.Disables = does.overrides, does.disables
	raw, err := rulepack.Sign(r, files, priv)
	if err != nil {
		return err
	}
	if len(raw) > rulepack.MaxPublishBytes {
		return fmt.Errorf("the signed pack is %d bytes and the control plane takes at most %d; leave out rules that ship with the sensor", len(raw), rulepack.MaxPublishBytes)
	}
	if err := os.WriteFile(out, raw, 0o644); err != nil {
		return err
	}
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	pub, _ := priv.Public().(ed25519.PublicKey)
	fmt.Fprintf(w, "signed v%d (epoch %d) for %s with key %s: %d file(s) -> %s\n", r.Version, r.Epoch, r.Account, rulepack.KeyID(pub), len(files), out)
	for _, n := range names {
		fmt.Fprintf(w, "  %s\n", n)
	}
	for _, l := range []struct {
		what string
		ids  []string
	}{
		{"replaces, or takes hosts from, what ships:", does.overrides},
		{"leaves with nothing to watch:", does.disables},
		{"will not load:", does.skips},
	} {
		for _, id := range l.ids {
			fmt.Fprintf(w, "note: %s %s\n", l.what, id)
		}
	}
	return nil
}

// readRulePackKey reads a PEM PKCS#8 Ed25519 private key.
func readRulePackKey(path string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading the signing key: %w (make one with `whisper rulepack keygen`)", err)
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, fmt.Errorf("%s is not a PEM key", path)
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	priv, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s is not an Ed25519 key", path)
	}
	return priv, nil
}

// collectRulePackFiles reads the two pack directories. Files with other
// suffixes are skipped (a README beside the rules is normal); a directory
// with neither subdirectory, or with nothing in them, is an error that says
// what was expected.
func collectRulePackFiles(dir string) (map[string][]byte, error) {
	files := map[string][]byte{}
	for sub, exts := range map[string][]string{"sigma": {".yml", ".yaml"}, "watch": {".json"}} {
		ents, err := os.ReadDir(filepath.Join(dir, sub))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, e := range ents {
			if !e.Type().IsRegular() || strings.HasPrefix(e.Name(), ".") {
				continue
			}
			ext := strings.ToLower(filepath.Ext(e.Name()))
			ok := false
			for _, x := range exts {
				ok = ok || ext == x
			}
			if !ok {
				continue
			}
			b, err := os.ReadFile(filepath.Join(dir, sub, e.Name()))
			if err != nil {
				return nil, err
			}
			files[sub+"/"+e.Name()] = b
		}
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("%s has no sigma/*.yml or watch/*.json to sign", dir)
	}
	return files, nil
}
