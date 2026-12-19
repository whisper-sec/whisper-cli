// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/whisper-sec/whisper-cli/internal/client"
	"github.com/whisper-sec/whisper-cli/internal/secfile"
)

// A host keeps only its agent's own key.
//
// The sensor reports, submits posture and reads its calm hint with whatever key sits in
// the profile it reads. That used to be the ACCOUNT's login key, so the owner's
// full-rights key sat on every enrolled host and could report as any /128 in the account.
//
// The key op:register mints for an agent (shown once) is kept in one file, agentKeyFileName,
// beside the bound marker: the agent handle on the first line, its key on the second. It is
// one file written by rename, so the key and the agent it belongs to can never disagree.
// Enroll always keeps it there, and never touches a person's login key to do so. Only the
// profile the host sensor reads has its key file settled: the agent key goes in, and an
// account key there goes out, unless the connection service connects with that same file.

// agentKeyFileName holds the minted agent key, beside the marker, as "<agent>\n<key>\n".
const agentKeyFileName = "agent-key"

func agentKeyFilePath(dir string) string { return filepath.Join(dir, agentKeyFileName) }

// readAgentKey reads the agent key kept in dir: the agent it was minted for and the key.
func readAgentKey(dir string) (agent, key string, ok bool) {
	b, err := secfile.ReadFileTrusted(agentKeyFilePath(dir))
	if err != nil {
		return "", "", false
	}
	f := strings.Fields(string(b))
	if len(f) != 2 {
		return "", "", false
	}
	return f[0], f[1], true
}

// saveAgentKey keeps an agent's minted key in dir. A temporary file renamed into place, so
// a crash leaves the old file or the new one, never half of either.
func saveAgentKey(dir, agent, key string) error {
	agent, key = strings.TrimSpace(agent), strings.TrimSpace(key)
	if agent == "" || key == "" || strings.ContainsAny(agent+key, " \t\r\n") {
		return errors.New("refusing to keep an agent key with no agent, no key, or whitespace in either")
	}
	if err := secfile.MkdirAllMachine(dir); err != nil {
		return err
	}
	final := agentKeyFilePath(dir)
	tmp := final + ".tmp"
	_ = os.Remove(tmp)
	if err := secfile.WriteMachineFile(tmp, []byte(agent+"\n"+key+"\n")); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, final); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// heldAgentKey reports the agent whose own key is the one at keyPath, from the agent key kept
// beside it. "" means the key there is not known to be an agent's: a login over it, an
// installer's --key, or no key at all.
func heldAgentKey(keyPath string) string {
	key, ok := readKeyFile(keyPath)
	if !ok {
		return ""
	}
	agent, kept, kok := readAgentKey(filepath.Dir(keyPath))
	if !kok || kept != key {
		return ""
	}
	return agent
}

// hostKeyOutcome is what settling the sensor's key file did, for one line and for tests.
type hostKeyOutcome struct {
	stored  bool   // the agent's own key is now the key file
	removed bool   // an account key (or another agent's) was removed
	kept    bool   // an account key was left because the connection service connects with it
	path    string // the key file it is about
	// rekeyed: the agent key was reissued by op:rekey in this run, for an agent this
	// host re-uses. rekeyFailed: op:rekey was asked and gave no key; why, in a few words.
	rekeyed     bool
	rekeyFailed string
}

// connectionSharesKeyFn reports whether the connection service reads keyPath. It connects as
// the user, with their key, so that file is not the sensor's to change. Without the service
// manager to ask, an installed connection service is assumed to share it, so its connection
// is never broken; the build that installs services sets the exact answer.
var connectionSharesKeyFn = func(ctx serviceIdentityContext, keyPath string) bool { return ctx.ConnectionService }

// sensorKeyPath is the key file of the host sensor's profile when ctx says the sensor is
// installed and this process may write that profile; "" otherwise. A root shell on a host
// with no sensor is a person's own profile, and their login key stays theirs.
func sensorKeyPath(ctx serviceIdentityContext) string {
	if !ctx.Installed || !ctx.Sensor || ctx.Err != nil {
		return ""
	}
	if ctx.Self {
		return client.DefaultKeyFile()
	}
	if ctx.Elevated && ctx.Dir != "" {
		return filepath.Join(ctx.Dir, "key")
	}
	return ""
}

// settleHostKey applies the rule to the sensor's key file. boundAgent is the agent the
// marker beside it names ("" when unknown).
func settleHostKey(ctx serviceIdentityContext, keyPath, boundAgent string) (hostKeyOutcome, error) {
	out := hostKeyOutcome{path: keyPath}
	if keyPath == "" {
		return out, nil
	}
	held := heldAgentKey(keyPath)
	if connectionSharesKeyFn(ctx, keyPath) {
		_, has := readKeyFile(keyPath)
		out.kept = has && held == ""
		return out, nil
	}
	if held != "" && (boundAgent == "" || strings.EqualFold(held, boundAgent)) {
		return out, nil // already the agent's own key
	}
	if agent, key, ok := readAgentKey(filepath.Dir(keyPath)); ok &&
		(boundAgent == "" || strings.EqualFold(agent, boundAgent)) {
		old, hadOld := readKeyFile(keyPath)
		if err := client.SaveServiceKey(keyPath, key); err != nil {
			return out, err
		}
		if hadOld {
			dropLegacyMirror(keyPath, old)
		}
		out.stored = true
		return out, nil
	}
	old, has := readKeyFile(keyPath)
	if !has || os.Remove(keyPath) != nil {
		return out, nil
	}
	dropLegacyMirror(keyPath, old)
	out.removed = true
	return out, nil
}

// dropLegacyMirror removes install.sh's copy of key at the pre-rename path beside keyPath's
// directory, when it holds that same key.
func dropLegacyMirror(keyPath, key string) {
	legacy := filepath.Join(filepath.Dir(filepath.Dir(keyPath)), "whisper-ns", "key")
	if old, ok := readKeyFile(legacy); ok && old == key {
		_ = os.Remove(legacy)
	}
}

// writeHostKeyNote is the one line a settle prints about the host's key.
func writeHostKeyNote(w io.Writer, agent string, o hostKeyOutcome) {
	who := firstNonBlank(agent, "this host's")
	switch {
	case o.stored && o.rekeyed:
		fmt.Fprintf(w, "whisper: reissued agent %s's own API key for the host sensor (%s); its earlier keys no"+
			" longer work, and the account key is not kept on the host\n", who, o.path)
	case o.stored:
		fmt.Fprintf(w, "whisper: the host sensor now holds only agent %s's own API key (%s); the account key"+
			" is not kept on the host\n", who, o.path)
	case o.removed && o.rekeyFailed != "":
		fmt.Fprintf(w, "whisper: could not reissue agent %s's key (%s), so removed the account API key from %s"+
			" and the host sensor reports keylessly over its own /128; run 'sudo whisper enroll' again later to"+
			" give it its key\n", who, o.rekeyFailed, o.path)
	case o.removed:
		fmt.Fprintf(w, "whisper: removed the account API key from %s; the host sensor reports keylessly over"+
			" its own /128 until this host has its agent key (re-run 'whisper enroll' to get it)\n", o.path)
	case o.kept:
		fmt.Fprintf(w, "whisper: left the account API key at %s because the connection service connects with"+
			" it; the sensor's keyed reports are refused for that key and it reports keylessly over its own /128\n",
			o.path)
	case o.rekeyFailed != "":
		fmt.Fprintf(w, "whisper: could not reissue agent %s's key (%s), so the host sensor reports keylessly"+
			" over its own /128; run 'sudo whisper enroll' again later to give it its key\n", who, o.rekeyFailed)
	}
}

// settleSensorKeyFn settles the installed sensor's key file; a seam for the install tests,
// whose service manager is stubbed.
var settleSensorKeyFn = settleSensorKey

// settleSensorKey is settleHostKey for `service install --sensor`, asked after the install
// so the context names the sensor that is now there.
func settleSensorKey() hostKeyOutcome {
	ctx := serviceIdentityContextFn()
	kp := sensorKeyPath(ctx)
	if kp == "" {
		return hostKeyOutcome{}
	}
	marker := filepath.Join(filepath.Dir(kp), "bound")
	if ctx.Self {
		marker = client.DefaultBoundFile()
	}
	id, _ := client.ReadBoundFile(marker)
	out, _ := settleHostKey(ctx, kp, id.Agent)
	return out
}

// hostKeyWord is the outcome for --json: "stored", "removed", "kept", or "" for nothing done.
func hostKeyWord(o hostKeyOutcome) string {
	switch {
	case o.stored:
		return "stored"
	case o.removed:
		return "removed"
	case o.kept:
		return "kept_for_connection"
	}
	return ""
}

// A host that re-uses an agent has no agent key of its own to store. The key is shown once,
// when op:register mints the agent, so a host that rebinds an agent already in the account
// (its host name, an enroll --force that keeps the identity, a host enrolled before hosts kept
// agent keys whose profile held the account key, or one a settle left keyless) asks the
// control plane to reissue it: op:rekey, called with the account key. The control plane then
// stops accepting the agent's earlier keys, so the host's copy is the one that authenticates.
// When the call fails (an older server, a refusal, no network) the host stays keyless,
// reports keylessly over its own /128, and one line says why.

// enrollRekeyFn is the op:rekey call, a seam so tests can stand in for the control plane.
var enrollRekeyFn = rekeyAgentKey

// rekeyAgentKey reissues the key of the agent selector names (its /128 or its id) and
// returns the new key, shown once.
func rekeyAgentKey(c *client.Client, selector string) (string, error) {
	cx, cancel := ctx()
	defer cancel()
	env, err := c.Agents(cx, "rekey", map[string]any{"agent": selector})
	if err != nil {
		return "", err
	}
	recs := env.Result.Records()
	if len(recs) == 0 {
		return "", errors.New("op:rekey answered no key")
	}
	key := strings.TrimSpace(field(recs[0], "api_key"))
	if key == "" {
		return "", errors.New("op:rekey answered no key")
	}
	return key, nil
}

// reissueAgentKey asks for a fresh key for the agent at addr (or named agent) with c, which
// must carry an API key: a monitor token cannot, and is not tried. It returns the key, or
// why there is none ("" when nothing was tried).
func reissueAgentKey(c *client.Client, addr, agent string) (key, failed string) {
	k, tried, err := reissueAgentKeyErr(c, addr, agent)
	if !tried {
		return "", ""
	}
	if err != nil {
		return "", rekeyFailureReason(err)
	}
	return k, ""
}

// reissueAgentKeyErr is one op:rekey call; tried is false when c carries no API key to ask with.
func reissueAgentKeyErr(c *client.Client, addr, agent string) (key string, tried bool, err error) {
	if c == nil || c.Credential().Value == "" || c.Credential().Bearer {
		return "", false, nil
	}
	k, err := enrollRekeyFn(c, firstNonBlank(addr, agent))
	return k, true, err
}

// rekeyFailureReason is an error from op:rekey in a few words for the one line enroll prints.
// An older server does not know the op; that is said plainly rather than as its raw reply.
func rekeyFailureReason(err error) string {
	msg := strings.TrimSpace(err.Error())
	low := strings.ToLower(msg)
	if strings.Contains(low, "unknown_op") || strings.Contains(low, "unknown op") {
		return "the control plane does not offer op:rekey yet"
	}
	if i := strings.IndexByte(msg, '\n'); i >= 0 {
		msg = msg[:i]
	}
	if len(msg) > 160 {
		msg = msg[:160] + "..."
	}
	return msg
}

// enrollRekeyClients are the clients an already-bound host may ask op:rekey with, in order:
// the key in the sensor's own profile when it is not known to be an agent's (on a host enrolled
// before hosts kept agent keys, the account key about to be removed), then this process's own, then the
// invoking user's under sudo, as a fresh bind would use. Empty when there is none.
func enrollRekeyClients(target identityTarget, keyPath string) []*client.Client {
	var out []*client.Client
	if _, has := readKeyFile(keyPath); has && heldAgentKey(keyPath) == "" {
		if c, err := resolveClientFrom(true, false, keyPath); err == nil {
			out = append(out, c)
		}
	}
	if c, err := resolveClient(true, false); err == nil {
		out = append(out, c)
	}
	if _, invoker, ok := sudoInvokerKeyForFn(target); ok {
		if c, err := resolveClientFrom(true, false, invoker); err == nil {
			out = append(out, c)
		}
	}
	return out
}

// reissueAgentKeyFrom asks each client in turn and stops at the first answer, a key or a
// refusal, except a refusal that says the key was the wrong KIND of key rather than that the
// account may not: an agent's own key (REKEY_OWNER_ONLY, the agent ceiling, a scope refusal),
// or one the control plane no longer knows (401, such as a superseded agent key whose record
// beside the marker was lost). Then the next key is asked. A key already asked is skipped.
func reissueAgentKeyFrom(cs []*client.Client, addr, agent string) (key, failed string) {
	asked := map[string]bool{}
	for _, c := range cs {
		if c == nil || asked[c.Credential().Value] {
			continue
		}
		asked[c.Credential().Value] = true
		k, tried, err := reissueAgentKeyErr(c, addr, agent)
		if !tried {
			continue
		}
		if err == nil {
			return k, ""
		}
		failed = rekeyFailureReason(err)
		if !isWrongKeyForRekey(err) {
			return "", failed
		}
	}
	return "", failed
}

// isWrongKeyForRekey reports a refusal that is about the key asked with, not the agent: a key
// the control plane does not know (401), or one that is not an account key (an agent, device
// or fleet key: REKEY_OWNER_ONLY, the agent ceiling's AGENT_OWNER_ONLY, FORBIDDEN_SCOPE,
// DEVICE_RESOLVE_ONLY).
// Another account's agent, an unknown agent or an outage is about the agent, and is the answer.
func isWrongKeyForRekey(err error) bool {
	var p *client.ProblemError
	if !errors.As(err, &p) {
		return strings.Contains(err.Error(), "REKEY_OWNER_ONLY")
	}
	if p.Status == 401 {
		return true
	}
	if p.Status != 403 {
		return false
	}
	code := strings.ToUpper(strings.TrimSpace(p.Title))
	return strings.HasSuffix(code, "_OWNER_ONLY") || code == "FORBIDDEN_SCOPE" || code == "DEVICE_RESOLVE_ONLY"
}

// wantsReissue reports whether a bind of agent should ask op:rekey for the host sensor's key
// file keyPath: there is a sensor profile to give it to, the connection service does not
// connect with that file, and no key of this agent is already kept beside the marker in dir.
// A host that holds its agent's key calls nothing.
func wantsReissue(ctx serviceIdentityContext, keyPath, dir, agent string) bool {
	if keyPath == "" || strings.TrimSpace(agent) == "" || connectionSharesKeyFn(ctx, keyPath) {
		return false
	}
	kept, _, ok := readAgentKey(dir)
	return !ok || !strings.EqualFold(kept, agent)
}
