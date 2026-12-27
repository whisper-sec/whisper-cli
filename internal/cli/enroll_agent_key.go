// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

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
// account key there goes out, with the copy of one that was replaced (key.replaced). When the connection service connects with that same file, the
// agent key goes in only if that service runs this very agent and the key is seen to work;
// until then the account key stays, and one line says why.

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
	keptWhy string // why the agent's own key could not take its place there
	shared  bool   // the connection service connects with this file too
	path    string // the key file it is about
	// copyLeft is a copy of an earlier key beside path that could not be removed, "" for none.
	copyLeft string
	// rekeyed: the agent key was reissued by op:rekey in this run, for an agent this
	// host re-uses. rekeyFailed: op:rekey was asked and gave no key; why, in a few words.
	rekeyed     bool
	rekeyFailed string
	// dead: the agent key this host kept is one the control plane no longer knows (it was
	// reissued for another host, say), and this run could not replace it.
	dead bool
}

// connectionSharesKeyFn reports whether the connection service reads keyPath. It connects as
// the user, with their key, so that file is not the sensor's to change. Without the service
// manager to ask, an installed connection service is assumed to share it, so its connection
// is never broken; the build that installs services sets the exact answer.
var connectionSharesKeyFn = func(ctx serviceIdentityContext, keyPath string) bool { return ctx.ConnectionService }

// connectionRunsAgentFn reports whether the connection service runs the agent named by its
// handle or its /128, and when it cannot say so, why. An agent's own key connects as that agent
// and no other, so only then may it replace the key that service connects with. Without the
// service manager to ask, nobody knows, and the key stays.
var connectionRunsAgentFn = func(agent, addr string) (ok bool, why string) {
	return false, "which agent it runs cannot be read"
}

// agentKeyAnswersFn asks the control plane one read with an agent's own key: nil when it
// answered for that agent. Asked before a key that works is given up for this one.
var agentKeyAnswersFn = agentKeyAnswers

// agentKeyAnswerTimeout bounds that read, so a host with a poor link waits this long at most.
const agentKeyAnswerTimeout = 5 * time.Second

func agentKeyAnswers(addr, agent, key string) error {
	c := client.New(client.Config{ControlURL: g.controlURL, MonitorURL: g.monitorURL, RDAPURL: g.rdapURL,
		Cred: client.Credential{Value: key}})
	outer, stop := ctx()
	defer stop()
	cx, cancel := context.WithTimeout(outer, agentKeyAnswerTimeout)
	defer cancel()
	arg := map[string]any{"agent": agent}
	if addr != "" {
		arg = map[string]any{"address": addr}
	}
	env, err := c.Agents(cx, "agent", arg)
	if err != nil {
		return err
	}
	res, err := env.Listing()
	if err != nil {
		return err
	}
	if len(res.Records()) == 0 {
		return errors.New("the control plane does not know it yet")
	}
	return nil
}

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
// marker beside it names and boundAddr its /128 ("" when unknown).
func settleHostKey(ctx serviceIdentityContext, keyPath, boundAgent, boundAddr string) (hostKeyOutcome, error) {
	out := hostKeyOutcome{path: keyPath}
	if keyPath == "" {
		return out, nil
	}
	held := heldAgentKey(keyPath)
	if connectionSharesKeyFn(ctx, keyPath) {
		out.shared = true
		old, has := readKeyFile(keyPath)
		if !has || held != "" {
			return out, nil // nothing to replace, or an agent's own key already
		}
		key, why := agentKeyForConnection(filepath.Dir(keyPath), boundAgent, boundAddr)
		if why != "" {
			out.kept, out.keptWhy = true, why
			return out, nil
		}
		if err := client.SaveServiceKey(keyPath, key); err != nil {
			return out, err
		}
		dropLegacyMirror(keyPath, old)
		out.stored, out.copyLeft = true, dropReplacedKey(keyPath)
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
		out.stored, out.copyLeft = true, dropReplacedKey(keyPath)
		return out, nil
	}
	old, has := readKeyFile(keyPath)
	if !has || secfile.Remove(keyPath) != nil {
		return out, nil
	}
	dropLegacyMirror(keyPath, old)
	out.removed, out.copyLeft = true, dropReplacedKey(keyPath)
	return out, nil
}

// agentKeyForConnection is the agent key kept in dir when the connection service can run on it,
// else why not. Every doubt keeps the key that connects today: a host must never lose its
// tunnel at the next boot to a tidier key file.
func agentKeyForConnection(dir, boundAgent, boundAddr string) (key, why string) {
	agent, key, ok := readAgentKey(dir)
	if !ok || boundAgent == "" || !strings.EqualFold(agent, boundAgent) {
		return "", "this host does not hold its agent's own key yet (run 'sudo whisper enroll')"
	}
	if runs, why := connectionRunsAgentFn(boundAgent, boundAddr); !runs {
		return "", why
	}
	if err := agentKeyAnswersFn(boundAddr, boundAgent, key); err != nil {
		return "", "the agent's own key did not answer (" + rekeyFailureReason(err) + ")"
	}
	return key, ""
}

// legacyMirror is where install.sh writes its second copy of the key: the name the directory of
// keyPath had before.
func legacyMirror(keyPath string) string {
	return filepath.Join(filepath.Dir(filepath.Dir(keyPath)), "whisper-ns", "key")
}

// dropLegacyMirror removes install.sh's copy of key at the pre-rename path beside keyPath's
// directory, when it holds that same key.
func dropLegacyMirror(keyPath, key string) {
	legacy := legacyMirror(keyPath)
	if old, ok := readKeyFile(legacy); ok && old == key {
		_ = secfile.Remove(legacy)
	}
}

// dropReplacedKey removes the copy of the key that was replaced at keyPath last, which can be an
// account key. It returns the copy's path when it is still there.
func dropReplacedKey(keyPath string) string {
	kept := client.ReplacedKeyFile(keyPath)
	if err := secfile.Remove(kept); err != nil && !errors.Is(err, os.ErrNotExist) {
		return kept
	}
	return ""
}

// enrollAgain is the enroll command that reaches a host service's profile on this platform.
func enrollAgain() string {
	if runtime.GOOS == "windows" {
		return "'whisper enroll' from an elevated PowerShell"
	}
	return "'sudo whisper enroll'"
}

// writeHostKeyNote is the one line a settle prints about the host's key.
func writeHostKeyNote(w io.Writer, agent string, o hostKeyOutcome) {
	who := firstNonBlank(agent, "this host's")
	if o.copyLeft != "" {
		defer fmt.Fprintf(w, "whisper: an earlier API key is still on this host, in %s, and could not be removed;"+
			" remove it by hand\n", o.copyLeft)
	}
	noAccountKey := func(sentence string) string {
		if o.copyLeft != "" {
			return ""
		}
		return sentence
	}
	switch {
	case o.dead:
		inKeychain := ""
		if pasteGOOS == "darwin" {
			inKeychain = ". Sign in without --keychain: sudo cannot read a key kept there"
		}
		fmt.Fprintf(w, "whisper: agent %s's own API key at %s no longer works, and it could not be reissued (%s);"+
			" run 'whisper login', then 'sudo whisper enroll', to give this host a new one%s\n", who, o.path,
			firstNonBlank(o.rekeyFailed, "no account API key at hand"), inKeychain)
	case o.stored && o.shared && o.rekeyed:
		fmt.Fprintf(w, "whisper: reissued agent %s's own API key for the host sensor and the connection service (%s);"+
			" its earlier keys no longer work, so another host with this agent loses its connection."+
			" Run 'sudo whisper service restart' for the connection to use it now\n",
			who, o.path)
	case o.stored && o.shared:
		fmt.Fprintf(w, "whisper: the host sensor and the connection service now both use agent %s's own API key"+
			" (%s)%s. A connection already up keeps running and takes"+
			" the new key at its next start\n", who, o.path, noAccountKey("; the account key is not kept on the host"))
	case o.stored && o.rekeyed:
		fmt.Fprintf(w, "whisper: reissued agent %s's own API key for the host sensor (%s); its earlier keys no"+
			" longer work, so another host with this agent loses its connection%s\n", who, o.path,
			noAccountKey(". The account key is not kept on the host"))
	case o.stored:
		fmt.Fprintf(w, "whisper: the host sensor now holds only agent %s's own API key (%s)%s\n", who, o.path,
			noAccountKey("; the account key is not kept on the host"))
	case o.removed && o.rekeyFailed != "":
		fmt.Fprintf(w, "whisper: could not reissue agent %s's key (%s), so removed the account API key from %s"+
			" and the host sensor does not report without a key; run %s again later to"+
			" give it its key\n", who, o.rekeyFailed, o.path, enrollAgain())
	case o.removed:
		fmt.Fprintf(w, "whisper: removed the account API key from %s; the host sensor does not report"+
			" until this host has its agent key (re-run 'whisper enroll' to get it)\n", o.path)
	case o.kept:
		fmt.Fprintf(w, "whisper: left the API key at %s because the connection service connects with"+
			" it%s; the sensor's keyed reports may be refused for that key, and then it does not report\n",
			o.path, becauseOf(o.keptWhy))
	case o.rekeyFailed != "":
		fmt.Fprintf(w, "whisper: could not reissue agent %s's key (%s), so the host sensor does not report"+
			" without a key; run %s again later to give it its key\n", who, o.rekeyFailed,
			enrollAgain())
	}
}

func becauseOf(why string) string {
	if why == "" {
		return ""
	}
	return " and could not be moved to the agent's own key: " + why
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
	out, _ := settleHostKey(ctx, kp, id.Agent, boundAddrOf(id))
	return out
}

// boundAddrOf is the marker's /128 as text, or "" when it names none.
func boundAddrOf(id client.BoundIdentity) string {
	if !id.Addr.IsValid() {
		return ""
	}
	return id.Addr.String()
}

// hostKeyWord is the outcome for --json: "dead", "stored", "removed", "kept_for_connection", or
// "" for nothing done.
func hostKeyWord(o hostKeyOutcome) string {
	switch {
	case o.dead:
		return "dead"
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
// does not report, and one line says why.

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

// safeToReissueWith keeps the clients whose key may ask for a reissue while the connection
// service connects with the key file. A reissue ends the agent's earlier keys, and the file may
// hold one of those with no record of it: a running connection would lose its key. Only a
// reissue asked with the file's own key proves that key is the account's, which it does not end.
// A file known to hold an agent's own key has nothing to lose: wantsReissue asks then only when
// that key is dead or is another agent's.
func safeToReissueWith(ctx serviceIdentityContext, keyPath string, cs ...*client.Client) []*client.Client {
	if !connectionSharesKeyFn(ctx, keyPath) {
		return cs
	}
	in, has := readKeyFile(keyPath)
	if !has || heldAgentKey(keyPath) != "" {
		return cs
	}
	var out []*client.Client
	for _, c := range cs {
		if c != nil && c.Credential().Value == in {
			out = append(out, c)
		}
	}
	return out
}

// wantsReissue reports whether a bind of agent should ask op:rekey for the host sensor's key
// file keyPath: there is a sensor profile to give it to, the connection service does not
// connect with that file or runs this same agent, and no key of this agent is already kept
// beside the marker in dir, or the one kept is dead: the control plane answers it 401, as it
// does once the agent was enrolled on another host. A host that holds its agent's key asks that
// one read and nothing else; no answer (an outage, a slow link) is not a dead key.
func wantsReissue(ctx serviceIdentityContext, keyPath, dir, agent, addr string) (want, dead bool) {
	if keyPath == "" || strings.TrimSpace(agent) == "" {
		return false, false
	}
	if connectionSharesKeyFn(ctx, keyPath) {
		if runs, _ := connectionRunsAgentFn(agent, addr); !runs {
			return false, false
		}
	}
	kept, key, ok := readAgentKey(dir)
	if !ok || !strings.EqualFold(kept, agent) {
		return true, false
	}
	var p *client.ProblemError
	dead = errors.As(agentKeyAnswersFn(addr, agent, key), &p) && p.Status == 401
	return dead, dead
}
