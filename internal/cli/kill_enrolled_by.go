// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/whisper-sec/whisper-cli/internal/client"
)

// `whisper kill --revoke --enrolled-by`: every agent one of the account's keys registered, for the
// day a key has leaked. The plane finds the agents and revokes them; this side shows the list first,
// sends back the number it showed, and never lets a job that is not finished read as done.

const killEnrolledByHelp = "When a key has leaked, --revoke --enrolled-by takes the key's id (never the key) and\n" +
	"stands for every agent that key registered. Alone it lists them and changes nothing;\n" +
	"with --count and the number it listed it revokes them, and a list that has changed\n" +
	"since is refused. It exits 0 only when none of them is left. An agent whose key was\n" +
	"not recorded is counted and never revoked this way.\n\n" +
	"  whisper kill --revoke --enrolled-by {key-id}\n" +
	"  whisper kill --revoke --enrolled-by {key-id} --count {number} --yes"

// keyIDArg is the key id as typed, trimmed. A key pasted in its place is refused here, before it is
// sent anywhere, and is not repeated.
func keyIDArg(id string) (string, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return "", usageErr("--enrolled-by needs the id of a key")
	}
	// How a key, one of the older form, and an MCP token begin.
	for _, secret := range []string{"whisper_", "whisper-", "wmcp"} {
		if strings.HasPrefix(strings.ToLower(id), secret) {
			return "", usageErr("--enrolled-by takes the key's id, never the key itself. Nothing was sent")
		}
	}
	return id, nil
}

func listEnrolledBy(keyID string) error {
	id, err := keyIDArg(keyID)
	if err != nil {
		return err
	}
	env, err := askEnrolledBy(map[string]any{"enrolled_by": id})
	if err != nil {
		return killOutcome(true, err)
	}
	recs := env.Result.Records()
	if len(recs) == 0 {
		return &client.ProblemError{Status: 502, Detail: "the control plane gave no list. Nothing was revoked"}
	}
	if g.jsonOut {
		return nil
	}
	printEnrolledBy(recs)
	fmt.Fprintf(os.Stderr, "whisper: %d agent(s), nothing was revoked. To revoke them all: whisper kill --revoke --enrolled-by %s --count %d\n",
		len(recs), terminalSafe(id), len(recs))
	noteUnknownKey(recs[0])
	return nil
}

func revokeEnrolledBy(keyID string, count int, yes bool) error {
	id, err := keyIDArg(keyID)
	if err != nil {
		return err
	}
	if count < 1 {
		return usageErr("--count is the number of agents the list gave: 1 or more")
	}
	if !yes {
		if !isInteractive() {
			return fmt.Errorf("refusing to revoke %d agent(s) without confirmation in a non-interactive run - pass --yes", count)
		}
		fmt.Fprintf(os.Stderr, "whisper: revoke %d agent(s)? this is IRREVERSIBLE - type the number to confirm: ", count)
		if !confirm(strconv.Itoa(count)) {
			return &exitCodeError{code: 1, msg: "whisper: aborted - nothing revoked"}
		}
	}
	env, err := askEnrolledBy(map[string]any{"enrolled_by": id, "count": count})
	if err != nil {
		return killOutcome(true, err)
	}
	recs := env.Result.Records()
	if !g.jsonOut {
		printEnrolledBy(recs)
		noteNext(recs)
	}
	if !enrolledByComplete(recs) {
		left := "it did not say how many"
		if len(recs) > 0 && field(recs[0], "left") != "" {
			left = field(recs[0], "left") + " of " + strconv.Itoa(len(recs))
		}
		return &exitCodeError{code: 1, msg: "whisper: NOT complete: " + left + " agent(s) not revoked. Each row says why; " +
			"list them again without --count, then send the number it gives"}
	}
	if !g.jsonOut {
		fmt.Fprintf(os.Stderr, "whisper: complete: all %d agent(s) of that key revoked\n", len(recs))
		noteUnknownKey(recs[0])
	}
	return nil
}

// askEnrolledBy sends one op:revoke and returns its answer, already printed when --json is on. The
// answer's own `complete` is the verdict, so a row that waits for a second key is left to the reader
// here and is not turned into an error that would hide the rows beside it.
func askEnrolledBy(args map[string]any) (*client.Envelope, error) {
	c, err := resolveClient(true, false)
	if err != nil {
		return nil, err
	}
	cx, cancel := ctx()
	defer cancel()
	env, err := c.Agents(cx, "revoke", args)
	if err != nil {
		return nil, err
	}
	if g.jsonOut {
		emitJSON(env)
	}
	if env == nil || !env.Ok {
		return nil, envelopeError(env)
	}
	return env, nil
}

// enrolledByComplete is true only when every row says so in so many words; an answer without the
// column, or without rows, is not a finished job.
func enrolledByComplete(recs []map[string]any) bool {
	for _, r := range recs {
		if done, ok := r["complete"].(bool); !ok || !done {
			return false
		}
	}
	return len(recs) > 0
}

func printEnrolledBy(recs []map[string]any) {
	rows := make([][]string, 0, len(recs))
	for _, r := range recs {
		row := make([]string, 0, 4)
		for _, col := range []string{"agent", "status", "label", "detail"} {
			row = append(row, terminalSafe(field(r, col)))
		}
		rows = append(rows, row)
	}
	printTable([]string{"AGENT", "STATUS", "LABEL", "DETAIL"}, rows)
}

// noteNext prints what the control plane says is still to do after a revoke, in its own words and
// once, however many rows carry it. Most answers have no such column, and then nothing is said.
func noteNext(recs []map[string]any) {
	said := map[string]bool{}
	for _, r := range recs {
		next := client.NextStep(r)
		if next != "" && !said[next] {
			said[next] = true
			fmt.Fprintf(os.Stderr, "whisper: %s\n", next)
		}
	}
}

func noteUnknownKey(rec map[string]any) {
	if n := field(rec, "unknown"); n != "" && n != "0" {
		fmt.Fprintf(os.Stderr, "whisper: %s more agent(s) of the account have no record of the key that registered them; they are not in this list\n", n)
	}
}
