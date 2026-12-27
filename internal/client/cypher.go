// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

// Package client is the ONE place that talks to the Whisper control plane. It backs
// BOTH the scriptable Cobra subcommands and the Bubble Tea TUI (DRY): the Cypher
// query builder, the {ok,status,result} envelope decoder, the SSE reader, the key
// ladder, an embedded Mozilla CA bundle, and the RDAP client.
//
// Robustness Principle (RFC 761): conservative in what we EMIT - every Cypher literal
// is escaped so a value can never break out of the map; liberal in what we ACCEPT -
// the envelope decoder handles both wire shapes the control plane may return.
package client

import (
	"encoding/json"
	"math"
	"sort"
	"strconv"
	"strings"
)

// EscapeCypherString renders s safe to embed inside a single-quoted Cypher literal.
//
// Cypher escapes with a BACKSLASH, the way C and JSON do: \' for a quote, \\ for a
// backslash, \n \r \t \b \f for the control characters that would otherwise ride the
// wire raw. SQL is the language that doubles a quote, and this function used to do that,
// which is a real difference and not a stylistic one: the control plane's own map-literal
// reader returns on the second quote character, so 'Tim O”Reilly' terminated the string
// early and every value carrying an apostrophe came back as
//
//	400 bad_request "could not read the whisper.agents(...) map literal:
//	                 expected , or } after a map entry, found '''"
//
// measured against graph.whisper.online and against ns1 directly. The docstring here
// promised that "a legitimate apostrophe in a label (Tim O'Reilly) just works" while the
// code guaranteed the opposite.
//
// A breakout attempt ("'}}) RETURN 1 //") stays trapped inside the literal either way:
// the quote is escaped rather than closed.
//
// Conservative in what we emit: the returned string is the INNER text only (no
// surrounding quotes) - callers wrap it in '...'. Escaping the newline matters for the
// same reason as the quote: a WhaleACL document is a multi-line HuJSON file sent
// as one argument, and a query that carries raw newlines through a JSON body and a proxy
// is one rewrite away from arriving mangled.
func EscapeCypherString(s string) string {
	// Order matters: escape backslashes first, then everything that a backslash
	// introduces, so nothing is ever double-escaped.
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `'`, `\'`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	s = strings.ReplaceAll(s, "\r", `\r`)
	s = strings.ReplaceAll(s, "\t", `\t`)
	s = strings.ReplaceAll(s, "\b", `\b`)
	s = strings.ReplaceAll(s, "\f", `\f`)
	return s
}

// QuoteCypherString returns s as a complete single-quoted, escaped Cypher string literal.
func QuoteCypherString(s string) string {
	return "'" + EscapeCypherString(s) + "'"
}

// Lit renders an arbitrary Go value as a Cypher literal:
//   - string -> a quoted, escaped string literal
//   - bool -> true / false
//   - int / int64 -> the decimal form
//   - float64 / float32 -> the shortest exact decimal form (a NaN or an infinity has no
//     Cypher literal, so it is quoted like any other value we cannot render as a number)
//   - json.Number -> its literal text, byte for byte, when it is a JSON number; anything
//     else carried in one is quoted
//   - the other Go integer types -> the decimal form
//   - []T / []any -> a bracketed list of literals
//   - map[string]any -> a brace map literal (keys sorted for determinism)
//   - nil -> null
//
// Conservative-emit: every leaf string flows through QuoteCypherString, so no value -
// however hostile - can break out of the surrounding map/list.
func Lit(v any) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case string:
		return QuoteCypherString(x)
	case bool:
		if x {
			return "true"
		}
		return "false"
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case int8:
		return strconv.FormatInt(int64(x), 10)
	case int16:
		return strconv.FormatInt(int64(x), 10)
	case int32:
		return strconv.FormatInt(int64(x), 10)
	case uint:
		return strconv.FormatUint(uint64(x), 10)
	case uint8:
		return strconv.FormatUint(uint64(x), 10)
	case uint16:
		return strconv.FormatUint(uint64(x), 10)
	case uint32:
		return strconv.FormatUint(uint64(x), 10)
	case uint64:
		return strconv.FormatUint(x, 10)
	case float64:
		return floatLit(x, 64)
	case float32:
		return floatLit(float64(x), 32)
	case json.Number:
		// A row decoded with UseNumber (client.decodeExact) carries every number as
		// its literal text. Going through float64 would round an integer above 2^53, and the
		// default branch below would quote it, turning a number into a string the control
		// plane then compares as text. The literal is passed through only when it IS a JSON
		// number, whose grammar is a subset of Cypher's numeric literals; a json.Number is a
		// plain string type, so anything else in one is quoted and cannot inject.
		if isJSONNumber(string(x)) {
			return string(x)
		}
		return QuoteCypherString(string(x))
	case []string:
		parts := make([]string, len(x))
		for i, e := range x {
			parts[i] = QuoteCypherString(e)
		}
		return "[" + strings.Join(parts, ",") + "]"
	case []any:
		parts := make([]string, len(x))
		for i, e := range x {
			parts[i] = Lit(e)
		}
		return "[" + strings.Join(parts, ",") + "]"
	case map[string]any:
		return CypherMap(x)
	default:
		// Be conservative: anything we don't recognise is rendered as its string form,
		// quoted+escaped, so it can never inject. (Numbers boxed oddly, etc.)
		return QuoteCypherString(toString(x))
	}
}

// floatLit renders a float as the shortest decimal that round-trips at its own width.
// NaN and the infinities have no Cypher literal (an unquoted NaN reads as an identifier),
// so they are quoted rather than emitted as text the parser would reject.
func floatLit(f float64, bits int) string {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return QuoteCypherString(strconv.FormatFloat(f, 'g', -1, bits))
	}
	// 'g' with -1 precision yields the shortest representation that round-trips.
	return strconv.FormatFloat(f, 'g', -1, bits)
}

// isJSONNumber reports whether s is exactly one JSON number (RFC 8259 section 6): an
// optional minus, an integer part with no leading zero, an optional fraction and an
// optional exponent. Nothing else, so no whitespace, no plus sign, no hex, no NaN.
func isJSONNumber(s string) bool {
	i, n := 0, len(s)
	digits := func() int {
		start := i
		for i < n && s[i] >= '0' && s[i] <= '9' {
			i++
		}
		return i - start
	}
	if i < n && s[i] == '-' {
		i++
	}
	switch {
	case i < n && s[i] == '0':
		i++
	case digits() == 0:
		return false
	}
	if i < n && s[i] == '.' {
		i++
		if digits() == 0 {
			return false
		}
	}
	if i < n && (s[i] == 'e' || s[i] == 'E') {
		i++
		if i < n && (s[i] == '+' || s[i] == '-') {
			i++
		}
		if digits() == 0 {
			return false
		}
	}
	return i == n
}

// CypherMap renders a map as a Cypher map literal: {k1:v1,k2:v2}. Keys are emitted in
// sorted order so the produced query is DETERMINISTIC (stable for tests, caches, and
// logs) regardless of Go map iteration order. An empty map renders as {}.
func CypherMap(m map[string]any) string {
	if len(m) == 0 {
		return "{}"
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+":"+Lit(m[k]))
	}
	return "{" + strings.Join(parts, ",") + "}"
}

// BuildAgentsQuery builds the one control-plane verb:
//
//	CALL whisper.agents({op:'<op>', args:{...}})
//
// args may be nil/empty (rendered as {}). Both op and every arg value are escaped, so
// the produced Cypher is always well-formed and injection-proof.
func BuildAgentsQuery(op string, args map[string]any) string {
	var b strings.Builder
	b.WriteString("CALL whisper.agents({op:")
	b.WriteString(QuoteCypherString(op))
	b.WriteString(", args:")
	if len(args) == 0 {
		b.WriteString("{}")
	} else {
		b.WriteString(CypherMap(args))
	}
	b.WriteString("})")
	return b.String()
}

// maxInlineQuery is the longest map literal the control plane reads out of a query's text.
const maxInlineQuery = 64 << 10

// agentsRequest is a whisper.agents call as it goes on the wire: the arguments in the query's text, or beside it as a
// parameter when they are too long for that (a signed document is).
func agentsRequest(op string, args map[string]any) (query string, params map[string]any) {
	query = BuildAgentsQuery(op, args)
	if len(query) <= maxInlineQuery {
		return query, nil
	}
	return "CALL whisper.agents($p)", map[string]any{"p": map[string]any{"op": op, "args": args}}
}

func toString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case []byte:
		return string(x)
	default:
		return strings.TrimSpace(sprint(x))
	}
}

// sprint is a tiny fmt.Sprint shim kept local so cypher.go has no fmt import churn.
func sprint(v any) string {
	if s, ok := v.(interface{ String() string }); ok {
		return s.String()
	}
	switch x := v.(type) {
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case float64:
		return strconv.FormatFloat(x, 'g', -1, 64)
	case bool:
		return strconv.FormatBool(x)
	default:
		return ""
	}
}
