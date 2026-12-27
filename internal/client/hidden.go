// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package client

import (
	"strings"
	"unicode"
)

// Hidden stands on a screen in place of a credential.
const Hidden = "(hidden)"

// alwaysHidden are column names that mean a credential wherever they appear. The reply names its own credential
// columns in `sensitive`; this list is for a reply from a server that does not say. The names are folded (fold).
var alwaysHidden = map[string]bool{
	"access_token": true, "api_key": true, "apikey": true, "bearer": true, "client_kem_seed": true,
	"client_key_pem": true, "client_private_key": true, "client_secret": true, "clientsecret": true, "credential": true, "passphrase": true,
	"passwd": true, "password": true, "pre_shared_key": true, "preshared_key": true, "presharedkey": true,
	"private_key": true, "privatekey": true, "psk": true, "refresh_token": true, "secret": true,
	"session_token": true, "smime_key_pem": true, "token": true, "wireguard_config": true,
}

// ambiguous are the names above that are also ordinary words: as a key of an object in graph data they say nothing.
var ambiguous = map[string]bool{"bearer": true, "credential": true, "secret": true, "token": true}

// fold is a column name in one spelling: snake case, lower case. apiKey, api-key and API_KEY are all api_key.
func fold(name string) string {
	var b strings.Builder
	prev := ' '
	for _, c := range name {
		switch {
		case c == '-':
			b.WriteByte('_')
		case unicode.IsUpper(c):
			if unicode.IsLower(prev) || unicode.IsDigit(prev) {
				b.WriteByte('_')
			}
			b.WriteRune(unicode.ToLower(c))
		default:
			b.WriteRune(c)
		}
		prev = c
	}
	return b.String()
}

// IsHidden reports whether column holds a credential in this reply.
func (r *Result) IsHidden(column string) bool {
	name := fold(column)
	if alwaysHidden[name] {
		return true
	}
	if r == nil {
		return false
	}
	for _, s := range r.Sensitive {
		if fold(s) == name {
			return true
		}
	}
	return false
}

// Masked is the same result with Hidden in place of every credential in it, for a screen that prints whatever came.
// The commands that exist to hand a credential over (register, connect and the like) read the result itself, and
// --json prints the server's own bytes. The second value is how many values were hidden.
func (r *Result) Masked() (*Result, int) {
	if r == nil {
		return nil, 0
	}
	out, hidden := &Result{Columns: r.Columns, Sensitive: r.Sensitive, Rows: make([][]any, len(r.Rows))}, 0
	for i, row := range r.Rows {
		cells := append([]any(nil), row...)
		for c := range cells {
			if c < len(r.Columns) && r.IsHidden(r.Columns[c]) && !isBlank(cells[c]) {
				cells[c] = Hidden
				hidden++
			}
		}
		out.Rows[i] = cells
	}
	return out, hidden
}

// MaskValue does the same inside a decoded JSON value, where a control-plane reply can sit in one cell of a graph
// answer: a {columns, rows, sensitive} table by its own list, whether a row is a list of cells or an object, and any
// other object by the keys that can only be a secret (`token` or `secret` can be an ordinary word in graph data).
func MaskValue(v any) (any, int) {
	switch x := v.(type) {
	case []any:
		out, hidden := make([]any, len(x)), 0
		for i := range x {
			m, n := MaskValue(x[i])
			out[i], hidden = m, hidden+n
		}
		return out, hidden
	case map[string]any:
		if t, ok := asTable(x); ok {
			masked, hidden := t.Masked()
			rest := make(map[string]any, len(x))
			for k, val := range x {
				if k != "rows" {
					rest[k] = val
				}
			}
			// what stands beside the table (a query may return both) is masked like any other object
			out, n := maskKeys(rest, secretKey)
			hidden += n
			rows := make([]any, len(masked.Rows))
			objects, _ := x["rows"].([]any)
			for i, row := range masked.Rows {
				if o, ok := objects[i].(map[string]any); ok {
					cells, n := t.maskObject(o)
					rows[i], hidden = cells, hidden+n
					continue
				}
				cells := any(row)
				// what is left in a row may hold a table of its own
				cells, n := MaskValue(cells)
				rows[i], hidden = cells, hidden+n
			}
			out["rows"] = rows
			return out, hidden
		}
		return maskKeys(x, secretKey)
	}
	return v, 0
}

// secretKey reports whether a key of a plain object can only be a secret.
func secretKey(k string) bool { name := fold(k); return alwaysHidden[name] && !ambiguous[name] }

// maskObject masks one row of the table that is an object keyed by column.
func (r *Result) maskObject(row map[string]any) (map[string]any, int) {
	return maskKeys(row, r.IsHidden)
}

// maskKeys hides the values whose key is secret, and masks what is inside the others.
func maskKeys(x map[string]any, secret func(string) bool) (map[string]any, int) {
	out, hidden := make(map[string]any, len(x)), 0
	for k, val := range x {
		if secret(k) && !isBlank(val) {
			out[k] = Hidden
			hidden++
			continue
		}
		m, n := MaskValue(val)
		out[k], hidden = m, hidden+n
	}
	return out, hidden
}

// asTable reads a decoded {columns, rows, sensitive} object. A row that is an object has no positional cells.
func asTable(m map[string]any) (*Result, bool) {
	cols, ok := m["columns"].([]any)
	if !ok {
		return nil, false
	}
	rows, ok := m["rows"].([]any)
	if !ok {
		return nil, false
	}
	t := &Result{Columns: strs(cols)}
	if s, ok := m["sensitive"].([]any); ok {
		t.Sensitive = strs(s)
	}
	for _, r := range rows {
		cells, ok := r.([]any)
		if _, object := r.(map[string]any); !ok && !object {
			return nil, false
		}
		t.Rows = append(t.Rows, cells)
	}
	return t, true
}

// strs keeps the positions: a name that is no string becomes "", which matches no column.
func strs(in []any) []string {
	out := make([]string, len(in))
	for i, v := range in {
		out[i], _ = v.(string)
	}
	return out
}

func isBlank(v any) bool { return v == nil || v == "" }
