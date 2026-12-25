// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package relay

import "reflect"

// KeptBytes is every byte the relay holds in its state, field by field, so a test can prove a value is
// absent from it (a node's private key, a session's plaintext). It reads unexported fields through
// reflection without changing them.
func KeptBytes(r *Relay) [][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out [][]byte
	seen := map[uintptr]bool{}
	var walk func(v reflect.Value)
	walk = func(v reflect.Value) {
		switch v.Kind() {
		case reflect.Pointer:
			if v.IsNil() || seen[v.Pointer()] {
				return
			}
			seen[v.Pointer()] = true
			walk(v.Elem())
		case reflect.Struct:
			if v.Type().PkgPath() != reflect.TypeOf(Relay{}).PkgPath() {
				// netip and time values: append their fixed-size encodings via their own fields.
				for i := 0; i < v.NumField(); i++ {
					walk(v.Field(i))
				}
				return
			}
			for i := 0; i < v.NumField(); i++ {
				walk(v.Field(i))
			}
		case reflect.Array, reflect.Slice:
			if v.Type().Elem().Kind() == reflect.Uint8 {
				b := make([]byte, v.Len())
				for i := range b {
					b[i] = byte(v.Index(i).Uint())
				}
				out = append(out, b)
				return
			}
			for i := 0; i < v.Len(); i++ {
				walk(v.Index(i))
			}
		case reflect.Map:
			it := v.MapRange()
			for it.Next() {
				walk(it.Key())
				walk(it.Value())
			}
		case reflect.String:
			out = append(out, []byte(v.String()))
		}
	}
	walk(reflect.ValueOf(r).Elem())
	return out
}

// PendingCount is how many initiations the relay remembers, for the bound on its pending map.
func PendingCount(r *Relay) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.pending)
}

// IndexCount is how many receiver indexes the relay remembers, for the bound on its index map.
func IndexCount(r *Relay) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.indices)
}

// MaxIndicesPerPair is the per-pair quota, exported for the test that floods it.
const MaxIndicesPerPair = maxIndicesPerPair

// MaxPendingPerSource is the per-source quota, exported for the tests that flood it.
const MaxPendingPerSource = maxPendingPerSource

// SpillCount is how many sources the relay keeps a spill for.
func SpillCount(r *Relay) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, ps := range r.pairs {
		for i := range ps.sides {
			n += len(ps.sides[i].spilled)
		}
	}
	return n
}
