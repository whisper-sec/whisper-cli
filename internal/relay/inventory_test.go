// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package relay

import (
	"reflect"
	"sort"
	"testing"
)

// inventory_test.go is the other half of the no-decrypt proof: every value the relay keeps is a public
// key, a digest, an index, a counter, an address, a time, configuration, or one of the four secrets of its own (its relay
// private key, its nonce secret, the per-tunnel-key hello keys, the nonce limiter's slot seed). Each field of every type the relay keeps
// carries a `relay` tag naming its class; this walk fails on a field with no tag or a class outside that
// list, so a new field cannot be added without saying what it is. The live state after a real session
// crossed the relay is checked as well, where the node's side of the session is built.

var allowedClasses = map[string]bool{
	"public": true, "digest": true, "index": true, "counter": true, "address": true, "time": true,
	"config": true, "ref": true,
	"secret-relay-key": true, "secret-nonce": true, "secret-hello": true,
	"secret-limiter-seed": true,
}

// wantSecrets is where each of the relay's own secrets lives, and nowhere else.
var wantSecrets = map[string]string{
	"relayKey.priv":      "secret-relay-key",
	"Relay.nonceSecrets": "secret-nonce",
	"node.hello":         "secret-hello",
	"slotCounter.seed":   "secret-limiter-seed",
}

func TestInventory_EveryKeptValueIsClassified(t *testing.T) {
	pkg := reflect.TypeOf(Relay{}).PkgPath()
	seen := map[reflect.Type]bool{}
	secrets := map[string]string{}
	var walk func(reflect.Type)
	walk = func(rt reflect.Type) {
		for rt.Kind() == reflect.Pointer || rt.Kind() == reflect.Slice || rt.Kind() == reflect.Array || rt.Kind() == reflect.Map {
			if rt.Kind() == reflect.Map {
				walk(rt.Key())
			}
			rt = rt.Elem()
		}
		if rt.Kind() != reflect.Struct || rt.PkgPath() != pkg || seen[rt] {
			return
		}
		seen[rt] = true
		name := rt.Name()
		if i := indexByte(name, '['); i >= 0 {
			name = name[:i]
		}
		for i := 0; i < rt.NumField(); i++ {
			f := rt.Field(i)
			class, ok := f.Tag.Lookup("relay")
			where := name + "." + f.Name
			if !ok {
				t.Errorf("%s has no relay tag: say what kind of value it is", where)
				continue
			}
			if !allowedClasses[class] {
				t.Errorf("%s is %q, which the relay may not keep", where, class)
			}
			if len(class) > 7 && class[:7] == "secret-" {
				secrets[where] = class
			}
			walk(f.Type)
		}
	}
	walk(reflect.TypeOf(Relay{}))
	walk(reflect.TypeOf(Metrics{}))
	if len(seen) < 8 {
		t.Fatalf("the walk reached %d types: it is not walking the relay", len(seen))
	}
	if !reflect.DeepEqual(secrets, wantSecrets) {
		var got []string
		for k, v := range secrets {
			got = append(got, k+"="+v)
		}
		sort.Strings(got)
		t.Fatalf("the relay's secrets are %v, want exactly %v", got, wantSecrets)
	}
}

func indexByte(s string, c byte) int {
	for i := 0; i < len(s); i++ {
		if s[i] == c {
			return i
		}
	}
	return -1
}
