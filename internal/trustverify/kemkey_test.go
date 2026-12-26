// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package trustverify

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

var kemOwner = KemKeyLabel + "." + agentFQDN

func kemValue(key []byte) string {
	return "v=whisper1; k=mlkem768-p256; p=" + base64.StdEncoding.EncodeToString(key)
}

// kemTXT is a record holding value in character-strings of at most 255 octets.
func kemTXT(value string) *dns.TXT {
	var strs []string
	for ; len(value) > 255; value = value[255:] {
		strs = append(strs, value[:255])
	}
	return kelTXT(kemOwner, append(strs, value)...)
}

func TestKemKeyIsReadFromItsStrings(t *testing.T) {
	key := bytes.Repeat([]byte{7, 0xfe, 0x3f}, KemKeyLen)[:KemKeyLen]
	later := kemTXT("v=whisper1; k=something-later; p=AAAA")
	for name, rrs := range map[string][]dns.RR{
		"alone":                {kemTXT(kemValue(key))},
		"beside a later kind":  {later, kemTXT(kemValue(key))},
		"with a tag we skip":   {kemTXT(kemValue(key) + "; n=1")},
		"tags in other order":  {kemTXT("p=" + base64.StdEncoding.EncodeToString(key) + ";k=mlkem768-p256;v=whisper1")},
		"white space in tags ": {kemTXT(strings.Replace(kemValue(key), "k=", " k = ", 1))},
	} {
		fx := buildAgentFixture(t, "", "")
		fx.h.res.set(kemOwner, dns.TypeTXT, signed(t, fx, rrs...))
		got, err := fx.h.validator().ValidateKemKey(context.Background(), agentFQDN)
		if err != nil || !bytes.Equal(got, key) {
			t.Errorf("%s: %d octets, %v", name, len(got), err)
		}
	}
}

func TestKemKeyRefusesWhatItCannotUse(t *testing.T) {
	key := make([]byte, KemKeyLen)
	other := bytes.Repeat([]byte{1}, KemKeyLen)
	for name, c := range map[string]struct {
		rrs  []dns.RR
		want string
	}{
		"only a later kind": {[]dns.RR{kemTXT("v=whisper1; k=something-later; p=AAAA")}, "a newer one may"},
		"two of our kind":   {[]dns.RR{kemTXT(kemValue(key)), kemTXT(kemValue(other))}, "more than one"},
		"too short":         {[]dns.RR{kemTXT(kemValue(key[:1184]))}, "1184 octets"},
		"not base64":        {[]dns.RR{kemTXT("v=whisper1; k=mlkem768-p256; p=%%")}, "base64"},
		"a tag twice":       {[]dns.RR{kemTXT(kemValue(key) + "; p=AAAA")}, "twice"},
	} {
		fx := buildAgentFixture(t, "", "")
		fx.h.res.set(kemOwner, dns.TypeTXT, signed(t, fx, c.rrs...))
		got, err := fx.h.validator().ValidateKemKey(context.Background(), agentFQDN)
		if err == nil || got != nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %d octets, %v; want an error with %q", name, len(got), err, c.want)
		}
	}
}

// Only a proven absence reads as "no key". Everything an attacker on the path can produce is an error, because the
// caller falls back to the classical form on an absence.
func TestKemKeyAbsenceMustBeProven(t *testing.T) {
	fx := buildAgentFixture(t, "", "")
	fx.h.res.setMsg(kemOwner, dns.TypeTXT, dns.RcodeNameError, nil,
		append(nsec3Chain(t, fx, zoneNames(), 0, 0), signedSOA(t, fx, 300, 300)...))
	if got, err := fx.h.validator().ValidateKemKey(context.Background(), agentFQDN); err != nil || got != nil {
		t.Errorf("a proven absence: %d octets, %v", len(got), err)
	}

	good := kemTXT(kemValue(make([]byte, KemKeyLen)))
	for name, set := range map[string]func(agentFixture){
		"NXDOMAIN without a proof": func(fx agentFixture) {
			fx.h.res.setMsg(kemOwner, dns.TypeTXT, dns.RcodeNameError, nil, nil)
		},
		"an empty answer without a proof": func(fx agentFixture) {
			fx.h.res.setMsg(kemOwner, dns.TypeTXT, dns.RcodeSuccess, nil, nil)
		},
		"SERVFAIL": func(fx agentFixture) {
			fx.h.res.setMsg(kemOwner, dns.TypeTXT, dns.RcodeServerFailure, nil, nil)
		},
		"a record without a signature": func(fx agentFixture) {
			fx.h.res.set(kemOwner, dns.TypeTXT, []dns.RR{good})
		},
		"a record changed after signing": func(fx agentFixture) {
			rrs := signed(t, fx, good)
			changed := bytes.Repeat([]byte{9}, KemKeyLen)
			rrs[0] = kemTXT(kemValue(changed))
			fx.h.res.set(kemOwner, dns.TypeTXT, rrs)
		},
	} {
		fx := buildAgentFixture(t, "", "")
		set(fx)
		if got, err := fx.h.validator().ValidateKemKey(context.Background(), agentFQDN); err == nil {
			t.Errorf("%s read as %s", name, fmt.Sprintf("%d octets and no error", len(got)))
		}
	}
	if _, err := fx.h.validator().ValidateKemKey(context.Background(), " "); err == nil {
		t.Error("an empty name was accepted")
	}
}
