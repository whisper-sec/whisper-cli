// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package wgtun

import (
	"context"
	"encoding/base64"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

var (
	pairFirst  = netip.MustParseAddr("2001:db8:0:53::7")
	pairSecond = netip.MustParseAddr("2001:db8:0:53:8000::7")
)

const pairHost = "host.example"

// pairStack is a stack whose two resolvers serve names, each with an address of its own for pairHost, and on
// which every other resolver would serve them too, so a question to a fallback would be answered and seen.
func pairStack() *dnsStack {
	table := func(addr string) *dnsStack {
		return &dnsStack{answers: map[string][]netip.Addr{
			key(recursionProbeName, dnsTypeA): controlA(),
			key(pairHost, dnsTypeAAAA):        {netip.MustParseAddr(addr)},
		}}
	}
	s := table("2001:db8::99")
	s.perResolver = map[string]*dnsStack{
		pairFirst.String(): table("2001:db8::1"), pairSecond.String(): table("2001:db8::2"),
	}
	s.blackhole = map[string]bool{}
	s.deadlines = &nameDeadlines{bringUp: liveness, perResolver: 2 * time.Second, perQuery: liveness,
		second: 20 * time.Millisecond}
	return s
}

// askedResolvers is every resolver the stack was asked to reach, each once, sorted: some are asked side by side.
func askedResolvers(s *dnsStack) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, a := range s.dialed {
		host, ok := strings.CutSuffix(a, ":53")
		if host = strings.Trim(host, "[]"); ok && !slices.Contains(out, host) {
			out = append(out, host)
		}
	}
	slices.Sort(out)
	return out
}

func wantAsked(t *testing.T, s *dnsStack, want ...netip.Addr) {
	t.Helper()
	var names []string
	for _, a := range want {
		names = append(names, a.String())
	}
	slices.Sort(names)
	if got := askedResolvers(s); !slices.Equal(got, names) {
		t.Errorf("asked %v, want %v and nobody else", got, names)
	}
}

func settlePair(s *dnsStack) *nameService {
	return firstNameService(context.Background(), s, pairFirst, netip.Prefix{}, pairSecond)
}

func refuse(s *dnsStack, resolver netip.Addr, rcode uint8, why *ede) {
	r := s.perResolver[resolver.String()]
	r.rcodes = map[string]uint8{key(recursionProbeName, dnsTypeA): rcode}
	if why != nil {
		r.edes = map[string]ede{key(recursionProbeName, dnsTypeA): *why}
	}
}

func TestAPairWithAWorkingFirstNeverAsksTheSecond(t *testing.T) {
	s := pairStack()
	s.deadlines.perResolver, s.deadlines.second = liveness/3, liveness/3
	ns := settlePair(s)
	got, err := ns.resolve(context.Background(), s, pairHost, dnsTypeAAAA)
	if err != nil || len(got) != 1 || got[0].String() != "2001:db8::1" {
		t.Fatalf("resolve = %v, %v", got, err)
	}
	if !ns.confirmed || ns.resolver != pairFirst {
		t.Errorf("in use: %v (confirmed %v)", ns.resolver, ns.confirmed)
	}
	wantAsked(t, s, pairFirst)
}

func TestAPairWithASilentFirstUsesTheSecondFromBringUp(t *testing.T) {
	s := pairStack()
	s.blackhole[pairFirst.String()] = true
	ns := settlePair(s)
	s.deadlines.second = liveness // from here on only the resolver in use is asked
	if !ns.confirmed || ns.silent || ns.resolver != pairSecond {
		t.Fatalf("in use: %v (confirmed %v, silent %v)", ns.resolver, ns.confirmed, ns.silent)
	}
	if !strings.Contains(ns.verdict, pairSecond.String()) {
		t.Errorf("the verdict does not name the resolver in use: %q", ns.verdict)
	}
	got, err := ns.resolve(context.Background(), s, pairHost, dnsTypeAAAA)
	if err != nil || got[0].String() != "2001:db8::2" {
		t.Fatalf("resolve = %v, %v", got, err)
	}
	wantAsked(t, s, pairFirst, pairSecond)
}

func TestALookupAsksTheOtherOneWhenTheOneInUseFallsSilent(t *testing.T) {
	for _, fallsSilent := range []netip.Addr{pairFirst, pairSecond} {
		s := pairStack()
		s.blackhole[fallsSilent.String()] = true
		ns := &nameService{resolver: fallsSilent, resolverOK: true, confirmed: true,
			pair: pairOf(pairFirst, []netip.Addr{pairSecond})}
		got, err := ns.resolve(context.Background(), s, pairHost, dnsTypeAAAA)
		if err != nil || len(got) != 1 {
			t.Fatalf("%v silent: resolve = %v, %v", fallsSilent, got, err)
		}
		wantAsked(t, s, fallsSilent, ns.pair.other(fallsSilent))
	}
}

func TestALookupWithBothSilentEndsWithItsOwnDeadline(t *testing.T) {
	s := pairStack()
	s.blackhole[pairFirst.String()], s.blackhole[pairSecond.String()] = true, true
	s.deadlines.perQuery = 100 * time.Millisecond
	ns := &nameService{resolver: pairFirst, resolverOK: true, pair: pairOf(pairFirst, []netip.Addr{pairSecond})}
	done := make(chan error, 1)
	go func() {
		_, err := ns.resolve(context.Background(), s, pairHost, dnsTypeAAAA)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("two silent resolvers gave an address")
		}
	case <-time.After(liveness):
		t.Fatal("the lookup outlived its deadline")
	}
	wantAsked(t, s, pairFirst, pairSecond)
}

func TestAReplyOfTheOneInUseIsTheAnswerWhateverItSays(t *testing.T) {
	for _, rcode := range []uint8{2, 3, 5} {
		s := pairStack()
		s.deadlines.second = liveness
		s.perResolver[pairFirst.String()].rcodes = map[string]uint8{key(pairHost, dnsTypeAAAA): rcode}
		ns := &nameService{resolver: pairFirst, resolverOK: true, pair: pairOf(pairFirst, []netip.Addr{pairSecond})}
		_, err := ns.resolve(context.Background(), s, pairHost, dnsTypeAAAA)
		if err == nil || !strings.Contains(err.Error(), rcodeName(rcode)) {
			t.Errorf("rcode %d: err = %v", rcode, err)
		}
		wantAsked(t, s, pairFirst)
	}
}

// TestBothOwnAddressesSilentIsOneSilentAddress: a second address never leaves fewer ways to an answer. What
// a tunnel does behind two silent resolvers is what it does behind one.
func TestBothOwnAddressesSilentIsOneSilentAddress(t *testing.T) {
	named := netip.MustParseAddr("2001:db8::53")
	for _, c := range []struct {
		name, env, onHost string
		fallbacksSilent   bool
	}{
		{name: "the shared resolvers answer"},
		{name: "WHISPER_RESOLVER answers", env: named.String()},
		{name: "nobody answers", fallbacksSilent: true},
		{name: "nobody answers and this host was asked for", fallbacksSilent: true, onHost: "1"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv(WhisperPublicResolverEnv, c.env)
			t.Setenv(ResolveOnHostEnv, c.onHost)
			fallbacks := fallbackResolvers()
			walk := func(second netip.Addr) (*nameService, *dnsStack) {
				s := pairStack()
				s.blackhole[pairFirst.String()], s.blackhole[pairSecond.String()] = true, true
				for _, f := range fallbacks {
					s.blackhole[f.String()] = c.fallbacksSilent
				}
				return firstNameService(context.Background(), s, pairFirst, netip.Prefix{}, second), s
			}
			one, oneStack := walk(netip.Addr{})
			two, twoStack := walk(pairSecond)
			if two.resolver != one.resolver || two.confirmed != one.confirmed || two.silent != one.silent ||
				two.resolverOK != one.resolverOK || two.onHost != one.onHost || two.prefix != one.prefix ||
				two.prefixSource != one.prefixSource {
				t.Errorf("two silent addresses: %+v\none silent address: %+v", two, one)
			}
			if two.confirmed == c.fallbacksSilent {
				t.Errorf("confirmed %v with silent fallbacks %v", two.confirmed, c.fallbacksSilent)
			}
			wantAsked(t, oneStack, append([]netip.Addr{pairFirst}, fallbacks...)...)
			wantAsked(t, twoStack, append([]netip.Addr{pairFirst, pairSecond}, fallbacks...)...)
			if c.fallbacksSilent {
				return
			}
			if two.pair != nil {
				t.Error("names are on a fallback and the pair is still kept")
			}
			got, err := two.resolve(context.Background(), twoStack, pairHost, dnsTypeAAAA)
			if err != nil || len(got) != 1 || got[0].String() != "2001:db8::99" {
				t.Errorf("resolve through the fallback = %v, %v", got, err)
			}
		})
	}
}

// TestTwoAddressesThatServeNothingGiveWayToTheFallbacks: a plain refusal is not a policy, so the walk goes on.
func TestTwoAddressesThatServeNothingGiveWayToTheFallbacks(t *testing.T) {
	for _, fallbacksSilent := range []bool{false, true} {
		s := pairStack()
		refuse(s, pairFirst, 5, nil)
		refuse(s, pairSecond, 2, nil)
		for _, f := range fallbackResolvers() {
			s.blackhole[f.String()] = fallbacksSilent
		}
		ns := settlePair(s)
		if ns.silent || ns.confirmed == fallbacksSilent || ns.resolver != fallbackResolvers()[0] || ns.pair != nil {
			t.Errorf("fallbacks silent %v: silent %v confirmed %v resolver %v pair %v",
				fallbacksSilent, ns.silent, ns.confirmed, ns.resolver, ns.pair)
		}
		wantAsked(t, s, append([]netip.Addr{pairFirst, pairSecond}, fallbackResolvers()...)...)
	}
}

// A second that replies with an error does not end the retry a silent first is owed.
func TestAnErrorOfTheSecondLeavesASilentFirstItsRetry(t *testing.T) {
	s := pairStack()
	s.blackhole[pairFirst.String()] = true
	refuse(s, pairSecond, 2, nil)
	for _, f := range fallbackResolvers() {
		s.blackhole[f.String()] = true
	}
	if ns := settlePair(s); !ns.silent || ns.confirmed || ns.resolver != pairFirst {
		t.Errorf("silent %v confirmed %v resolver %v", ns.silent, ns.confirmed, ns.resolver)
	}
}

// TestThePairSharesOneSliceOfTheBudget: a silent first must leave the second time to answer in that slice.
func TestThePairSharesOneSliceOfTheBudget(t *testing.T) {
	bounds := deadlinesFor(nil)
	if secondResolverAfter >= bounds.perResolver {
		t.Errorf("the second is asked after %v, and the slice both share is %v", secondResolverAfter, bounds.perResolver)
	}
}

func TestAPolicyRefusalIsNotTakenToTheSecond(t *testing.T) {
	s := pairStack()
	s.deadlines.perResolver, s.deadlines.second = liveness/3, liveness/3
	refuse(s, pairFirst, 3, &ede{code: 15, text: "blocked by your policy"})
	ns := settlePair(s)
	if !ns.policyRefused || ns.resolver != pairFirst {
		t.Errorf("policyRefused %v, names on %v", ns.policyRefused, ns.resolver)
	}
	wantAsked(t, s, pairFirst)
}

// Why a name is refused reaches the person who asked for it, whichever of the two resolvers said it.
func TestAPairSaysThatPolicyRefusedTheName(t *testing.T) {
	const host = "blocked.example"
	for _, c := range []struct {
		name  string
		quiet bool // the first is silent, so the second's answer is the one there is
		rcode uint8
	}{
		{"the first refuses", false, 3},
		{"the first is silent and the second refuses", true, 3},
		{"the first is silent and the second refuses with an error", true, 5},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := pairStack()
			s.failDial = map[string]bool{host + ":443": true}
			by := pairFirst
			if c.quiet {
				by, s.blackhole[pairFirst.String()] = pairSecond, true
				s.deadlines.perQuery = 300 * time.Millisecond
			}
			r := s.perResolver[by.String()]
			r.rcodes = map[string]uint8{key(host, dnsTypeAAAA): c.rcode, key(host, dnsTypeA): c.rcode}
			r.edes = map[string]ede{key(host, dnsTypeAAAA): {code: 17}, key(host, dnsTypeA): {code: 17}}
			d := &netDialer{stack: s, timeout: liveness, names: &nameService{prefix: netip.MustParsePrefix(nsp),
				resolver: pairFirst, resolverOK: true, confirmed: true, pair: pairOf(pairFirst, []netip.Addr{pairSecond})}}
			_, err := d.Dial(context.Background(), host+":443")
			if err == nil || !strings.Contains(err.Error(), "refused by your own DNS policy") {
				t.Fatalf("err = %v, want the policy named", err)
			}
		})
	}
}

// slowFirst is a pairStack whose first resolver is reached only after the second was asked.
type slowFirst struct{ *dnsStack }

func (s slowFirst) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if strings.Contains(address, pairFirst.String()+"]") {
		time.Sleep(200 * time.Millisecond)
	}
	return s.dnsStack.DialContext(ctx, network, address)
}

// The second has answered by the time the first refuses by policy, and the refusal still stands.
func TestALatePolicyRefusalOfTheFirstStands(t *testing.T) {
	s := pairStack()
	refuse(s, pairFirst, 3, &ede{code: 15, text: "blocked by your policy"})
	ns := firstNameService(context.Background(), slowFirst{s}, pairFirst, netip.Prefix{}, pairSecond)
	if !ns.policyRefused || ns.confirmed || ns.resolver != pairFirst {
		t.Errorf("policyRefused %v, confirmed %v, names on %v", ns.policyRefused, ns.confirmed, ns.resolver)
	}
	wantAsked(t, s, pairFirst, pairSecond)
}

func TestAPolicyRefusalOfTheSecondKeepsNamesOnIt(t *testing.T) {
	s := pairStack()
	s.blackhole[pairFirst.String()] = true
	refuse(s, pairSecond, 3, &ede{code: 15, text: "blocked by your policy"})
	ns := settlePair(s)
	if !ns.policyRefused || ns.resolver != pairSecond || strings.Contains(ns.verdict, ResolveOnHostEnv) {
		t.Errorf("policyRefused %v, names on %v, verdict %q", ns.policyRefused, ns.resolver, ns.verdict)
	}
	wantAsked(t, s, pairFirst, pairSecond)
}

func TestOneAddressMakesNoPair(t *testing.T) {
	for _, second := range [][]netip.Addr{nil, {{}}, {pairFirst}} {
		if p := pairOf(pairFirst, second); p != nil {
			t.Errorf("pairOf(%v) = %+v", second, p)
		}
	}
	if p := pairOf(netip.Addr{}, []netip.Addr{pairSecond}); p != nil {
		t.Errorf("a pair without a first: %+v", p)
	}
	// and the ladder is then the old one: a silent resolver still gives way to the shared ones
	s := pairStack()
	s.blackhole[pairFirst.String()] = true
	ns := firstNameService(context.Background(), s, pairFirst, netip.Prefix{}, netip.Addr{})
	if ns.pair != nil || !ns.confirmed || ns.resolver != fallbackResolvers()[0] {
		t.Errorf("pair %v, confirmed %v, in use %v", ns.pair, ns.confirmed, ns.resolver)
	}
}

func TestTheConfigsSecondResolver(t *testing.T) {
	first, second := pairFirst.String(), pairSecond.String()
	for _, c := range []struct {
		field, line string
		want        netip.Addr
	}{
		{first, first + ", " + second, pairSecond},
		{"", first + "," + second, pairSecond},
		{first, first, netip.Addr{}},
		{first, first + ", " + first, netip.Addr{}},
		{first, first + ", not-an-address", netip.Addr{}},
		{first, "", netip.Addr{}},
	} {
		cfg, err := FromWgQuick(base64.StdEncoding.EncodeToString(make([]byte, 32)), "box.example:51826",
			"2001:db8:4::7", c.field, "", "[Interface]\nDNS = "+c.line+"\n", strings.Repeat("ab", 32))
		if err != nil {
			t.Fatal(err)
		}
		if cfg.DNS != pairFirst || cfg.SecondDNS != c.want {
			t.Errorf("field %q line %q: DNS %v, SecondDNS %v, want %v", c.field, c.line, cfg.DNS, cfg.SecondDNS, c.want)
		}
	}
}
