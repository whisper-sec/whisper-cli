// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package wgtun

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"

	"github.com/whisper-sec/whisper-cli/internal/egress"
	"github.com/whisper-sec/whisper-cli/internal/fleetdns"
	"github.com/whisper-sec/whisper-cli/internal/netstack"
)

// defaultMTU is the IPv6 minimum link MTU. Using it for the netstack interface is the
// conservative, robust default: it works across every underlay (UDP over any path) without
// relying on PMTUD, at a small throughput cost. The agent can raise it via Config.MTU.
const defaultMTU = 1280

// Start brings up a userspace WireGuard tunnel from cfg and returns a live *Tunnel whose
// local SOCKS5/HTTP endpoint egresses from the agent's /128. It:
// 1. builds the gVisor netstack TUN bound to the /128 (+ the in-tunnel resolver),
// 2. starts the wireguard-go device and loads the keypair + peer via the UAPI (IpcSet),
// 3. brings the device up (begins the handshake + 25s keepalive),
// 4. settles names and IPv4 against the far end (nameservice.go: the NAT64 prefix RFC 7050
// discovery reads off the resolver, and whether that resolver is usable at all),
// 5. starts the SAME egress front-end (StartWithDialer) over a netstack dialer, and
// 6. starts the health monitor (dead-tunnel detection + reconnect with backoff).
//
// On ANY setup error it tears down whatever it built and returns a clean, non-leaky error
// (never the private key, never a stack trace). The returned tunnel's lifetime is Stop()
// ONLY - the front-end proxy is Background-rooted, so a short control ctx can never kill it.
func Start(cfg Config, opts Options) (_ *Tunnel, err error) {
	// The held socket is this call's from here. A bring-up that fails anywhere lets it go: before
	// the device has taken it nothing else would, and after, the device's Close already has and
	// Release is a no-op.
	defer func() {
		if err != nil {
			opts.Listen.Release()
		}
	}()
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	// wireguard-go's UAPI IpcSet needs a LITERAL ip:port endpoint - it does not resolve DNS.
	// The control plane returns a hostname (e.g. ns1.whisper.online:51826), so resolve it here.
	resolved, rerr := resolveEndpoint(cfg.Endpoint)
	if rerr != nil {
		return nil, fmt.Errorf("could not resolve the WireGuard endpoint - please try again")
	}
	cfg.Endpoint = resolved
	cfg.Peers = bringUpPeers(cfg)
	mtu := cfg.MTU
	if mtu <= 0 {
		mtu = defaultMTU
	}

	// 1. The netstack TUN: our /128 is the interface address; the box resolver is the
	// in-tunnel DNS so socks5h name resolution happens THROUGH the tunnel (sourced /128).
	dnsServers := []netip.Addr{}
	if cfg.DNS.IsValid() {
		dnsServers = append(dnsServers, cfg.DNS)
	}
	if cfg.SecondDNS.IsValid() {
		dnsServers = append(dnsServers, cfg.SecondDNS)
	}
	tunDev, tnet, err := netstack.CreateNetTUN([]netip.Addr{cfg.Address}, dnsServers, mtu)
	if err != nil {
		return nil, fmt.Errorf("could not start the WireGuard tunnel - please try again")
	}

	// 2. The wireguard-go device. Silent logger - wireguard-go's own logs would be noise and
	// could surface peer/key detail; we emit only our own safe one-liners via opts.Logf.
	//
	// Its UDP socket is the one held since the connect declared its port (opts.Listen,
	// listenhold.go), so the device comes up on exactly the port this node told the control plane
	// about and nothing could have taken it in between. The device is never given a listen_port
	// by number: whenever it opens its bind, the netstack's own up event or the Up below, it takes
	// over sockets that are already open. A tunnel that declared nothing is handed no hold and
	// binds a port the kernel picks.
	var bind conn.Bind = conn.NewDefaultBind()
	if opts.Listen != nil {
		bind = opts.Listen
	}
	var tap pairHook // these two stay nil interfaces without the exchange and the relay client
	var relays relayHook
	hasKeys := opts.PairKeys != nil && newPairHook != nil
	hasRelays := opts.Relays != nil && newRelayHook != nil
	if hasKeys || hasRelays {
		if opts.Listen == nil {
			// The platform bind behind a wrapper does not get the device's own route listener, and a hold
			// is the bind that does without it (listenhold.go).
			if h := HoldListenPort(); h != nil {
				opts.Listen, bind = h, h
			}
		}
	}
	if hasRelays { // without the wrapping the peers that have no direct path stay on the box
		if wrapped, werr := opts.Relays.Wrap(bind, cfg.PrivateKeyHex); werr == nil {
			bind, relays = wrapped, newRelayHook(opts.Relays)
		}
	}
	if hasKeys {
		tap = newPairHook(bind, opts.PairKeys)
		for _, p := range cfg.Peers {
			tap.know(p.PublicKeyHex)
		}
		for key, psk := range bringUpPSKs(cfg) {
			tap.slot(key, psk)
		}
		bind = tap
	}
	dev := device.NewDevice(tunDev, bind, device.NewLogger(device.LogLevelSilent, ""))
	directKA := keepaliveSeconds(opts.DirectKeepalive)
	if err := dev.IpcSet(uapiConfigWith(cfg, directKA)); err != nil {
		dev.Close() // closes the netstack TUN too
		return nil, errors.New("could not configure the WireGuard tunnel - please try again")
	}

	// 3. Bring the device up: this kicks off the handshake and the persistent keepalive.
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, errors.New("could not bring up the WireGuard tunnel - please try again")
	}

	t := &Tunnel{
		dev:         dev,
		tnet:        tnet,
		cfg:         cfg,
		dialTO:      orDur(opts.DialTimeout, 30*time.Second),
		healthEvery: orDur(opts.HealthInterval, 5*time.Second),
		deadAfter:   orDur(opts.DeadAfter, defaultDeadAfter),
		directDead:  orDur(opts.DirectDeadAfter, directDeadAfter),
		peerLease:   orDur(opts.PeerLease, peerLease),
		directRearm: orDur(opts.DirectRearmAfter, directRearmAfter),
		punchEvery:  orDur(opts.PunchEvery, punchPeriod),
		directKA:    directKA,
		pathDir:     opts.PathStateDir,
		namesState:  opts.NamesState,
		logf:        opts.Logf,
		stop:        make(chan struct{}),
		started:     time.Now(),
		selfPubHex:  publicKeyHexOf(cfg.PrivateKeyHex),
		instance:    newInstanceID(),
		routeEpoch:  newRouteEpochBase(),
		psk:         bringUpPSKs(cfg),
		tap:         tap,
		pairKeys:    opts.PairKeys,
		relays:      relays,
	}
	t.rebindUDP = dev.BindUpdate
	if t.relays != nil {
		t.rebindUDP = func() error { // new sockets are new to every relay
			err := dev.BindUpdate()
			opts.Relays.Kick(time.Now())
			return err
		}
	}

	// 4. Settle names and IPv4 BEFORE the front-end accepts its first connection.
	// Both answers are properties of the far end, not of this process, so we ask rather
	// than assume: RFC 7050 tells us which NAT64 prefix is actually translated, and one
	// probe tells us whether the resolver the box handed us will serve this /128 at all.
	// Bounded and fail-open - a probe that times out costs the refinement and nothing else,
	// and whatever is degraded is said once, here, in a sentence rather than a symptom.
	// A probe that got no reply at all is asked again once the first handshake lands: on a
	// fresh tunnel it can run before the tunnel, or the box's path back to the resolver, carries it.
	// Bring-up first waits briefly for the handshake, then probes once. A retry runs in the
	// background, so Start costs one probe as before; a dial waits for the settled answer within its
	// own deadline, and the verdict is said once, when it is final.
	preCtx, cancelPre := context.WithTimeout(context.Background(), preProbeHandshakeWait)
	_ = t.waitFirstHandshake(preCtx)
	cancelPre()
	// Seed the reading the monitor keeps, so a tunnel that has already handshaked is not
	// reported dead for the first tick after it comes up.
	if last, ok := t.readHandshake(); ok {
		t.lastH = last
	}
	names := firstNameService(context.Background(), tnet, cfg.DNS, cfg.NAT64Prefix, cfg.SecondDNS)
	t.names = names
	t.nameState = newSettledNames(names)
	if !names.silent {
		t.nameState.settle(nil)
		if names.verdict != "" {
			t.note("whisper: %s", names.verdict)
		}
	} else {
		go t.settleSilentNames(names)
	}

	// 5. The shared egress front-end over a netstack dialer. onStop closes the device AFTER
	// the accept loop + all splices drain (Stop ordering), so nothing dials a dead netstack.
	// opts.Port (0 ⇒ a free port) pins the loopback port so `whisper init --tier wireguard`
	// reuses the project's deterministic 127.0.0.1:<port> across re-ensures.
	dialer := &netDialer{stack: tnet, timeout: t.dialTO, names: names, pending: t.nameState, handshake: t.readHandshake,
		fleet: opts.FleetNames}
	proxy, err := egress.StartWithDialerPort(dialer, func() {
		dev.Close()
	}, opts.Port)
	if err != nil {
		dev.Close()
		return nil, errors.New("could not open the local connection - please try again")
	}
	t.proxy = proxy

	// record the peers uapiConfig just ARMED, so the monitor knows to promote them
	// once a handshake lands. They carry no /128 yet, so nothing is routed to them until one does.
	if len(cfg.Peers) > 0 {
		t.direct = peerSet{}
		armedAt := time.Now()
		for _, p := range cfg.Peers {
			if p.Listed || p.PublicKeyHex == "" || p.PublicKeyHex == cfg.ServerPublicKeyHex {
				continue
			}
			t.direct[p.PublicKeyHex] = &directPeer{
				peer:    p,
				armedAt: armedAt,
				punch:   newPunchTrainFor(p, cfg.Address, armedAt, punchCarry{}, orDur(opts.DirectRearmAfter, directRearmAfter)),
			}
		}
	}

	// 6. The health monitor: poll the handshake, reconnect a dead tunnel with backoff, and
	// promote or demote the direct peers on the same observation. Its record is written by a
	// goroutine of its own (publishSoon), started first so the monitor's first pass can wake it.
	if t.pathStateDir() != "" {
		t.pubKick = make(chan struct{}, 1)
		t.unrouteJobs = make(chan unrouteJob, unrouteQueue)
		go t.publisher()
	}
	go t.monitor()
	if t.tap != nil {
		go t.tap.run(t)
	}
	if t.relays != nil {
		go t.relays.run(t)
	}

	// 7. The direct-path work: the direct-peer map, refreshed from the control plane. Absent a PeerSource
	// nothing here runs and every east-west packet is relayed, exactly as before direct paths.
	if opts.PeerSource != nil {
		go t.refreshPeers(opts.PeerSource, orDur(opts.PeerRefresh, 60*time.Second))
	}
	return t, nil
}

// validate enforces the minimum a usable tunnel needs: our private key, the server pubkey,
// the endpoint, and a valid /128. A missing piece is a clean error, never a half-built tunnel.
func (c Config) validate() error {
	if strings.TrimSpace(c.PrivateKeyHex) == "" {
		return errors.New("wireguard: missing client private key")
	}
	if strings.TrimSpace(c.ServerPublicKeyHex) == "" {
		return errors.New("wireguard: missing server public key")
	}
	if strings.TrimSpace(c.Endpoint) == "" {
		return errors.New("wireguard: missing endpoint")
	}
	if !c.Address.IsValid() {
		return errors.New("wireguard: missing or invalid tunnel address")
	}
	if c.ServerPresharedKeyHex != "" {
		if _, err := normalisePSK(c.ServerPresharedKeyHex); err != nil {
			return err
		}
	}
	return nil
}

// uapiConfig renders the wireguard-go UAPI (IpcSet) document for cfg: our private key, the box
// peer (its pubkey, the box endpoint, the default route for the family this interface can
// actually source, and the keepalive), and then any direct peers known at bring-up.
//
// # The default route is the family the interface HAS, and nothing wider
//
// This peer entry used to claim `0.0.0.0/0` alongside `::/0`, with a comment saying it mirrored
// the server's `AllowedIPs = ::/0`. It did not: the server grants v6 only, and the client was
// widening that grant to the whole IPv4 internet on its own authority. Reading what the claim
// could ever do settles it, and the answer is nothing good:
//
// - OUTBOUND it can never match. CreateNetTUN is handed exactly one address (the agent's
// IPv6 /128, config.go) and adds a default route ONLY for the families it was given an
// address for, so the netstack has no v4 route and refuses a v4 dial before a packet
// exists. An AllowedIPs entry selects a peer for a packet that was built; none is.
// - INBOUND it is a live grant, and the wrong one. Cryptokey routing would accept v4-sourced
// packets from the box and hand them to a stack with no v4 address, which drops them. We
// were accepting a family we cannot use.
//
// v4 destinations do not need it and never did: nat64.go wraps an IPv4 literal into the RFC 6052
// prefix AT THE DIALER, so it leaves as an IPv6 destination and `::/0` carries it. Conservative
// in what we do: the peer carries the one family this interface can source, which is the same
// grant the server made.
//
// # The peer ordering is the fallback, and it is free
//
// WireGuard selects a peer for an outbound packet by LONGEST-PREFIX match over AllowedIPs. The
// box holds the default route, so it carries everything by default; a direct peer holds exactly
// one /128, so it wins for that one destination and nothing else. Removing the /128 hands the
// destination straight back to the box. There is no failover flag, no route table and no second
// decider - the relay is the fallback because the prefixes say so.
//
// Direct peers are written here with NO allowed-ips, only their endpoint and a short keepalive.
// They are ARMED, not promoted: a peer that has not proved a path yet must not have a /128
// routed to it, because a packet routed to a dead peer is dropped rather than relayed. The
// health monitor hands over the /128 once a handshake lands (see peers.go).
//
// All keys are HEX here (the UAPI form); FromWgQuick converts the base64 the server returns.
// The endpoint is a literal ip:port (Start resolves the hostname first - IpcSet does not do DNS).
// This string holds the private key - it is handed ONLY to dev.IpcSet and never logged.
func uapiConfig(cfg Config) string { return uapiConfigWith(cfg, directKeepalive) }

// keepaliveSeconds is a direct peer's keepalive in the UAPI's whole seconds: zero is the default, and
// anything positive under a second is one.
func keepaliveSeconds(d time.Duration) int {
	if d <= 0 {
		return directKeepalive
	}
	return max(1, int(d/time.Second))
}

// uapiConfigWith is uapiConfig with the direct peers' keepalive given (Options.DirectKeepalive).
func uapiConfigWith(cfg Config, directKA int) string {
	self := publicKeyHexOf(cfg.PrivateKeyHex)
	keepalive := cfg.Keepalive
	if keepalive <= 0 {
		keepalive = 25 // the server default; keeps the NAT/UDP path warm
	}
	var b strings.Builder
	// No listen_port, ever: the port is whatever the device's bind already holds (Options.Listen),
	// and a listen_port here would make the device close that socket and bind the number again.
	fmt.Fprintf(&b, "private_key=%s\n", cfg.PrivateKeyHex)
	fmt.Fprintf(&b, "public_key=%s\n", cfg.ServerPublicKeyHex)
	// The box peer's pre-shared key when the box holds one. validate() refuses a malformed
	// one at Start; this renderer is also reached without it (UAPIConfig), so it writes only a key
	// that parses, and a malformed one can never put a directive of its own into the document.
	if psk, err := normalisePSK(cfg.ServerPresharedKeyHex); err == nil {
		b.WriteString(pskLine(psk))
	}
	fmt.Fprintf(&b, "endpoint=%s\n", cfg.Endpoint)
	// The default route for the family this interface can source, and no wider (see above).
	b.WriteString("allowed_ip=" + boxDefaultRoute(cfg.Address) + "\n")
	fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", keepalive)
	for _, p := range cfg.Peers {
		if p.Listed || p.PublicKeyHex == "" || p.PublicKeyHex == cfg.ServerPublicKeyHex ||
			p.PublicKeyHex == self || p.Address == cfg.Address {
			// Never let a peer row rewrite the box peer and take ::/0 with it, nor name this node's own key or
			// address (the rules SetDirectPeers applies, and bringUpPeers before this).
			continue
		}
		psk, ok := rowPSK(p)
		if !ok {
			// bringUpPeers has refused it already; never write a malformed key into the document.
			continue
		}
		fmt.Fprintf(&b, "public_key=%s\n", p.PublicKeyHex)
		b.WriteString(pskLine(psk))
		fmt.Fprintf(&b, "endpoint=%s\n", p.Endpoint)
		// A peer with a window waits for it silent (armDirectPeer); every other one is kicked now, a second
		// slower at the end that does not open the pair (punchTrain.keepalive).
		ka := untimedKeepalive(cfg.Address.Less(p.Address), directKA)
		if !p.Rendezvous.IsZero() {
			ka = 0
		}
		fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", ka)
	}
	return b.String()
}

// bringUpPeers is the direct peers a tunnel may arm at bring-up, by the rules SetDirectPeers applies to
// every later read: no listed row, no row without a key, none naming the box's key, this tunnel's own key
// or its own address, and one peer per address (the earlier row), so the first read cannot install what a
// refresh would refuse.
func bringUpPeers(cfg Config) []Peer {
	self := publicKeyHexOf(cfg.PrivateKeyHex)
	seen := map[netip.Addr]bool{}
	var out []Peer
	for _, p := range cfg.Peers {
		if p.Listed || p.PublicKeyHex == "" || p.PublicKeyHex == cfg.ServerPublicKeyHex || p.PublicKeyHex == self ||
			p.Address == cfg.Address || seen[p.Address] {
			continue
		}
		if _, ok := rowPSK(p); !ok {
			continue // a malformed pre-shared key refuses the row
		}
		seen[p.Address] = true
		out = append(out, p)
	}
	return out
}

// boxDefaultRoute is the one AllowedIPs entry the box peer gets: the default route of the
// address family this interface can actually source a packet from.
//
// The branch mirrors netstack.CreateNetTUN's own, which is what makes the answer true rather
// than merely plausible: it assigns the address as IPv4 when Is4() and as IPv6 otherwise, and
// installs a default route only for the families it assigned. Claiming the other family here
// would grant the peer a route no packet can ever take, and an inbound accept for a family the
// stack would drop.
func boxDefaultRoute(addr netip.Addr) string {
	if addr.Is4() {
		return "0.0.0.0/0"
	}
	return "::/0"
}

// resolveEndpoint turns a host:port WireGuard endpoint into a literal ip:port, which is what
// wireguard-go's UAPI IpcSet requires (ParseAddr does NOT resolve DNS). The control plane hands
// out a hostname (e.g. ns1.whisper.online:51826); "udp" lets v4-only or v6 clients each get a
// reachable family. Resolved once at Start; the box endpoint IP is stable across a reconnect.
//
// # There is deliberately NO host route around this endpoint, and there must not be one
//
// wg-quick installs a host route excluding the peer endpoint from the tunnel, because on a kernel
// interface an `AllowedIPs` default route really does capture the handshake packets that are trying
// to establish that same tunnel. It is a genuine and well known foot-gun, and the obvious reading of
// "the client claims ::/0 and our endpoint is v6" is that we have it too. We do not, and the reason
// is structural rather than lucky, so it is worth writing down where the endpoint is resolved:
//
// - The device's outer socket is conn.NewDefaultBind() (see Start). That is an ORDINARY host UDP
// socket, created by the Go runtime against the HOST's routing table, and it is what carries
// every handshake and every transport packet to the peer. Nothing in this process can move it.
// - allowed_ip lives inside wireguard-go's own cryptokey routing table. It selects a peer for a
// packet the NETSTACK built and it decides which peer may source an inbound one. It is not a
// system route, it is not visible to the host, and it cannot capture the bind's own traffic.
// - The netstack (netstack.CreateNetTUN) is a self-contained gVisor stack holding exactly the
// agent's /128. Its default route exists only inside that stack. The host's routing table is
// never read and never written by any path this CLI ships.
//
// So on the userspace tier the exclusion is unnecessary by construction. On Tier 1.5 there is no
// tunnel at all, and `whisper panel system-proxy` sets a macOS SOCKS preference and touches no route.
// The one shape that WOULD need the exclusion is a kernel node brought up by hand from the wg-quick
// blob the server returns, and there wg-quick installs it itself.
//
// If a future tier ever does write the host routing table, it owes this exclusion BEFORE it brings
// the tunnel up, and it owes it for the address family the endpoint actually resolved to here.
func resolveEndpoint(hostPort string) (string, error) {
	ua, err := net.ResolveUDPAddr("udp", hostPort)
	if err != nil {
		return "", err
	}
	return ua.String(), nil
}

// setPeerEndpoint re-sets ONLY the peer endpoint via the UAPI without dropping the peer or
// the keys - this is how a reconnect forces a fresh handshake on a dead tunnel: update_only
// keeps the existing peer/keys, and re-asserting the endpoint nudges wireguard-go to send a
// new handshake initiation. It does NOT carry the private key, so it is cheap and safe.
func (t *Tunnel) setPeerEndpoint() error {
	cfg := "public_key=" + t.cfg.ServerPublicKeyHex + "\n" +
		"update_only=true\n" +
		"endpoint=" + t.cfg.Endpoint + "\n"
	return t.dev.IpcSet(cfg)
}

// netDialer is the egress.Dialer that dials a target THROUGH the userspace tunnel's netstack
// (so the connection sources from the agent's /128), including the IPv4 destinations the
// stack has no address for: those are wrapped into the NAT64 prefix first (see nat64.go).
// It is the ONE WG-specific seam; every
// other front-end property (SOCKS5/HTTP parse, half-close splice, Stop-drain, lifetime) is
// the shared egress code. The ctx it receives is the PROXY'S OWN lifetime (p.life), so a
// Stop() unblocks any in-flight dial.
type netDialer struct {
	stack   tunnelStack
	timeout time.Duration
	// names is what this tunnel settled on for the NAT64 prefix and the in-tunnel resolver
	// (nameservice.go). Settled once at Start, so a dial never probes and never reads the
	// environment, and every dial of one tunnel agrees with every other.
	names *nameService
	// pending, when set, is the tunnel's name service while a silent first probe is asked again;
	// Dial reads the settled answer from it (waiting within its own deadline) instead of names.
	pending *settledNames
	// handshake reports the box peer's last handshake, so a failed dial can say whether the
	// tunnel was carrying at the time. A seam, not a dependency on *Tunnel: a test drives the
	// three-way diagnosis without a live device. nil ⇒ the routing leg is simply not claimed.
	handshake func() (time.Time, bool)
	// fleet holds this node's members-only fleet names (<host>.<fleet>.internal),
	// answered from the peer rows the node already holds. nil ⇒ no fleet names.
	fleet *fleetdns.Store
}

// nameServiceProbeTimeout bounds the WHOLE bring-up probe (nameservice.go): every rung of the
// resolver ladder and the RFC 7050 discovery share this one budget, so a connect pays it once no
// matter how many resolvers decline to answer. The one exception is a probe that heard nothing
// at all: it is asked again after the first handshake, under a fresh budget.
//
// The value is chosen against measurements, not taste. A resolver inside the tunnel is one RTT
// away and answers in about 0.1s on the live fleet, and a resolver that refuses or NXDOMAINs
// answers just as fast, so the only case that spends the whole budget is one that black-holes.
// Each resolver gets its own perResolverProbe slice of it and the fallbacks are asked in
// parallel, so one silent resolver cannot starve the rest. 2.5s does NOT cover a lost first
// handshake initiation (wireguard-go retransmits after 5s plus jitter); that case is what the
// background retry after the first handshake is for (firstHandshakeWait). An earlier 6s was picked for
// headroom and showed up immediately as 6 seconds of silence per tunnel in the suite, which is
// exactly the friction the motto says to remove.
//
// Exceeding it is not a failure: the tunnel comes up on the previous defaults, names fall to
// the next rung, and the verdict says what is degraded.
const nameServiceProbeTimeout = 2500 * time.Millisecond

// tunnelDead is how long without a handshake before a failed dial blames routing rather than
// the destination. It matches the keepalive interval with room for one loss: inside that
// window the tunnel demonstrably carried a packet, so a failure is about the far end.
const tunnelDead = 60 * time.Second

// tunnelStack is the slice of the netstack this dialer uses. It exists so the v4 path can
// be tested against a recorded target rather than a live gVisor stack: a test that could
// only run with a real tunnel up is a test nobody runs. *netstack.Net satisfies it.
type tunnelStack interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
	LookupContextHost(ctx context.Context, host string) ([]string, error)
}

// Dial dials target ("host:port") over the tunnel. A bare IP literal dials directly; a
// hostname is resolved by the netstack resolver (the box's in-tunnel DNS) so the lookup, too,
// sources from the /128 - never the local box (Postel: we accept a name and resolve it remotely,
// the socks5h contract). It honours the proxy ctx (cancel on Stop) AND a per-dial timeout.
func (d *netDialer) Dial(ctx context.Context, target string) (net.Conn, error) {
	dctx := ctx
	if d.timeout > 0 {
		var cancel context.CancelFunc
		dctx, cancel = context.WithTimeout(ctx, d.timeout)
		defer cancel()
	}
	// A fleet name is answered here, from this node's own peer rows, before anything else can see it:
	// it never goes to a resolver, in the tunnel or on the host, and never falls through to a dial by
	// name that would hand it to one.
	if fleetTarget, isFleet, ferr := d.fleetTarget(target); isFleet {
		if ferr != nil {
			return nil, ferr
		}
		target = fleetTarget
	}
	if d.pending != nil && !isV6LiteralTarget(target) {
		// One answer for the whole dial: the settled name service, or the first one if this
		// dial's deadline ends before the background retry does. An IPv6 literal needs neither a
		// resolver nor a NAT64 prefix, so it never waits.
		settled := *d
		settled.names, settled.pending = d.pending.get(dctx), nil
		d = &settled
	}
	// An IPv4 LITERAL has no source address and no route inside this tunnel, so it
	// would fail here silently. Wrap it in the NAT64 prefix (RFC 6052) and dial that - the
	// box unwraps it and completes the connection over v4. A name or a v6 literal is passed
	// through untouched.
	dialTarget := target
	if translated, ok, terr := TranslateTarget(d.nat64(), target); terr != nil {
		// An address on THIS side of the tunnel (a LAN, loopback, link-local). Say which,
		// because a hang here has cost people hours; the sentence is already user-facing.
		return nil, &dialFailure{msg: "could not reach the target over the Whisper tunnel: " + terr.Error(), rep: socksNotAllowed}
	} else if ok {
		dialTarget = translated
	}

	// Resolve a NAME ourselves before dialling, on the settled resolver over TCP - the seam every
	// other dial in this file uses.
	//
	// Handing a name to netstack looks equivalent and is not. netstack resolves it with the ONE
	// server the tun was built with (device.go, CreateNetTUN), asks AAAA only because this stack
	// holds a single IPv6 /128 and so hasV4 is false, sends it over UDP only, and on NXDOMAIN or
	// an empty NOERROR returns immediately without trying anything else. None of that is visible
	// from here: the dial just fails, and diagnosis() then blames the destination.
	//
	// Measured through a live tunnel: the in-tunnel resolver answers github.com AAAA over TCP with
	// a synthesised address (NOERROR, ancount=1), while every name dialled through netstack failed.
	// The resolver was never the problem and the fail-open ladder in nameservice.go was never
	// consulted, because it only ever governed the retry below, not this path.
	//
	// So the ladder governs the primary path now. An IP literal still goes straight through.
	var lookupErr error // set when the name did not resolve; a name that did and whose dial failed leaves it nil
	if !isIPLiteralTarget(dialTarget) && d.names != nil {
		var conn net.Conn
		if conn, lookupErr = d.dialResolved(dctx, dialTarget); conn != nil {
			return conn, nil
		}
	}

	c, err := d.stack.DialContext(dctx, "tcp", dialTarget)
	if err == nil {
		return c, nil
	}
	// A NAME that resolves only to A records lands here: either the in-tunnel resolver did not
	// synthesise a AAAA for it, or it will not answer us at all. Resolve the A ourselves and
	// dial it through NAT64 rather than leave the caller with nothing. Only on the failure
	// path, so the healthy dial pays nothing for it.
	if dialTarget == target {
		retried, rerr := d.dialV4OnlyName(dctx, target)
		if rerr == nil {
			return retried, nil
		}
		if lookupErr != nil {
			lookupErr = rerr
		}
	}
	// Non-leaky: never echo the target (it can name a sensitive host) or the netstack error.
	// The diagnosis says which of the three layers failed, which is the whole difference
	// between a user who can act and one who reverts a toggle and files "it killed my
	// network". The reply code says which kind of failure the netstack saw, as RFC 1928 has it.
	rep := stackReply(err)
	var unnamed *nameFailure
	if errors.As(lookupErr, &unnamed) {
		switch {
		case unnamed.refused() != 0:
			rep = socksNotAllowed
		case unnamed.answered():
			rep = socksHostUnreachable
		}
	}
	return nil, &dialFailure{msg: "could not reach the target over the Whisper tunnel" + d.diagnosis(unnamed), rep: rep}
}

// The RFC 1928 replies a failed dial maps to (egress.ReplyCoder).
const (
	socksGeneralFailure     byte = 0x01
	socksNotAllowed         byte = 0x02
	socksNetworkUnreachable byte = 0x03
	socksHostUnreachable    byte = 0x04
	socksRefused            byte = 0x05
	socksTimedOut           byte = 0x06 // "TTL expired", the code SOCKS servers send for a dial that timed out
)

// dialFailure is a failed dial's sentence with the reply code that describes it, so the SOCKS5 front
// end says "connection refused" only when the far end refused. The sentence is unchanged.
type dialFailure struct {
	msg string
	rep byte
}

func (e *dialFailure) Error() string    { return e.msg }
func (e *dialFailure) SOCKSReply() byte { return e.rep }

// stackReply classifies the netstack's own dial error. gVisor reports a refusal, from an RST or from an
// ICMPv6 port unreachable, as "connection was refused", and an unreachable destination and a timeout
// in the words below; its context ends the dial with the context's own error. Text, because the
// netstack hands its error back as a string (gonet), and anything not recognised is a general failure,
// never a refusal: a refusal is the one code a reader may take as an answer from the far end.
func stackReply(err error) byte {
	switch {
	case err == nil:
		return socksGeneralFailure
	case errors.Is(err, context.DeadlineExceeded):
		return socksTimedOut
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "connection was refused"), strings.Contains(msg, "connection refused"):
		return socksRefused
	case strings.Contains(msg, "network is unreachable"):
		return socksNetworkUnreachable
	case strings.Contains(msg, "no route to host"), strings.Contains(msg, "host is unreachable"):
		return socksHostUnreachable
	case strings.Contains(msg, "timed out"), strings.Contains(msg, "i/o timeout"):
		return socksTimedOut
	}
	return socksGeneralFailure
}

// nat64 is the prefix this dialer wraps IPv4 destinations into. It reads through the settled
// name service so there is exactly ONE answer per tunnel and no caller has to remember to
// pass it; a dialer built without one (only a test does that) falls back to the well-known
// prefix rather than wrapping into the zero prefix, which would be silently unroutable.
func (d *netDialer) nat64() netip.Prefix {
	if d.names != nil && d.names.prefix.IsValid() {
		return d.names.prefix
	}
	p, _ := NAT64Prefix()
	return p
}

// diagnosis is the sentence that turns "it did not work" into "here is which of the three
// things it was". It is appended to a failed dial, and it names ONE layer. unnamed is what the
// lookups of this target ended with when it is a name that gave no address, else nil:
//
// - ROUTING - the tunnel has no recent handshake, so nothing is getting through and no
// amount of DNS or destination health would help.
// - DNS - the tunnel is carrying, but no in-tunnel resolver was confirmed at bring-up, which
// settleNameService already said once.
// - THIS NAME - the resolver works, and this one name is refused by policy, does not exist, has no
// address, or got no usable answer. Which of the four it is, is said: each has another remedy.
// - THE DESTINATION - the tunnel is carrying and names resolve, so the failure is at the
// far end. That is the honest answer, and it stops a user from re-configuring a client
// that was never the problem.
//
// It returns "" when it has nothing to add, so a caller can always concatenate it.
func (d *netDialer) diagnosis(unnamed *nameFailure) string {
	if d.handshake != nil {
		last, ok := d.handshake()
		if ok && (last.IsZero() || time.Since(last) > tunnelDead) {
			return ". The tunnel has no recent WireGuard handshake, so this is the tunnel" +
				" itself and not the destination - `whisper connect` again, or check that" +
				" UDP to the Whisper endpoint is not blocked on your network"
		}
	}
	if d.names != nil && !d.names.confirmed && !d.names.onHost {
		return ". The tunnel is carrying traffic, but the in-tunnel resolver could not be" +
			" confirmed when the tunnel came up (see the note printed then), so this may be" +
			" name resolution rather than routing"
	}
	if unnamed != nil {
		return ". The tunnel is carrying traffic, but " + unnamed.sentence(d.names != nil && d.names.onHost)
	}
	return ". The tunnel is carrying traffic and names resolve, so this is the destination" +
		" rather than the Whisper connection"
}

// fleetTarget resolves a fleet name in target ("db-01.acme.internal:22") against this node's fleet
// names. isFleet is false for anything that is not under a fleet domain, which goes on as before. A
// host this node may resolve becomes its /128 literal; any other name under a fleet domain is a
// clear failure, never a lookup elsewhere.
func (d *netDialer) fleetTarget(target string) (literal string, isFleet bool, err error) {
	if d.fleet == nil {
		return "", false, nil
	}
	host, port, splitErr := net.SplitHostPort(target)
	if splitErr != nil {
		return "", false, nil // not host:port, so not a fleet name; the dial itself says what is wrong
	}
	m, zone, addr := d.fleet.Load().Lookup(host)
	switch m {
	case fleetdns.NotOurs:
		return "", false, nil
	case fleetdns.Host:
		return net.JoinHostPort(addr.String(), port), true, nil
	}
	return "", true, &dialFailure{
		msg: "no host named " + strings.TrimSuffix(host, ".") + " that this node may reach in " +
			strings.TrimSuffix(zone, ".") + " (fleet names are answered from this node's own peer map)",
		rep: socksHostUnreachable,
	}
}

// isV6LiteralTarget reports whether "host:port" carries an IPv6 address.
func isV6LiteralTarget(target string) bool {
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		return false
	}
	a, perr := netip.ParseAddr(strings.Trim(host, "[]"))
	return perr == nil && a.Is6() && !a.Is4In6()
}

// isIPLiteralTarget reports whether "host:port" carries an address rather than a name, so the
// resolve step can be skipped for the socks5 (non-h) path and for anything already translated.
func isIPLiteralTarget(target string) bool {
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		return false
	}
	_, perr := netip.ParseAddr(strings.Trim(host, "[]"))
	return perr == nil
}

// dialResolved resolves the name on the tunnel's settled resolver and dials the answers in order,
// preferring a native v6 address over a NAT64 synthesis: the native form keeps the agent's own /128
// as the source, while a synthesis egresses from a shared v4 SNAT. Without a connection the caller
// still falls through to the paths below rather than turning a resolvable name into a hard failure;
// the error is then the lookup's, and nil when the name resolved and no address of it could be dialled.
func (d *netDialer) dialResolved(ctx context.Context, target string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return nil, nil
	}
	prefix := d.nat64()
	aaaa, aerr := d.names.resolve(ctx, d.stack, host, dnsTypeAAAA)
	if aerr != nil {
		return nil, aerr
	}
	var synth []netip.Addr
	for _, a := range aaaa {
		if prefix.IsValid() && prefix.Contains(a) {
			synth = append(synth, a)
			continue
		}
		if conn, derr := d.stack.DialContext(ctx, "tcp", net.JoinHostPort(a.String(), port)); derr == nil {
			return conn, nil
		}
	}
	for _, a := range synth {
		if conn, derr := d.stack.DialContext(ctx, "tcp", net.JoinHostPort(a.String(), port)); derr == nil {
			return conn, nil
		}
	}
	return nil, nil
}

// dialV4OnlyName is the second half of the v4 story, and until it was a half that could
// never fire.
//
// The intent was always sound: DNS64 on the resolver covers a name with only an A record by
// synthesising a AAAA, and when it does not - it is off, it is unhealthy, it refuses this
// /128 - we would rather resolve an address ourselves than depend on a service being up. The
// implementation asked netstack's LookupContextHost for that address, and netstack fires the
// A lane ONLY when the stack holds a v4 address. Our stack holds one IPv6 /128 and nothing
// else, so the lookup asked for AAAA, an A-only name came back empty, and this function
// reached "no addresses" for every input it existed to serve. It shipped, it passed its
// tests, and it could not execute.
//
// It now asks the question it always meant to: an A query, to the resolver the tunnel settled
// on, over the tunnel (nameservice.go). It resolves on this host only when the user asked for
// that with WHISPER_RESOLVE_ON_HOST, because doing so gives up the socks5h property that the
// lookup leaves from the /128.
//
// Returns an error unless the name really is v4-only and translatable; a *nameFailure when neither
// question gave an address.
func (d *netDialer) dialV4OnlyName(ctx context.Context, target string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return nil, err
	}
	if _, perr := netip.ParseAddr(strings.Trim(host, "[]")); perr == nil {
		return nil, errors.New("not a name")
	}
	if d.names == nil {
		return nil, errors.New("no name service on this tunnel")
	}
	prefix := d.nat64()

	// Ask the resolver WE settled on, which is not necessarily the one the netstack was built
	// with: when the box's resolver is broken the netstack's first dial failed on a lookup that
	// never had a chance, and re-asking a resolver that works is the whole point of the retry.
	//
	// A AAAA answer is then two different things wearing the same shape, and telling them apart
	// is load-bearing:
	//
	// - INSIDE the NAT64 prefix it is a DNS64 SYNTHESIS, which is to say an IPv4 host written
	// as IPv6. That is the answer we want and we dial it. Treating it as "the name has v6,
	// do not retry" is precisely backwards: it refuses the retry for exactly the names NAT64
	// exists to serve, which is what a live lab guest showed.
	// - OUTSIDE it, it is a NATIVE v6 address. That name failed for a real reason, and going
	// around it over NAT64 would egress from a shared IPv4 SNAT rather than the agent's own
	// /128. Quietly changing which identity a connection presents is the last thing an
	// identity product should do, so the name keeps the error it earned.
	// ONE firstErr across the rungs below. It used to be re-declared per rung, with an early
	// `return nil, firstErr` after the synthesised loop, so a single dead NAT64 address ended the
	// function before the native rung could run - vetoing the very addresses that rung exists to
	// dial. Keep the first error we saw and let every rung have its turn.
	var firstErr error
	var native []netip.Addr
	aaaa, aerr := d.names.resolve(ctx, d.stack, host, dnsTypeAAAA)
	if aerr == nil {
		for _, a := range aaaa {
			if !prefix.Contains(a) {
				native = append(native, a)
				continue
			}
			conn, derr := d.stack.DialContext(ctx, "tcp", net.JoinHostPort(a.String(), port))
			if derr == nil {
				return conn, nil
			}
			if firstErr == nil {
				firstErr = derr
			}
		}
	}
	// A NATIVE v6 answer used to end here, on the reasoning that the first dial had already
	// tried it and the name had earned its error. That reasoning holds only when the first
	// dial failed at CONNECT. It fails at RESOLUTION for every name on this tunnel: the
	// netstack is built with the box resolver and looks names up over UDP, while everything
	// else here - dnsQuery, the RFC 7050 probe, this retry - goes over TCP through the same
	// seam as any other dial, because that is the seam that works. So the first dial never
	// reached the destination to earn anything, and refusing to dial a perfectly good AAAA
	// condemned every dual-stack name on the tunnel. Measured: github.com, example.com and
	// google.com all failed through socks5h while an IP literal to the same hosts succeeded.
	//
	// Dialling it here does NOT do what the old comment feared. Wrapping a v4 address into
	// NAT64 changes the egress to a shared v4 SNAT, and that is worth refusing. A native v6
	// address is dialled from this stack, sourced from the agent's own /128, which is exactly
	// what the netstack dial would have done had its lookup worked. The identity is unchanged.
	if len(native) > 0 {
		for _, a := range native {
			conn, derr := d.stack.DialContext(ctx, "tcp", net.JoinHostPort(a.String(), port))
			if derr == nil {
				return conn, nil
			}
			if firstErr == nil {
				firstErr = derr
			}
		}
		// Deliberately terminal: falling through from a failed NATIVE dial into A-synthesis
		// would silently move this connection's egress to a shared v4 SNAT. That is the one
		// thing an identity product must not do quietly.
		if firstErr == nil {
			firstErr = errors.New("no native v6 address could be dialled")
		}
		return nil, firstErr
	}

	// No DNS64 on the path, so do the synthesis ourselves from the A record.
	addrs, rerr := d.names.resolve(ctx, d.stack, host, dnsTypeA)
	if rerr != nil {
		if aerr != nil {
			return nil, &nameFailure{aaaa: aerr, a: rerr}
		}
		return nil, rerr
	}
	for _, v4 := range addrs {
		wrapped, serr := Synthesize(prefix, v4)
		if serr != nil {
			if firstErr == nil {
				firstErr = serr
			}
			continue
		}
		conn, derr := d.stack.DialContext(ctx, "tcp", net.JoinHostPort(wrapped.String(), port))
		if derr == nil {
			return conn, nil
		}
		if firstErr == nil {
			firstErr = derr
		}
	}
	if firstErr == nil {
		firstErr = errors.New("no v4 address")
	}
	return nil, firstErr
}

// compile-time assertion: a *netDialer is an egress.Dialer (so StartWithDialer accepts it).
var _ egress.Dialer = (*netDialer)(nil)

func orDur(v, def time.Duration) time.Duration {
	if v <= 0 {
		return def
	}
	return v
}
