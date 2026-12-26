// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package client

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/whisper-sec/whisper-cli/internal/enforce"
	"github.com/whisper-sec/whisper-cli/internal/instcfg"
)

// Canonical endpoints. graph.whisper.online is the ONE control endpoint - the own-infra front
// door that serves whisper.agents directly; the legacy graph.whisper.security proxy hop is
// being decommissioned (agents are moving off it), so it is NOT a default and there is NO fallback
// to it. The live monitor SSE is served directly by the active/active ns nodes (the gateway does not
// proxy /monitor/stream); rdap.whisper.online is the public RDAP service. Each is overridable
// with its --*-url flag for a self-hosted or pre-prod endpoint (Postel: liberal in, sane zero-config
// default - the common case needs no flag). The monitor streams and the RDAP base follow the
// installation in effect (DefaultMonitorURLs, DefaultRDAPBase); the constants below are the
// public installation's.
const (
	DefaultControlURL = "https://graph.whisper.online/api/query"
	DefaultRDAPURL    = "https://rdap.whisper.online"
	// DefaultConsoleURL is the user-facing console that hosts the device-authorization
	// (RFC 8628) login flow: POST /api/device/authorize and POST /api/device/token. It
	// is the default sign-in surface for `whisper login` (overridable with --console-url
	// for pre-prod - Postel: liberal in, sane zero-config default).
	DefaultConsoleURL = "https://console.whisper.security"
	// APIKeysURL is the page on that same console where a signed-in user creates and
	// copies an API key. Every "get a key" hint prints it (or its --console-url twin), so
	// a hint can never send the user to a different console from the one `whisper login`
	// signs in at. A signed-out visitor is sent through sign-in and brought back here.
	APIKeysURL = DefaultConsoleURL + APIKeysPath
	// APIKeysPath is that page's path, shared by every console the CLI may be pointed at.
	APIKeysPath = "/api-keys"
	// EndpointConsoleURL is the Endpoint Security console, where an account's
	// administrator manages its fleet (enrolled devices, containment, policy). It signs
	// people in through DefaultConsoleURL and returns them, but it issues no API keys and
	// runs no device flow, so it is named only where the reader manages endpoints.
	EndpointConsoleURL = "https://edr.whisper.security"
	// DefaultVerifyURL is the public, KEYLESS one-call identity-verification surface
	// GET /verify-identity?ip=<addr> runs the full agent-trust chain
	// server-side (reverse-DNS + FCrDNS + DANE-TLSA pin + the JWS identity doc) and
	// returns one signed-where-possible verdict. It is served on ANY gateway host; rdap
	// is the natural public default. Overridable with --verify-url for pre-prod.
	DefaultVerifyURL = "https://rdap.whisper.online"

	// userAgent names this client and no more: some of its requests go to hosts that are not ours.
	userAgent = "whisper-cli/2"
)

// controlUserAgent also names the release. It goes to the control plane alone, which counts the
// releases that still connect; it names no host, platform or account.
var controlUserAgent = userAgent

// SetRelease puts the client's release number in the User-Agent of its control-plane calls.
func SetRelease(version string) {
	if v := strings.TrimSpace(version); v != "" && !strings.ContainsAny(v, " \t\r\n") {
		controlUserAgent = "whisper-cli/" + v
	}
}

// DefaultMonitorURLs are the monitor SSE endpoints tried in rotation when no explicit
// --monitor-url override is given, one per backend of the installation in effect
// (instcfg): both nodes are active/active and answer identically, so a reconnect after a
// node failure lands on the healthy one. For the public installation they are
// https://ns1.whisper.online/monitor/stream and https://ns2.whisper.online/monitor/stream.
func DefaultMonitorURLs() []string { return instcfg.Current().MonitorURLs() }

// DefaultRDAPBase is the RDAP base of the installation in effect, which also serves the
// keyless identity check: DefaultRDAPURL for the public installation.
func DefaultRDAPBase() string { return instcfg.Current().RDAPURL() }

// Config configures a Client. Zero values fall back to the canonical defaults.
type Config struct {
	ControlURL string
	MonitorURL string
	RDAPURL    string
	VerifyURL  string
	EchoURL    string
	Cred       Credential
	// Timeout bounds a single control call (not the long-lived SSE stream). 0 => 30s.
	Timeout time.Duration
	// HTTPClient overrides the default (mainly for tests). When nil a client with the
	// embedded-CA TLS config is built.
	HTTPClient *http.Client
}

// Client is the single control-plane + RDAP + SSE client backing both surfaces.
type Client struct {
	controlURL string
	// monitorURLs are tried in rotation across reconnects (active/active ns nodes). An
	// explicit override pins the list to that one URL. monitorIdx advances on each
	// failed attempt so the next reconnect lands on the other node.
	monitorURLs []string
	monitorIdx  atomic.Uint32
	// lastEventID is the monitor stream's resume cursor: the last SSE id seen,
	// sent back as Last-Event-ID on every reconnect. It carries one position per ns
	// node, so a reconnect that lands on the other node is replayed what it missed.
	lastEventID atomic.Value
	rdapURL     string
	verifyURL   string
	echoURL     string
	cred        Credential
	http        *http.Client
	// sse is a separate client with NO overall timeout (the stream is long-lived); it
	// shares the control client's transport (and thus the embedded-CA TLS).
	sse *http.Client
}

// New builds a Client from cfg, applying canonical defaults and wiring the embedded-CA
// TLS into a fresh transport when no HTTPClient was supplied.
func New(cfg Config) *Client {
	control := orDefault(cfg.ControlURL, DefaultControl())
	monitors := DefaultMonitorURLs()
	if cfg.MonitorURL != "" {
		monitors = []string{cfg.MonitorURL}
	}
	rdap := orDefault(cfg.RDAPURL, DefaultRDAPBase())
	verify := orDefault(cfg.VerifyURL, DefaultRDAPBase())
	echo := orDefault(cfg.EchoURL, DefaultEcho(control))
	timeout := cfg.Timeout
	if timeout == 0 {
		timeout = 30 * time.Second
	}

	httpClient := cfg.HTTPClient
	var transport http.RoundTripper
	if httpClient == nil {
		tr := &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			TLSClientConfig:       TLSConfig(),
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          16,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
			DialContext: guardedDial(&net.Dialer{
				Timeout:   10 * time.Second,
				KeepAlive: 30 * time.Second,
			}),
		}
		transport = tr
		httpClient = &http.Client{Transport: tr, Timeout: timeout}
	} else {
		transport = httpClient.Transport
	}
	// Every control call goes out through the replay guard, so the HTTP/2 transport never resends a
	// request the server may already have processed.
	httpClient = guardReplays(keepKeyHome(httpClient))
	// The SSE client has no Timeout, since its streams are long-lived, and it is guarded too: its GETs
	// pass straight through, and a flow run is a POST that starts work on the server, so a reset after
	// the server read it must not run the flow a second time.
	sse := guardReplays(keepKeyHome(&http.Client{Transport: transport}))

	return &Client{
		controlURL:  control,
		monitorURLs: monitors,
		rdapURL:     rdap,
		verifyURL:   verify,
		echoURL:     echo,
		cred:        cfg.Cred,
		http:        httpClient,
		sse:         sse,
	}
}

// MonitorURL returns the monitor SSE endpoint the next stream attempt will use.
func (c *Client) MonitorURL() string {
	return c.monitorURLs[int(c.monitorIdx.Load())%len(c.monitorURLs)]
}

// Credential returns the resolved principal this client authenticates with.
func (c *Client) Credential() Credential { return c.cred }

// Agents runs CALL whisper.agents({op, args}) and returns the normalised envelope.
// It POSTs the JSON body the control plane documents; a transport error is wrapped
// with a helpful message (never an opaque failure).
func (c *Client) Agents(ctx context.Context, op string, args map[string]any) (*Envelope, error) {
	if op == "connect" {
		if err := RefuseIfEnforced(args); err != nil {
			return nil, err
		}
	}
	if readOnlyOp(op) {
		// A read changes nothing on the server, so it may be resent after any reset.
		ctx = withReplayOK(ctx)
	}
	held := heldWriteKey(ctx, op, args)
	key := held
	if key == "" {
		key = writeIdempotencyKey(op, args)
	}
	env, err := c.agentsOnce(ctx, op, args, key)
	if err == nil && env.wantsHostedProof(op, args) {
		// The tenant requires node-key enrolment and the signer added the proof: send it once more. The
		// refused call changed nothing and this one carries different arguments, so it is a new write and
		// gets a fresh key, since reusing the first would replay the stored refusal. A key the caller chose
		// cannot follow it there: the node reads a header and an argument that differ as a conflict, and
		// the caller's key on both would replay the refusal, so that combination is refused here.
		if callerIdempotencyKey(args) != "" {
			return nil, &ProblemError{Type: LocalActionableType, Status: 400, Title: "idempotency key and signed resend",
				Detail: "this call needs a signed resend, which is a new write, so it cannot reuse the idempotency key" +
					" you gave: run it again without the key"}
		}
		if held != "" {
			// a caller that repeats this write repeats both halves: the signed one keeps one key too
			return c.agentsOnce(ctx, op, args, held+"-signed")
		}
		return c.agentsOnce(ctx, op, args, newIdempotencyKey())
	}
	return env, err
}

// agentsOnce sends one whisper.agents call under key (none for a read) and, for a write, resends it
// when the node answers 503 with the op key of a write whose outcome it could not resolve: the same
// key, sent back as the node asked, so the write applies at most once however many times it is sent.
// A 503 that names no op key is not resent: a node that does not dedupe on the key would apply the
// write again.
func (c *Client) agentsOnce(ctx context.Context, op string, args map[string]any, key string) (*Envelope, error) {
	query, params := agentsRequest(op, args)
	for attempt := 0; ; attempt++ {
		env, status, hdr, err := c.query(ctx, query, params, key)
		if err != nil || key == "" || status != http.StatusServiceUnavailable || attempt >= maxWriteRetries {
			return env, err
		}
		opKey := hdr.Get(OpKeyHeader)
		if !validIdempotencyKey(opKey) {
			return env, err
		}
		key = opKey
		select {
		case <-ctx.Done():
			return env, nil
		case <-time.After(retryWait(hdr)):
		}
	}
}

// EnforcedHolder and EnforcedHolders are the enforce package's local, non-blocking lookups, as vars so a
// test can stand in for a run held by root.
var (
	EnforcedHolder  = enforce.EnforcedHolder
	EnforcedHolders = enforce.EnforcedHolders
)

// RefuseIfEnforced is the check every op:connect makes before it leaves this host. op:connect
// replaces whatever peer the box holds for the /128, so a session for an agent that an enforced run on
// this host holds would cut that run's tunnel at the box. It used to be each command's own decision and
// only three made it; here it covers every command, the TUI, the MCP tools and anything added later.
// The selector is read as the box reads it (agent, else its address alias), with any zone dropped. A
// connect that names no agent is refused only while some enforced run is live here, because the box
// would pick the agent itself. Returns a *enforce.HeldError, never anything that reached the network.
func RefuseIfEnforced(args map[string]any) error {
	// Exactly the box's reading (optStringAlias): agent when it is a string, even a blank one, else address
	// when that is a string; a blank or absent selector means the box picks the agent itself.
	sel := ""
	if v, ok := args["agent"].(string); ok {
		sel = v
	} else if v, ok := args["address"].(string); ok {
		sel = v
	}
	sel = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(sel), "["), "]")
	if sel == "" {
		if held := EnforcedHolders(); len(held) > 0 {
			return &enforce.HeldError{Addr: held[0], PID: EnforcedHolder(held[0]), Exclusive: true, Unnamed: true}
		}
		return nil
	}
	a, err := netip.ParseAddr(sel)
	if err != nil {
		return nil // an id or a name: the callers resolve those to the /128 first, and lock it after
	}
	a = a.WithZone("").Unmap()
	if pid := EnforcedHolder(a); pid > 0 {
		return &enforce.HeldError{Addr: a, PID: pid, Exclusive: true}
	}
	return nil
}

// Query runs an arbitrary control-plane Cypher query (whisper.agents OR a cognition
// verb) and returns the normalised envelope. The query is sent in the POST body the
// service documents: {"query": "..."}.
func (c *Client) Query(ctx context.Context, query string) (*Envelope, error) {
	env, _, _, err := c.query(ctx, query, nil, "")
	return env, err
}

// query is Query with optional parameters and an optional Idempotency-Key, returning the reply's HTTP status and headers too.
func (c *Client) query(ctx context.Context, query string, params map[string]any, idemKey string) (*Envelope, int, http.Header, error) {
	if c.cred.IsZero() {
		return nil, 0, nil, noKeyError("no API key")
	}
	ask := map[string]any{"query": query}
	if params != nil {
		ask["parameters"] = params
	}
	body, err := json.Marshal(ask)
	if err != nil {
		return nil, 0, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.controlURL, strings.NewReader(string(body)))
	if err != nil {
		return nil, 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", controlUserAgent)
	if idemKey != "" {
		// Set under its lower-case spelling, which the wire reads the same (header names are
		// case-insensitive) but net/http's isReplayable does not: it looks up the canonical
		// "Idempotency-Key" and, finding it, treats the POST as safe to resend on its own when a reused
		// connection dies before the reply. That resend would follow none of agentsOnce's rules, and a
		// node that does not yet dedupe on the key would apply the write twice. A request that never left
		// is still resent (net/http's nothing-written rule, which does not read the header).
		req.Header[idempotencyKeyWire] = []string{idemKey}
	}
	c.applyAuth(req)

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, 0, nil, &UnreachableError{URL: c.controlURL, Err: err}
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20)) // 16 MiB cap - generous, never unbounded
	if err != nil {
		return nil, resp.StatusCode, resp.Header, &UnreachableError{URL: c.controlURL, Err: err, reading: true}
	}
	env, err := DecodeEnvelope(raw, resp.StatusCode)
	markControl(env, resp.StatusCode)
	return env, resp.StatusCode, resp.Header, err
}

// StreamMonitor opens the live SSE monitor stream and emits each decoded event on
// emit() until ctx is cancelled or the stream ends. agentAddr (a /128 address, NOT an
// agent id - see the dev guide) optionally narrows the stream within the tenant;
// pass "" for the whole tenant. A non-2xx response is surfaced as a *ProblemError
// (e.g. 503 subscriber-cap with Retry-After) so the caller can back off.
func (c *Client) StreamMonitor(ctx context.Context, agentAddr string, emit func(MonitorEvent)) error {
	rotate, err := c.streamMonitor(ctx, c.MonitorURL(), agentAddr, nil, true, emit)
	if rotate {
		c.monitorIdx.Add(1) // fail over: next reconnect tries the other node
	}
	return err
}

// MonitorURLs returns every monitor endpoint this client knows: the active/active pair
// by default, or the one pinned URL. Each node's stream carries the events THAT node
// served, so a caller that must see every event follows all of them.
func (c *Client) MonitorURLs() []string {
	return append([]string(nil), c.monitorURLs...)
}

// StreamMonitorAt is StreamMonitor against one named endpoint, with no rotation, and
// with an optional kinds narrow (?kind=lookups): the server sends only those event
// kinds, and a server that predates the narrow ignores it, so the caller still checks
// each event's Kind. It neither sends nor moves the client's Last-Event-ID
// cursor: a caller following every node runs one of these per node at once,
// and one shared cursor written by both streams would resume each node from a
// position the other one stored. Such a caller covers its own gaps.
func (c *Client) StreamMonitorAt(ctx context.Context, monitorURL, agentAddr string, kinds []string, emit func(MonitorEvent)) error {
	_, err := c.streamMonitor(ctx, monitorURL, agentAddr, kinds, false, emit)
	return err
}

// streamMonitor is the one stream read. rotate reports a failure that should move the
// next attempt to the other node (unreachable, or a non-2xx answer). resume sends the
// client's Last-Event-ID cursor and records each id the stream carries.
func (c *Client) streamMonitor(ctx context.Context, monitorURL, agentAddr string, kinds []string, resume bool, emit func(MonitorEvent)) (rotate bool, err error) {
	if c.cred.IsZero() {
		return false, &ProblemError{Status: 401, Detail: "no API key for the monitor stream"}
	}
	u, err := url.Parse(monitorURL)
	if err != nil {
		return false, err
	}
	q := u.Query()
	if a := strings.TrimSpace(agentAddr); a != "" {
		q.Set("agent", a) // the ?agent= narrow takes a /128 literal
	}
	if len(kinds) > 0 {
		q.Set("kind", strings.Join(kinds, ","))
	}
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("User-Agent", userAgent)
	if id := c.LastEventID(); resume && id != "" {
		req.Header.Set("Last-Event-ID", id) // resume, here or on the other node
	}
	c.applyAuth(req)

	resp, err := c.sse.Do(req)
	if err != nil {
		return true, fmt.Errorf("monitor stream unreachable at %s: %w", monitorURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		pe := &ProblemError{Status: resp.StatusCode, Detail: "monitor stream rejected the request"}
		if resp.StatusCode == http.StatusServiceUnavailable {
			pe.Detail = "monitor subscriber cap reached - back off and retry"
		}
		return true, pe
	}
	if !resume {
		return false, ReadSSE(ctx, resp.Body, emit)
	}
	return false, ReadSSEWithID(ctx, resp.Body, emit, func(id string) { c.lastEventID.Store(id) })
}

// LastEventID is the monitor stream's current resume cursor, "" before any was seen.
func (c *Client) LastEventID() string {
	id, _ := c.lastEventID.Load().(string)
	return id
}

// applyAuth sets exactly ONE auth header from the resolved credential: an et_ monitor
// token as Authorization: Bearer, an owner key as X-API-Key.
func (c *Client) applyAuth(req *http.Request) {
	if c.cred.Bearer {
		req.Header.Set("Authorization", "Bearer "+c.cred.Value)
	} else {
		req.Header.Set("X-API-Key", c.cred.Value)
	}
}

func orDefault(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return v
}
