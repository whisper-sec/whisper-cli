// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/whisper-sec/whisper-cli/internal/relay"
)

// relay_list.go is what joins a relay to the control plane: it reads the list of permitted pairs over HTTP, and it
// makes the signed entry by which nodes learn of the relay.

// maxPairList bounds the list a relay reads: about 100,000 pairs.
const maxPairList = 128 << 20

// httpPairList reads the pair list from the control plane. An unchanged list costs one 304.
type httpPairList struct {
	url           string
	header, value string // sent with every read, "" for none
	client        *http.Client
	etag          string
	last          []byte
}

// pairListSource is the list named by --pair-list: a file, or an http or https URL.
func pairListSource(from, headerPath string) (relay.ListSource, error) {
	if !strings.HasPrefix(from, "http://") && !strings.HasPrefix(from, "https://") {
		if headerPath != "" {
			return nil, errors.New("--pair-list-header goes with a --pair-list URL")
		}
		return relay.FileList(from), nil
	}
	u, err := url.Parse(from)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("--pair-list %q is not a URL", from)
	}
	if headerPath != "" && u.Scheme == "http" && !nearHost(u.Hostname()) {
		return nil, fmt.Errorf("--pair-list-header is not sent to %s over http, where anyone on the way can read it: "+
			"use https, or the loopback or private address of the control plane", u.Hostname())
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if u.Scheme == "http" && nearHost(u.Hostname()) {
		tr.Proxy = nil // it is dialled directly: a proxy of the environment would read the header
	}
	h := &httpPairList{url: from, client: &http.Client{Timeout: 4 * time.Second, Transport: tr,
		// the header goes to the named host and nowhere else
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	if headerPath != "" {
		b, err := os.ReadFile(credentialPath(headerPath))
		if err != nil {
			return nil, fmt.Errorf("could not read the pair-list header: %w", err)
		}
		name, value, ok := strings.Cut(strings.TrimSpace(string(b)), ":")
		if value = strings.TrimSpace(value); !ok || name == "" || value == "" || strings.ContainsAny(name+value, " \t\r\n") {
			return nil, errors.New("the pair-list header file does not hold one line, `Name: value`")
		}
		h.header, h.value = name, value
	}
	return h, nil
}

// sharedSpace is RFC 6598's 100.64.0.0/10, which is not routed on the internet; mesh networks number their hosts from it.
var sharedSpace = netip.MustParsePrefix("100.64.0.0/10")

// nearHost says whether host is this machine or a private address, by what is written: a name could lead anywhere.
func nearHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	a, err := netip.ParseAddr(host)
	a = a.Unmap()
	return err == nil && (a.IsLoopback() || a.IsPrivate() || sharedSpace.Contains(a))
}

// ReadList is called from one goroutine. Any answer but the list, or word that it has not changed, is an error,
// and the relay then keeps the list it has.
func (h *httpPairList) ReadList(ctx context.Context) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, h.url, nil)
	if err != nil {
		return nil, err
	}
	if h.header != "" {
		req.Header.Set(h.header, h.value)
	}
	if h.etag != "" {
		req.Header.Set("If-None-Match", h.etag)
	}
	resp, err := h.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified && h.last != nil {
		return h.last, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the pair list was answered with %s", resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxPairList+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxPairList {
		return nil, errors.New("the pair list is too long to read")
	}
	if _, err := relay.ParseList(b); err != nil {
		return nil, err // it must not be answered again by a 304
	}
	h.last, h.etag = b, resp.Header.Get("ETag")
	return b, nil
}

func newRelayEntryCmd() *cobra.Command {
	var (
		name, keyPath, id, v6Site, v4Site, as string
		v6Port                                uint16
		revoked                               bool
	)
	cmd := &cobra.Command{
		Use:   "entry",
		Short: "Sign a relay into the list nodes read",
		Long: "Print the entry of one relay, signed by a witness, as one line of JSON. The control plane hands the\n" +
			"entries to every node, and a node uses only what the witness signed.\n\n" +
			"The witness is an agent whose identity key this host holds. It vouches for the relay's key and for\n" +
			"where the relay answers, so sign on a host you trust, not on the relay.\n\n" +
			"While a relay's key is rotated, keep the entries of both keys in the list. To revoke a key, sign an\n" +
			"entry for it with --revoked and leave that one in the list.",
		Example: "  whisper relay entry --as {witness-address} --name ams1 --relay-id {id} --v6-site 2001:db8:77::/96 --v4-site 192.0.2.10",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if (keyPath == "") == (id == "") {
				return errors.New("name the relay's key with --relay-id (its public id) or --relay-key (its key file)")
			}
			if keyPath != "" {
				k, err := readRelayKey(keyPath)
				if err != nil {
					return err
				}
				pub, err := relay.PublicKey(k)
				if err != nil {
					return err
				}
				id = base64.StdEncoding.EncodeToString(pub[:])
			}
			addr, err := netip.ParseAddr(strings.TrimSpace(as))
			if err != nil {
				return errors.New("--as is the address of the agent that signs")
			}
			kp := hostedSigningKey("", addr)
			if kp == nil || kp.Private == nil {
				return fmt.Errorf("this host holds no identity key of %s", addr)
			}
			e := relay.Entry{Name: strings.TrimSpace(name), Key: strings.TrimSpace(id), IssuedMs: time.Now().UnixMilli(), Revoked: revoked,
				V6Site: strings.TrimSpace(v6Site), V4Site: strings.TrimSpace(v4Site)}
			if e.V6Site != "" {
				e.V6Port = v6Port
			}
			if e, err = e.Sign(kp.Private); err != nil {
				return err
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(e)
		},
	}
	f := cmd.Flags()
	f.StringVar(&as, "as", "", "address of the agent that signs as the witness")
	f.StringVar(&name, "name", "", "the relay's name, as status shows it")
	f.StringVar(&id, "relay-id", "", "the relay's id, which whisper relay serve prints when it starts")
	f.StringVar(&keyPath, "relay-key", "", "the relay's key file, instead of --relay-id")
	f.StringVar(&v6Site, "v6-site", "", "the site's IPv6 /96")
	f.Uint16Var(&v6Port, "v6-port", 4500, "the UDP port pairs use on the IPv6 site")
	f.StringVar(&v4Site, "v4-site", "", "the site's IPv4 address")
	f.BoolVar(&revoked, "revoked", false, "revoke this key: no node uses it again")
	return cmd
}
