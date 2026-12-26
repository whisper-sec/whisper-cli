// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/whisper-sec/whisper-cli/internal/relay"
)

// relay_serve.go is `whisper relay serve`, the whalenet ciphertext relay. The
// relay itself is internal/relay, which links nothing that decrypts; this file only reads its flags, its key
// file and its pair list, and serves /healthz and /metrics on a loopback admin bind.

func newRelayCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "relay",
		Short: "Run a whalenet ciphertext relay",
		Long: "A whalenet relay forwards the datagrams of WireGuard sessions that run end to end between\n" +
			"two nodes. It holds no key that could open them: it routes on the cleartext WireGuard header\n" +
			"and on a short hello by which each node proves its source.",
		RunE: parentRunE,
	}
	cmd.AddCommand(newRelayServeCmd(), newRelayEntryCmd())
	return cmd
}

func newRelayServeCmd() *cobra.Command {
	var (
		keyPath, prevKeyPath, prevUntil, listPath, listHeader, admin, v6Site, v4Site string
		v6Port                                                                       uint16
	)
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Serve as a relay site",
		Long: "Serve as a whalenet relay site.\n\n" +
			"  --relay-key   the relay's X25519 private key: a file of mode 0600 holding 32 bytes in\n" +
			"                base64. Its public half is the relay's id. Under systemd, pass it as a\n" +
			"                credential (LoadCredential=) and give its path as %d/key, or a bare\n" +
			"                credential name such as key, which is read from $CREDENTIALS_DIRECTORY.\n" +
			"  --pair-list   the permitted pair list, a file or the control plane's URL, re-read every 5 s;\n" +
			"                the last good list is kept on any fault. Until the first good read the relay\n" +
			"                serves but forwards nothing.\n" +
			"  --v6-site     the site's IPv6 /96, AnyIP-routed to this host; each pair has its own\n" +
			"                address in it.\n" +
			"  --v4-site     the site's IPv4 address; each pair has its own port on it.\n\n" +
			"After a key rotation, pass the old key as --previous-key with --previous-until set to the\n" +
			"new key's publication plus 61 days. A revoked key is never passed: it gets no overlap.\n\n" +
			"Metrics and /healthz are served on --admin, which must be a loopback address.",
		Example: "  whisper relay serve --relay-key /etc/whisper-relay/key --pair-list /var/lib/whisper-relay/pairs.json \\\n" +
			"    --v6-site 2001:db8:77::/96 --v4-site 192.0.2.10",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if keyPath == "" || listPath == "" {
				return errors.New("relay serve needs --relay-key and --pair-list")
			}
			cfg := relay.Config{V6Port: v6Port}
			if v6Site != "" {
				p, err := netip.ParsePrefix(strings.TrimSpace(v6Site))
				if err != nil {
					return fmt.Errorf("--v6-site %q is not a prefix: %w", v6Site, err)
				}
				cfg.V6Site = p
			}
			if v4Site != "" {
				a, err := netip.ParseAddr(strings.TrimSpace(v4Site))
				if err != nil {
					return fmt.Errorf("--v4-site %q is not an address: %w", v4Site, err)
				}
				cfg.V4Site = a
			}
			adminAP, err := netip.ParseAddrPort(admin)
			if err != nil || !adminAP.Addr().IsLoopback() {
				return fmt.Errorf("--admin %q must be a loopback address and port", admin)
			}
			key, err := readRelayKey(keyPath)
			if err != nil {
				return err
			}
			list, err := pairListSource(listPath, listHeader)
			if err != nil {
				return err
			}
			logf := func(format string, args ...any) { fmt.Fprintf(cmd.ErrOrStderr(), format+"\n", args...) }
			cfg.Logf = logf
			// With a previous key, the relay starts on it and rotates to the current one, so the previous
			// key keeps its overlap; without one, it starts on the current key alone.
			first := key
			var until time.Time
			if prevKeyPath != "" {
				if until, err = time.Parse(time.RFC3339, prevUntil); err != nil {
					return fmt.Errorf("--previous-until %q is not an RFC 3339 time", prevUntil)
				}
				if first, err = readRelayKey(prevKeyPath); err != nil {
					return err
				}
			}
			r, err := relay.New(cfg, first)
			if err != nil {
				return err
			}
			if prevKeyPath != "" {
				if err := r.Rotate(time.Now(), key, until); err != nil {
					return err
				}
			}
			id := r.ID()
			logf("relay: id %s", base64.StdEncoding.EncodeToString(id[:]))
			srv := &relay.Server{Relay: r, Source: list, Logf: logf}

			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			ln, err := net.Listen("tcp", adminAP.String())
			if err != nil {
				return fmt.Errorf("could not open the admin bind %s: %w", adminAP, err)
			}
			hs := &http.Server{Handler: relayAdmin(srv), ReadHeaderTimeout: 5 * time.Second}
			go func() { _ = hs.Serve(ln) }()
			defer func() {
				sctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				_ = hs.Shutdown(sctx)
			}()
			return srv.Serve(ctx)
		},
	}
	f := cmd.Flags()
	f.StringVar(&keyPath, "relay-key", "", "file holding the relay's X25519 private key (base64, mode 0600), or a systemd credential name")
	f.StringVar(&prevKeyPath, "previous-key", "", "file or systemd credential name holding the previous relay key, accepted until --previous-until")
	f.StringVar(&prevUntil, "previous-until", "", "end of the previous key's overlap (RFC 3339)")
	f.StringVar(&listPath, "pair-list", "", "file or http(s) URL of the permitted pair list (JSON)")
	f.StringVar(&listHeader, "pair-list-header", "", "file or systemd credential name holding one header line (Name: value) sent to the pair-list URL; over http only to a loopback or private address")
	f.StringVar(&v6Site, "v6-site", "", "the site's IPv6 /96")
	f.Uint16Var(&v6Port, "v6-port", 4500, "the UDP port pairs use on the IPv6 site")
	f.StringVar(&v4Site, "v4-site", "", "the site's IPv4 address")
	f.StringVar(&admin, "admin", "127.0.0.1:9466", "loopback address for /healthz and /metrics")
	return cmd
}

// readRelayKey reads a relay private key and refuses one that others can read.
//
// Under systemd the key arrives as a credential (LoadCredential=). A bare name with no path separator is
// then read from $CREDENTIALS_DIRECTORY, which is how a key passed through an EnvironmentFile (where %d is
// not expanded) finds it. A credential file is root's, mode 0440 on screen, with a POSIX ACL that grants
// read to the unit's user alone: the group bits shown are the ACL mask, not a group's access. So a file
// in $CREDENTIALS_DIRECTORY is held only to "no access for others"; any other file to "owner only".
func readRelayKey(path string) ([relay.KeySize]byte, error) {
	var k [relay.KeySize]byte
	credDir := os.Getenv("CREDENTIALS_DIRECTORY")
	path = credentialPath(path)
	st, err := os.Stat(path)
	if err != nil {
		return k, fmt.Errorf("could not read the relay key: %w", err)
	}
	if runtime.GOOS != "windows" {
		forbidden := os.FileMode(0o077)
		if credDir != "" && sameDirInode(filepath.Dir(path), credDir) {
			forbidden = 0o007
		}
		if st.Mode().Perm()&forbidden != 0 {
			return k, fmt.Errorf("the relay key %s is readable by others (mode %o): chmod 600 it", path, st.Mode().Perm())
		}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return k, fmt.Errorf("could not read the relay key: %w", err)
	}
	s := strings.TrimSpace(string(b))
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		raw, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(s, "="))
	}
	if err != nil || len(raw) != relay.KeySize {
		return k, errors.New("the relay key file does not hold 32 bytes of base64")
	}
	copy(k[:], raw)
	return k, nil
}

// credentialPath is where a bare name is read from under systemd; any other path is itself.
func credentialPath(path string) string {
	if dir := os.Getenv("CREDENTIALS_DIRECTORY"); dir != "" && path != "" && !strings.ContainsAny(path, `/\`) {
		return filepath.Join(dir, path)
	}
	return path
}

// sameDirInode reports whether two paths name the same directory, by path and then by inode.
func sameDirInode(a, b string) bool {
	if filepath.Clean(a) == filepath.Clean(b) {
		return true
	}
	sa, errA := os.Stat(a)
	sb, errB := os.Stat(b)
	return errA == nil && errB == nil && os.SameFile(sa, sb)
}

// relayAdmin serves /healthz (200 with a good list and open sockets, 503 otherwise) and /metrics.
func relayAdmin(srv *relay.Server) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		ok, lastErr := srv.Healthy()
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		if !ok {
			w.WriteHeader(http.StatusServiceUnavailable)
			if lastErr != "" {
				fmt.Fprintf(w, "not serving: %s\n", lastErr)
				return
			}
			fmt.Fprintln(w, "not serving")
			return
		}
		if lastErr != "" {
			fmt.Fprintf(w, "ok (last list read failed, serving the last good list: %s)\n", lastErr)
			return
		}
		fmt.Fprintln(w, "ok")
	})
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		srv.Relay.Metrics().WritePrometheus(w)
	})
	return mux
}
