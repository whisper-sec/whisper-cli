// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

// Package rulepack is the central rule channel's on-host half. One signed
// pack carries a tenant's Sigma rules AND its ransomware watch profiles under
// ONE version number, so "which rules is this host running" is a single
// integer every host reports the same way.
//
// The shape, and why it is this shape:
//
//   - ONE VERSION FOR EVERYTHING. Sigma rules (sigma/*.yml) and watch profiles
//     (watch/*.json) travel in the same pack. Two channels with two versions
//     would let a host run this week's rules against last week's watch list,
//     and nobody could tell from a report.
//   - SIGNED, VERIFIED BEFORE A BYTE LANDS. The pack is a JSON envelope whose
//     manifest is signed with Ed25519 over a domain-separated message. The
//     manifest names every file with its size and SHA-256; a file that is not
//     in the manifest, or does not match it, refuses the whole pack. Nothing
//     is written until every check has passed.
//   - MONOTONIC. A pack older than the installed one is refused (a replayed
//     old pack must not roll a host back to rules it has outgrown). The same
//     version with the same manifest is an idempotent no-op; the same version
//     with a DIFFERENT manifest is equivocation and is refused loudly.
//   - ATOMIC. Files go into a fresh version directory, then one rename of the
//     ACTIVE pointer file flips the host to it. A crash at any point leaves
//     either the old pack or the new one active, never a mix.
//   - BOUNDED AND LIBERAL WHERE IT IS SAFE. Paths are confined to two
//     directories and two suffix families, sizes are capped, and the reader
//     accepts the manifest's path spelled with either slash.
//
// This package performs no network I/O. Fetching the pack is the caller's
// job; this is the verify-and-install path every fetcher shares.
package rulepack

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// SchemaVersion is the manifest schema this build understands.
const SchemaVersion = 1

// signingDomain prefixes every signed message so a pack signature can never
// be replayed as a signature over anything else the same key signs.
const signingDomain = "whisper-rulepack-v1\n"

// Bounds. A pack is a few dozen small YAML and JSON files; these caps are an
// order of magnitude above that and exist so a hostile pack cannot exhaust
// memory or disk.
const (
	MaxFiles       = 512
	MaxFileBytes   = 256 << 10
	MaxTotalBytes  = 8 << 20
	MaxPackBytes   = 16 << 20 // envelope on the wire, base64 included
	activeFileName = "ACTIVE"
)

// Errors a caller can branch on.
var (
	ErrBadSignature  = errors.New("rulepack: signature does not verify against any trusted key")
	ErrUnknownKey    = errors.New("rulepack: pack is signed by a key this host does not trust")
	ErrMalformed     = errors.New("rulepack: malformed pack")
	ErrDowngrade     = errors.New("rulepack: pack is older than the installed one")
	ErrEquivocation  = errors.New("rulepack: same version, different content")
	ErrNoActivePack  = errors.New("rulepack: no pack installed")
	ErrSchemaVersion = errors.New("rulepack: unsupported manifest schema")
)

// FileEntry names one file of the pack.
type FileEntry struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// Manifest is the signed part of a pack.
type Manifest struct {
	Schema    int         `json:"schema"`
	Version   uint64      `json:"version"`
	Published time.Time   `json:"published"`
	Files     []FileEntry `json:"files"`
}

// Envelope is the pack as it travels. Manifest is the exact signed manifest
// bytes, base64: every field of the envelope is a plain string, so any JSON
// round-trip on the way (a store, a proxy, another language's serializer) can
// reorder or re-space the envelope without touching what was signed.
type Envelope struct {
	Manifest string            `json:"manifest"`
	KeyID    string            `json:"key_id"`
	Sig      string            `json:"sig"`
	Files    map[string]string `json:"files"` // path -> base64(std) content
}

// Pack is a verified pack, ready to install.
type Pack struct {
	Manifest       Manifest
	ManifestSHA256 string
	KeyID          string
	Files          map[string][]byte
}

// KeyID derives the identifier of a public key: the first 8 bytes of its
// SHA-256, hex. Short enough to log, long enough not to collide in a trust
// set of a handful of keys.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

// TrustedKeys maps KeyID to public key.
type TrustedKeys map[string]ed25519.PublicKey

// NewTrustedKeys builds a trust set from public keys.
func NewTrustedKeys(pubs ...ed25519.PublicKey) TrustedKeys {
	t := make(TrustedKeys, len(pubs))
	for _, p := range pubs {
		if len(p) == ed25519.PublicKeySize {
			t[KeyID(p)] = p
		}
	}
	return t
}

// Sign builds a signed envelope. It is the publisher's half and the test
// fixture's: the manifest is derived from files, so the two cannot disagree.
func Sign(version uint64, published time.Time, files map[string][]byte, priv ed25519.PrivateKey) ([]byte, error) {
	if len(files) == 0 || len(files) > MaxFiles {
		return nil, fmt.Errorf("%w: %d files (want 1..%d)", ErrMalformed, len(files), MaxFiles)
	}
	m := Manifest{Schema: SchemaVersion, Version: version, Published: published.UTC().Truncate(time.Second)}
	enc := make(map[string]string, len(files))
	var total int64
	for p, b := range files {
		clean, err := cleanPath(p)
		if err != nil {
			return nil, err
		}
		if len(b) > MaxFileBytes {
			return nil, fmt.Errorf("%w: %s is %d bytes (cap %d)", ErrMalformed, clean, len(b), MaxFileBytes)
		}
		total += int64(len(b))
		sum := sha256.Sum256(b)
		m.Files = append(m.Files, FileEntry{Path: clean, Size: int64(len(b)), SHA256: hex.EncodeToString(sum[:])})
		enc[clean] = base64.StdEncoding.EncodeToString(b)
	}
	if total > MaxTotalBytes {
		return nil, fmt.Errorf("%w: %d bytes in total (cap %d)", ErrMalformed, total, MaxTotalBytes)
	}
	sort.Slice(m.Files, func(i, j int) bool { return m.Files[i].Path < m.Files[j].Path })
	mb, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	sig := ed25519.Sign(priv, signedMessage(mb))
	pub, _ := priv.Public().(ed25519.PublicKey)
	return json.Marshal(Envelope{
		Manifest: base64.StdEncoding.EncodeToString(mb),
		KeyID:    KeyID(pub),
		Sig:      base64.StdEncoding.EncodeToString(sig),
		Files:    enc,
	})
}

func signedMessage(manifest []byte) []byte {
	msg := make([]byte, 0, len(signingDomain)+len(manifest))
	msg = append(msg, signingDomain...)
	return append(msg, manifest...)
}

// Verify checks a pack end to end and returns it decoded. It is total: any
// input, however hostile, yields a Pack or an error, never a panic.
func Verify(raw []byte, trusted TrustedKeys) (*Pack, error) {
	if len(raw) > MaxPackBytes {
		return nil, fmt.Errorf("%w: %d bytes on the wire (cap %d)", ErrMalformed, len(raw), MaxPackBytes)
	}
	var env Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("%w: envelope: %v", ErrMalformed, err)
	}
	mb, err := decodeB64(env.Manifest)
	if err != nil || len(mb) == 0 {
		return nil, fmt.Errorf("%w: manifest is not base64", ErrMalformed)
	}
	pub, ok := trusted[strings.ToLower(strings.TrimSpace(env.KeyID))]
	if !ok {
		return nil, fmt.Errorf("%w (key_id %q)", ErrUnknownKey, env.KeyID)
	}
	sig, err := decodeB64(env.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("%w: signature is not %d bytes of base64", ErrMalformed, ed25519.SignatureSize)
	}
	if !ed25519.Verify(pub, signedMessage(mb), sig) {
		return nil, ErrBadSignature
	}
	// Only now, with the signature good, is the manifest worth parsing.
	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(mb))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("%w: manifest: %v", ErrMalformed, err)
	}
	if m.Schema != SchemaVersion {
		return nil, fmt.Errorf("%w: %d (this build reads %d)", ErrSchemaVersion, m.Schema, SchemaVersion)
	}
	if m.Version == 0 {
		return nil, fmt.Errorf("%w: version 0", ErrMalformed)
	}
	if len(m.Files) == 0 || len(m.Files) > MaxFiles {
		return nil, fmt.Errorf("%w: %d files (want 1..%d)", ErrMalformed, len(m.Files), MaxFiles)
	}
	if len(env.Files) != len(m.Files) {
		return nil, fmt.Errorf("%w: %d files carried, %d in the manifest", ErrMalformed, len(env.Files), len(m.Files))
	}
	carried := make(map[string]string, len(env.Files))
	for p, b := range env.Files {
		clean, err := cleanPath(p)
		if err != nil {
			return nil, err
		}
		if _, dup := carried[clean]; dup {
			return nil, fmt.Errorf("%w: %s carried twice", ErrMalformed, clean)
		}
		carried[clean] = b
	}
	files := make(map[string][]byte, len(m.Files))
	var total int64
	for _, fe := range m.Files {
		clean, err := cleanPath(fe.Path)
		if err != nil {
			return nil, err
		}
		if _, dup := files[clean]; dup {
			return nil, fmt.Errorf("%w: %s listed twice", ErrMalformed, clean)
		}
		if fe.Size < 0 || fe.Size > MaxFileBytes {
			return nil, fmt.Errorf("%w: %s size %d out of range", ErrMalformed, clean, fe.Size)
		}
		total += fe.Size
		if total > MaxTotalBytes {
			return nil, fmt.Errorf("%w: more than %d bytes in total", ErrMalformed, MaxTotalBytes)
		}
		enc, ok := carried[clean]
		if !ok {
			return nil, fmt.Errorf("%w: %s is in the manifest but not carried", ErrMalformed, clean)
		}
		b, err := decodeB64(enc)
		if err != nil {
			return nil, fmt.Errorf("%w: %s: %v", ErrMalformed, clean, err)
		}
		if int64(len(b)) != fe.Size {
			return nil, fmt.Errorf("%w: %s is %d bytes, manifest says %d", ErrMalformed, clean, len(b), fe.Size)
		}
		sum := sha256.Sum256(b)
		if !strings.EqualFold(hex.EncodeToString(sum[:]), fe.SHA256) {
			return nil, fmt.Errorf("%w: %s does not match its manifest digest", ErrMalformed, clean)
		}
		files[clean] = b
	}
	ms := sha256.Sum256(mb)
	return &Pack{Manifest: m, ManifestSHA256: hex.EncodeToString(ms[:]), KeyID: KeyID(pub), Files: files}, nil
}

// decodeB64 accepts standard or URL-safe base64, padded or not (liberal in
// what we accept; the content is integrity-checked against the manifest).
func decodeB64(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("not base64")
}

// cleanPath confines a pack path to sigma/<name>.yml|.yaml or
// watch/<name>.json: exactly one directory level, no traversal, no hidden
// files. A backslash is read as a slash.
func cleanPath(p string) (string, error) {
	q := strings.ReplaceAll(strings.TrimSpace(p), `\`, "/")
	bad := func(why string) (string, error) {
		return "", fmt.Errorf("%w: path %q: %s", ErrMalformed, p, why)
	}
	if q == "" || strings.HasPrefix(q, "/") || strings.Contains(q, "..") || strings.ContainsRune(q, 0) {
		return bad("not a relative pack path")
	}
	if path.Clean(q) != q {
		return bad("not in canonical form")
	}
	dir, name := path.Split(q)
	if name == "" || strings.HasPrefix(name, ".") || strings.Contains(name, ":") {
		return bad("bad file name")
	}
	ext := strings.ToLower(path.Ext(name))
	switch dir {
	case "sigma/":
		if ext != ".yml" && ext != ".yaml" {
			return bad("sigma files are .yml or .yaml")
		}
	case "watch/":
		if ext != ".json" {
			return bad("watch profiles are .json")
		}
	default:
		return bad("pack files live under sigma/ or watch/")
	}
	return q, nil
}

// Status is what a host reports about its installed pack.
type Status struct {
	Version        uint64    `json:"version"`
	ManifestSHA256 string    `json:"manifest_sha256"`
	KeyID          string    `json:"key_id"`
	Published      time.Time `json:"published"`
	Installed      time.Time `json:"installed"`
	Dir            string    `json:"-"`
}

// SigmaDir is the active pack's Sigma rule directory (the sensor's RuleDir).
func (s Status) SigmaDir() string { return filepath.Join(s.Dir, "sigma") }

// WatchDir is the active pack's directory of watch profiles.
func (s Status) WatchDir() string { return filepath.Join(s.Dir, "watch") }

// active is the ACTIVE pointer file's content.
type active struct {
	Version        uint64    `json:"version"`
	ManifestSHA256 string    `json:"manifest_sha256"`
	KeyID          string    `json:"key_id"`
	Published      time.Time `json:"published"`
	Installed      time.Time `json:"installed"`
}

func versionDir(root string, v uint64) string {
	return filepath.Join(root, "v"+strconv.FormatUint(v, 10))
}

// Current reads the installed pack's status. ErrNoActivePack means nothing is
// installed yet, which is the normal state of a fresh host.
func Current(root string) (Status, error) {
	b, err := os.ReadFile(filepath.Join(root, activeFileName))
	if errors.Is(err, os.ErrNotExist) {
		return Status{}, ErrNoActivePack
	}
	if err != nil {
		return Status{}, err
	}
	var a active
	if err := json.Unmarshal(b, &a); err != nil || a.Version == 0 {
		return Status{}, fmt.Errorf("rulepack: %s is unreadable: %v", filepath.Join(root, activeFileName), err)
	}
	return Status{
		Version: a.Version, ManifestSHA256: a.ManifestSHA256, KeyID: a.KeyID,
		Published: a.Published, Installed: a.Installed, Dir: versionDir(root, a.Version),
	}, nil
}

// Install writes a verified pack under root and makes it active. It returns
// the new status and whether anything changed (false for an idempotent
// re-install of the active version).
func Install(root string, p *Pack, now time.Time) (Status, bool, error) {
	if p == nil {
		return Status{}, false, fmt.Errorf("%w: nil pack", ErrMalformed)
	}
	cur, err := Current(root)
	prev := uint64(0)
	switch {
	case err == nil:
		if p.Manifest.Version < cur.Version {
			return cur, false, fmt.Errorf("%w: offered v%d, installed v%d", ErrDowngrade, p.Manifest.Version, cur.Version)
		}
		if p.Manifest.Version == cur.Version {
			if p.ManifestSHA256 == cur.ManifestSHA256 {
				return cur, false, nil
			}
			return cur, false, fmt.Errorf("%w: v%d manifest %s, installed %s", ErrEquivocation, cur.Version, short(p.ManifestSHA256), short(cur.ManifestSHA256))
		}
		prev = cur.Version
	case errors.Is(err, ErrNoActivePack):
	default:
		return Status{}, false, err
	}
	if err := os.MkdirAll(root, 0o755); err != nil {
		return Status{}, false, err
	}
	stage, err := os.MkdirTemp(root, ".stage-")
	if err != nil {
		return Status{}, false, err
	}
	defer func() { _ = os.RemoveAll(stage) }()
	for _, sub := range []string{"sigma", "watch"} {
		if err := os.MkdirAll(filepath.Join(stage, sub), 0o755); err != nil {
			return Status{}, false, err
		}
	}
	for rel, b := range p.Files {
		if err := writeFileSync(filepath.Join(stage, filepath.FromSlash(rel)), b, 0o644); err != nil {
			return Status{}, false, err
		}
	}
	dst := versionDir(root, p.Manifest.Version)
	// A leftover dir of this version is from an install that crashed before
	// the flip (it was never active, since the version is newer): replace it.
	if err := os.RemoveAll(dst); err != nil {
		return Status{}, false, err
	}
	if err := os.Rename(stage, dst); err != nil {
		return Status{}, false, err
	}
	a := active{
		Version: p.Manifest.Version, ManifestSHA256: p.ManifestSHA256, KeyID: p.KeyID,
		Published: p.Manifest.Published, Installed: now.UTC().Truncate(time.Second),
	}
	ab, err := json.Marshal(a)
	if err != nil {
		return Status{}, false, err
	}
	tmp := filepath.Join(root, ".ACTIVE.tmp")
	if err := writeFileSync(tmp, ab, 0o644); err != nil {
		return Status{}, false, err
	}
	if err := os.Rename(tmp, filepath.Join(root, activeFileName)); err != nil {
		return Status{}, false, err
	}
	gc(root, p.Manifest.Version, prev)
	return Status{
		Version: a.Version, ManifestSHA256: a.ManifestSHA256, KeyID: a.KeyID,
		Published: a.Published, Installed: a.Installed, Dir: dst,
	}, true, nil
}

// gc removes version dirs other than the active one and the one it replaced
// (kept so an operator can diff or roll back by hand). Best effort.
func gc(root string, keep ...uint64) {
	ents, err := os.ReadDir(root)
	if err != nil {
		return
	}
	keepSet := map[string]bool{}
	for _, k := range keep {
		if k != 0 {
			keepSet["v"+strconv.FormatUint(k, 10)] = true
		}
	}
	for _, e := range ents {
		n := e.Name()
		if !e.IsDir() || keepSet[n] || len(n) < 2 || n[0] != 'v' {
			continue
		}
		if _, err := strconv.ParseUint(n[1:], 10, 64); err != nil {
			continue
		}
		_ = os.RemoveAll(filepath.Join(root, n))
	}
}

func writeFileSync(name string, b []byte, mode os.FileMode) error {
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func short(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}
