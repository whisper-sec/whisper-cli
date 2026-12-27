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
//   - FOR ONE ACCOUNT. The signed manifest names the account the pack is for, and
//     a host of any other account refuses it: a key two accounts both trust must
//     not let one account's rules onto the other's hosts.
//   - MONOTONIC, AND NEVER FROZEN. Packs are ordered by epoch, then version. One
//     older than the newest this host has taken is refused (a replayed old pack
//     must not roll a host back to rules it has outgrown). The same version with
//     the same manifest is an idempotent no-op; the same version with a
//     DIFFERENT manifest is equivocation and is refused loudly. A version is a
//     time in Unix seconds, and neither it nor the epoch may be more than a day
//     ahead of the clock, so no single pack can shut out every later one: a pack
//     with a higher epoch always gets through.
//   - A FLOOR OF ITS OWN. The newest pack taken is recorded per account in a
//     FLOOR file beside ACTIVE. A damaged ACTIVE does not block an install, a
//     deleted one does not let an older pack in, and a host that moves to another
//     account starts from that account's own floor.
//   - IT SAYS WHAT IT SWITCHES OFF. The signed manifest counts its rules and lists
//     every shipped rule or profile the pack replaces (Overrides) and every watch
//     list it leaves with nothing to watch (Disables). A host that finds one the
//     manifest does not list refuses the pack.
//   - CHECKED AGAIN AT EVERY LOAD. The signed manifest is kept beside the files, and
//     VerifyInstalled compares the two before a rule is read. A damaged pack is not
//     loaded, and the next poll puts it back.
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
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// SchemaVersion is the manifest schema this build understands. Schema 1 had no
// epoch, so nothing could follow a pack with a mistaken version, and named no
// audience. Schema 2 did not say what the pack switches off. A pack signed under
// either has to be signed again.
const SchemaVersion = 3

// MaxAhead is how far ahead of the clock a version or an epoch may be.
const MaxAhead = 24 * time.Hour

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
	signedFileName = "MANIFEST" // the signed manifest, kept inside the pack's own directory
	floorPrefix    = "FLOOR."
	floorFormat    = "whisper.rulepack.floor/1"
	maxAccountLen  = 128

	// MaxPublishBytes is the longest envelope the control plane takes: a publish
	// has to pass its front door's request body.
	MaxPublishBytes = 224 << 10
	// gzipMark goes in front of a file that travels compressed. No base64 alphabet
	// has a colon, so it is never read as content.
	gzipMark = "gz:"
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
	ErrFuture        = errors.New("rulepack: more than 24 hours ahead of the clock")
	ErrAccount       = errors.New("rulepack: not an account handle")
	ErrAudience      = errors.New("rulepack: pack is for another account")
	ErrFloor         = errors.New("rulepack: cannot tell which pack was installed last")
	ErrDamaged       = errors.New("rulepack: the installed files are not the ones that were signed")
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
	Audience  string      `json:"audience"` // the account the pack is for, by its tenant handle
	Epoch     uint64      `json:"epoch"`    // the signing key's generation; outranks Version
	Version   uint64      `json:"version"`  // Unix seconds
	Published time.Time   `json:"published"`
	Rules     int         `json:"rules"`     // how many Sigma rules the pack carries
	Overrides []string    `json:"overrides"` // the shipped rules and profiles it replaces
	Disables  []string    `json:"disables"`  // the watch profiles it leaves with nothing to watch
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
	Files    map[string]string `json:"files"` // path -> base64(std) content, or gzipMark and base64 of its gzip
}

// Pack is a verified pack, ready to install.
type Pack struct {
	Manifest       Manifest
	ManifestSHA256 string
	KeyID          string
	Files          map[string][]byte

	signed Envelope // the manifest and its signature, without the files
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

// Release is what the publisher decides about a pack beside its files.
type Release struct {
	Account   string // the account whose hosts may run it
	Epoch     uint64 // the signing key's generation, 1 or more
	Version   uint64 // Unix seconds
	Published time.Time
	Overrides []string // what the pack replaces of the shipped set, by name
	Disables  []string // the watch profiles it empties, by name
}

// ahead refuses a version or an epoch more than MaxAhead past now.
func ahead(what string, n uint64, now time.Time) error {
	if limit := max(now.Add(MaxAhead).Unix(), 0); n > uint64(limit) {
		return fmt.Errorf("%w: %s %d (the clock reads %d; a version is a time in Unix seconds)", ErrFuture, what, n, now.Unix())
	}
	return nil
}

// checkOrder refuses numbers no host may take at now.
func checkOrder(epoch, version uint64, now time.Time) error {
	if err := ahead("epoch", epoch, now); err != nil {
		return err
	}
	return ahead("version", version, now)
}

// Sign builds a signed envelope. It is the publisher's half and the test
// fixture's: the manifest is derived from files, so the two cannot disagree. It
// refuses numbers a host would refuse, with r.Published as the clock.
func Sign(r Release, files map[string][]byte, priv ed25519.PrivateKey) ([]byte, error) {
	account, err := Account(r.Account)
	if err != nil {
		return nil, err
	}
	if r.Epoch == 0 || r.Version == 0 {
		return nil, fmt.Errorf("%w: epoch %d, version %d (both start at 1)", ErrMalformed, r.Epoch, r.Version)
	}
	if err := checkOrder(r.Epoch, r.Version, r.Published); err != nil {
		return nil, err
	}
	if len(files) == 0 || len(files) > MaxFiles {
		return nil, fmt.Errorf("%w: %d files (want 1..%d)", ErrMalformed, len(files), MaxFiles)
	}
	m := Manifest{Schema: SchemaVersion, Audience: account, Epoch: r.Epoch, Version: r.Version, Published: r.Published.UTC().Truncate(time.Second),
		Rules: countRules(files), Overrides: names(r.Overrides), Disables: names(r.Disables)}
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
		enc[clean] = encodeFile(b)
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

// countRules is how many Sigma rules files carries: one file is one rule.
func countRules(files map[string][]byte) int {
	n := 0
	for p := range files {
		if clean, err := cleanPath(p); err == nil && strings.HasPrefix(clean, "sigma/") {
			n++
		}
	}
	return n
}

// names is a sorted copy, never nil, so an empty list is written as one.
func names(in []string) []string {
	out := append([]string{}, in...)
	sort.Strings(out)
	return out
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
	mb, err := env.manifest(trusted)
	if err != nil {
		return nil, err
	}
	m, err := decodeManifest(mb)
	if err != nil {
		return nil, err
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
	folded := make(map[string]bool, len(m.Files)) // Windows and macOS keep one file for two such names
	var total int64
	for _, fe := range m.Files {
		clean, err := cleanPath(fe.Path)
		if err != nil {
			return nil, err
		}
		fold := strings.ToLower(clean)
		if folded[fold] {
			return nil, fmt.Errorf("%w: %s listed twice", ErrMalformed, clean)
		}
		folded[fold] = true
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
		b, err := decodeFile(enc, fe.Size)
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
	if n := countRules(files); n != m.Rules {
		return nil, fmt.Errorf("%w: the manifest declares %d rule(s), the pack carries %d", ErrMalformed, m.Rules, n)
	}
	ms := sha256.Sum256(mb)
	env.Files = nil
	return &Pack{Manifest: m, ManifestSHA256: hex.EncodeToString(ms[:]), KeyID: env.keyID(), Files: files, signed: env}, nil
}

// keyID is the id of the key the envelope says signed it.
func (e Envelope) keyID() string { return strings.ToLower(strings.TrimSpace(e.KeyID)) }

// manifest returns the signed manifest bytes once a trusted key confirms them.
func (e Envelope) manifest(trusted TrustedKeys) ([]byte, error) {
	mb, err := decodeB64(e.Manifest)
	if err != nil || len(mb) == 0 {
		return nil, fmt.Errorf("%w: manifest is not base64", ErrMalformed)
	}
	pub, ok := trusted[e.keyID()]
	if !ok {
		return nil, fmt.Errorf("%w (key_id %q)", ErrUnknownKey, e.KeyID)
	}
	sig, err := decodeB64(e.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("%w: signature is not %d bytes of base64", ErrMalformed, ed25519.SignatureSize)
	}
	if !ed25519.Verify(pub, signedMessage(mb), sig) {
		return nil, ErrBadSignature
	}
	return mb, nil
}

// decodeManifest reads manifest bytes whose signature or digest is already
// confirmed. The schema comes first, so an older or newer pack is told apart
// from a broken one.
func decodeManifest(mb []byte) (Manifest, error) {
	var head struct {
		Schema int `json:"schema"`
	}
	if err := json.Unmarshal(mb, &head); err != nil {
		return Manifest{}, fmt.Errorf("%w: manifest: %v", ErrMalformed, err)
	}
	if head.Schema != SchemaVersion {
		return Manifest{}, fmt.Errorf("%w: %d (this build reads %d; sign the pack again with `whisper rulepack sign`)", ErrSchemaVersion, head.Schema, SchemaVersion)
	}
	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(mb))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return Manifest{}, fmt.Errorf("%w: manifest: %v", ErrMalformed, err)
	}
	if a, err := Account(m.Audience); err != nil || a != m.Audience {
		return Manifest{}, fmt.Errorf("%w: audience %q names no account", ErrMalformed, short(m.Audience))
	}
	if m.Version == 0 {
		return Manifest{}, fmt.Errorf("%w: version 0", ErrMalformed)
	}
	if m.Epoch == 0 {
		return Manifest{}, fmt.Errorf("%w: epoch 0", ErrMalformed)
	}
	if len(m.Files) == 0 || len(m.Files) > MaxFiles {
		return Manifest{}, fmt.Errorf("%w: %d files (want 1..%d)", ErrMalformed, len(m.Files), MaxFiles)
	}
	return m, nil
}

// encodeFile is a file as it travels: compressed when that is shorter. The
// manifest names the size and digest of the file itself, so how it travels is not
// part of what is signed.
func encodeFile(b []byte) string {
	plain := base64.StdEncoding.EncodeToString(b)
	var buf bytes.Buffer
	z, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if _, err := z.Write(b); err != nil || z.Close() != nil {
		return plain
	}
	if packed := gzipMark + base64.StdEncoding.EncodeToString(buf.Bytes()); len(packed) < len(plain) {
		return packed
	}
	return plain
}

// decodeFile reads a file back. A compressed one is read no further than one byte
// past the size its manifest gives, so a small envelope cannot fill the memory.
func decodeFile(s string, size int64) ([]byte, error) {
	packed, ok := strings.CutPrefix(s, gzipMark)
	if !ok {
		return decodeB64(s)
	}
	raw, err := decodeB64(packed)
	if err != nil {
		return nil, err
	}
	z, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	return io.ReadAll(io.LimitReader(z, size+1))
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
	Epoch          uint64    `json:"epoch"`
	Version        uint64    `json:"version"`
	Account        string    `json:"account,omitempty"`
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

// packDir names a pack's directory. The digest keeps two accounts' packs with
// the same numbers apart. A pack from before epochs lives in v<version>.
func packDir(epoch, version uint64, digest string) string {
	if epoch == 0 {
		return fmt.Sprintf("v%d", version)
	}
	return fmt.Sprintf("e%d-v%d-%s", epoch, version, short(digest))
}

var packDirName = regexp.MustCompile(`^(v[0-9]+|e[0-9]+-v[0-9]+-[0-9a-f]{12})$`)

var hexDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Current reads the installed pack's status from the ACTIVE pointer.
// ErrNoActivePack means nothing is installed yet, which is the normal state of a
// fresh host.
func Current(root string) (Status, error) {
	name := filepath.Join(root, activeFileName)
	b, err := os.ReadFile(name)
	if errors.Is(err, os.ErrNotExist) {
		return Status{}, ErrNoActivePack
	}
	if err != nil {
		return Status{}, err
	}
	var st Status
	if err := json.Unmarshal(b, &st); err != nil {
		return Status{}, fmt.Errorf("rulepack: %s is unreadable: %v", name, err)
	}
	if st.Version == 0 || (st.Epoch != 0 && !hexDigest.MatchString(st.ManifestSHA256)) {
		return Status{}, fmt.Errorf("rulepack: %s is unreadable: it names no pack", name)
	}
	st.Dir = filepath.Join(root, packDir(st.Epoch, st.Version, st.ManifestSHA256))
	return st, nil
}

var accountHandle = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)

// Account reads an account's tenant handle, as `whisper whoami` prints it.
func Account(s string) (string, error) {
	a := strings.ToLower(strings.TrimSpace(s))
	if len(a) > maxAccountLen || !accountHandle.MatchString(a) {
		return "", fmt.Errorf("%w: %q (`whisper whoami` prints yours as the tenant)", ErrAccount, short(s))
	}
	return a, nil
}

// floor is the newest pack this host has taken from one account. Sum covers the
// other fields: a damaged number could let an old pack in or keep every new one
// out, so none counts unless the checksum confirms it.
type floor struct {
	Format         string `json:"format"`
	Account        string `json:"account"`
	Epoch          uint64 `json:"epoch"`
	Version        uint64 `json:"version"`
	ManifestSHA256 string `json:"manifest_sha256"`
	Sum            string `json:"sum"`
}

func (f floor) sum() string {
	h := sha256.Sum256(fmt.Appendf(nil, "%s\x00%s\x00%d\x00%d\x00%s", f.Format, f.Account, f.Epoch, f.Version, f.ManifestSHA256))
	return hex.EncodeToString(h[:])
}

func floorFile(root, account string) string { return filepath.Join(root, floorPrefix+account) }

// readFloor reads the account's floor. A nil floor with a nil error means the
// host has never taken a pack from this account.
func readFloor(root, account string) (*floor, error) {
	b, err := os.ReadFile(floorFile(root, account))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var f floor
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, err
	}
	if f.Format != floorFormat || f.Account != account || f.Epoch == 0 || f.Version == 0 || f.Sum != f.sum() {
		return nil, errors.New("its checksum does not match")
	}
	return &f, nil
}

// floorFor is the floor an offered pack has to clear, from the FLOOR file and
// the ACTIVE pointer together: either one alone is enough, so losing one costs
// nothing. Only a FLOOR that is there and damaged, with no pointer of the same
// account to stand in, leaves the question open, and then nothing is installed.
func floorFor(root, account string, cur *Status) (*floor, error) {
	f, err := readFloor(root, account)
	if cur != nil && cur.Account == account && cur.Epoch > 0 && (f == nil || newer(cur.Epoch, cur.Version, f)) {
		return &floor{Epoch: cur.Epoch, Version: cur.Version, ManifestSHA256: cur.ManifestSHA256}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v (restore the file, or remove it to accept the next pack whatever its version)",
			ErrFloor, floorFile(root, account), err)
	}
	return f, nil
}

func newer(epoch, version uint64, f *floor) bool {
	return epoch > f.Epoch || (epoch == f.Epoch && version > f.Version)
}

// Install writes a verified pack under root and makes it active. account is the
// host's own. It returns the new status and whether the active pack changed
// (false for an idempotent re-install).
func Install(root string, p *Pack, account string, now time.Time) (Status, bool, error) {
	if p == nil {
		return Status{}, false, fmt.Errorf("%w: nil pack", ErrMalformed)
	}
	account, err := Account(account)
	if err != nil {
		return Status{}, false, err
	}
	m := &p.Manifest
	var cur *Status
	if st, err := Current(root); err == nil {
		cur = &st
	} // else nothing is installed, or the pointer is damaged and this install replaces it
	if m.Audience != account {
		return keep(cur), false, fmt.Errorf("%w: signed for %s, this host belongs to %s", ErrAudience, m.Audience, account)
	}
	if err := checkOrder(m.Epoch, m.Version, now); err != nil {
		return keep(cur), false, err
	}
	low, err := floorFor(root, account, cur)
	if err != nil {
		return keep(cur), false, err
	}
	if low != nil && !newer(m.Epoch, m.Version, low) {
		if m.Epoch != low.Epoch || m.Version != low.Version {
			return keep(cur), false, fmt.Errorf("%w: offered v%d (epoch %d), installed v%d (epoch %d)", ErrDowngrade, m.Version, m.Epoch, low.Version, low.Epoch)
		}
		if p.ManifestSHA256 != low.ManifestSHA256 {
			return keep(cur), false, fmt.Errorf("%w: v%d manifest %s, installed %s", ErrEquivocation, m.Version, short(p.ManifestSHA256), short(low.ManifestSHA256))
		}
	}
	next := floor{Format: floorFormat, Account: account, Epoch: m.Epoch, Version: m.Version, ManifestSHA256: p.ManifestSHA256}
	next.Sum = next.sum()
	if cur != nil && cur.Account == account && cur.ManifestSHA256 == p.ManifestSHA256 && installedIntact(*cur) {
		// Already running it. A lost or damaged floor is put back.
		if f, err := readFloor(root, account); err != nil || f == nil || *f != next {
			if err := writeJSON(floorFile(root, account), next); err != nil {
				return *cur, false, err
			}
		}
		return *cur, false, nil
	}
	if err := os.MkdirAll(root, 0o755); err != nil {
		return keep(cur), false, err
	}
	stage, err := os.MkdirTemp(root, ".stage-")
	if err != nil {
		return keep(cur), false, err
	}
	defer func() { _ = os.RemoveAll(stage) }()
	for _, sub := range []string{"sigma", "watch"} {
		if err := os.MkdirAll(filepath.Join(stage, sub), 0o755); err != nil {
			return keep(cur), false, err
		}
	}
	for rel, b := range p.Files {
		if err := writeFileSync(filepath.Join(stage, filepath.FromSlash(rel)), b, 0o644); err != nil {
			return keep(cur), false, err
		}
	}
	if err := writeJSON(filepath.Join(stage, signedFileName), p.signed); err != nil {
		return keep(cur), false, err
	}
	st := Status{
		Epoch: m.Epoch, Version: m.Version, Account: account, ManifestSHA256: p.ManifestSHA256, KeyID: p.KeyID,
		Published: m.Published, Installed: now.UTC().Truncate(time.Second),
		Dir: filepath.Join(root, packDir(m.Epoch, m.Version, p.ManifestSHA256)),
	}
	// A directory of this name is from an install that never got to the flip, or
	// from one whose pointer was lost since: replace it.
	if err := os.RemoveAll(st.Dir); err != nil {
		return keep(cur), false, err
	}
	if err := os.Rename(stage, st.Dir); err != nil {
		return keep(cur), false, err
	}
	// The floor goes first. A crash before the flip leaves the old pack running
	// and this same pack still installable; the other order could leave the new
	// pack running with nothing to say how old the next may be.
	if err := writeJSON(floorFile(root, account), next); err != nil {
		return keep(cur), false, err
	}
	if err := writeJSON(filepath.Join(root, activeFileName), st); err != nil {
		return keep(cur), false, err
	}
	gc(root, st, cur)
	return st, true, nil
}

// VerifyInstalled compares the installed pack with the manifest that was signed
// for it and returns that manifest: the same files, no more and no fewer, byte
// for byte. The signature is checked against trusted; a nil trusted skips that and
// leaves the digest recorded at install, for a host whose keys come from DNS and
// are not read yet.
func VerifyInstalled(st Status, trusted TrustedKeys) (Manifest, error) {
	damaged := func(format string, a ...any) (Manifest, error) {
		return Manifest{}, fmt.Errorf("%w: v%d: %s", ErrDamaged, st.Version, fmt.Sprintf(format, a...))
	}
	raw, err := os.ReadFile(filepath.Join(st.Dir, signedFileName))
	if err != nil {
		return damaged("%v", err)
	}
	var env Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return damaged("its manifest does not parse: %v", err)
	}
	mb, err := decodeB64(env.Manifest)
	if err != nil {
		return damaged("its manifest is not base64")
	}
	if sum := sha256.Sum256(mb); hex.EncodeToString(sum[:]) != st.ManifestSHA256 {
		return damaged("its manifest is not the one installed")
	}
	if trusted != nil {
		if _, err := env.manifest(trusted); err != nil {
			return Manifest{}, err
		}
	}
	m, err := decodeManifest(mb)
	if err != nil {
		return Manifest{}, err
	}
	want := make(map[string]FileEntry, len(m.Files))
	for _, fe := range m.Files {
		clean, err := cleanPath(fe.Path)
		if err != nil {
			return Manifest{}, err
		}
		want[clean] = fe
	}
	for _, sub := range []string{"sigma", "watch"} {
		ents, err := os.ReadDir(filepath.Join(st.Dir, sub))
		if err != nil {
			return damaged("%v", err)
		}
		for _, e := range ents {
			rel := sub + "/" + e.Name()
			fe, ok := want[rel]
			if !ok || !e.Type().IsRegular() {
				return damaged("%s is not in the manifest", rel)
			}
			fi, err := e.Info()
			if err != nil {
				return damaged("%v", err)
			}
			if fi.Size() != fe.Size {
				return damaged("%s is %d bytes, not %d", rel, fi.Size(), fe.Size)
			}
			b, err := os.ReadFile(filepath.Join(st.Dir, sub, e.Name()))
			if err != nil {
				return damaged("%v", err)
			}
			if sum := sha256.Sum256(b); !strings.EqualFold(hex.EncodeToString(sum[:]), fe.SHA256) {
				return damaged("%s has changed", rel)
			}
			delete(want, rel)
		}
	}
	if len(want) > 0 {
		return damaged("%d of its files are missing", len(want))
	}
	return m, nil
}

// InstalledFiles reads an installed pack's files back, by pack path.
func InstalledFiles(st Status) (map[string][]byte, error) {
	out := map[string][]byte{}
	for _, sub := range []string{"sigma", "watch"} {
		ents, err := os.ReadDir(filepath.Join(st.Dir, sub))
		if err != nil {
			return nil, err
		}
		for _, e := range ents {
			b, err := os.ReadFile(filepath.Join(st.Dir, sub, e.Name()))
			if err != nil {
				return nil, err
			}
			out[sub+"/"+e.Name()] = b
		}
	}
	return out, nil
}

func installedIntact(st Status) bool {
	_, err := VerifyInstalled(st, nil)
	return err == nil
}

// keep is the status a refused install reports: the pack that stays.
func keep(cur *Status) Status {
	if cur == nil {
		return Status{}
	}
	return *cur
}

// gc removes pack dirs other than the active one and the one it replaced (kept
// so an operator can diff or roll back by hand). Best effort.
func gc(root string, active Status, prev *Status) {
	ents, err := os.ReadDir(root)
	if err != nil {
		return
	}
	for _, e := range ents {
		dir := filepath.Join(root, e.Name())
		if !e.IsDir() || !packDirName.MatchString(e.Name()) || dir == active.Dir || (prev != nil && dir == prev.Dir) {
			continue
		}
		_ = os.RemoveAll(dir)
	}
}

// writeJSON replaces name with v in one rename.
func writeJSON(name string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	tmp := filepath.Join(filepath.Dir(name), "."+filepath.Base(name)+".tmp")
	if err := writeFileSync(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, name)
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
