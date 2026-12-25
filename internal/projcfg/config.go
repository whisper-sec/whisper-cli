// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

// Package projcfg owns the PER-PROJECT Whisper state that `whisper init claude` writes and
// `whisper connect --ensure` reads: the `.whisper/` directory at a project root holding the
// machine-readable `config` (agent /128, tier, the deterministic local proxy port) and the
// detached daemon's `connect.pid`. It also merges the Whisper-managed keys into Claude Code's
// per-user `.claude/settings.local.json` without ever clobbering a user's other settings.
//
// Everything here is pure, multiplatform Go (filepath.Join, map[string]any JSON merge,
// FNV-derived deterministic port + free-probe) so the same project always resolves to the
// same port across runs and across linux/macOS/windows. Files are written mode 0600
// (directories 0700) - the config never holds a secret (only the /128 + tier + port), but we
// keep the same tight perms the key/agent files use for consistency.
package projcfg

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// SchemaVersion is the `.whisper/config` schema version. Bumped only on an incompatible
// shape change; a reader tolerates an OLDER/UNKNOWN version (Postel: liberal-accept) and
// fills sensible defaults rather than erroring.
const SchemaVersion = 1

// Dir is the per-project Whisper directory name (relative to the project root).
const Dir = ".whisper"

const (
	configName      = "config"
	pidName         = "connect.pid"
	proxyEnvName    = "proxy.env"
	sensorSpoolName = "sensor.ndjson"
)

// Config is the machine-readable `.whisper/config` shape. It carries ONLY non-secret
// identity + connectivity facts: the agent's /128, the egress tier, and the deterministic
// local proxy port. The bearer/WG private key are NEVER persisted here (they live only in
// the daemon process memory, per the bearer-hygiene contract).
type Config struct {
	SchemaVersion int    `json:"schemaVersion"`
	Agent         string `json:"agent"`          // the agent's /128 (or a selector the daemon re-resolves)
	Tier          string `json:"tier"`           // "socks5" (default) | "wireguard"
	Port          int    `json:"port"`           // the deterministic local loopback proxy port
	FQDN          string `json:"fqdn,omitempty"` // the agent's canonical name (display only)

	// The endpoint sections, read by the supervised service daemon. Their types are
	// defined in endpoint.go, which is the one file in this package that differs between
	// a build with an endpoint half and a build without one: a build without one does not
	// interpret these sections, it carries them verbatim so a config written by the full
	// product round-trips unchanged. Nothing else in this file reads them.
	Sensor   *SensorConfig   `json:"sensor,omitempty"`
	Enforce  *EnforceConfig  `json:"enforce,omitempty"`
	Response *ResponseConfig `json:"response,omitempty"`
	Respond  *RespondConfig  `json:"respond,omitempty"`

	// Accept is the inbound TCP the connection opens on its own /128: `whisper
	// service install --accept 22` writes it, and the supervised daemon reads it on every
	// start, so the accepted ports survive a reboot. nil (the default) opens nothing.
	Accept *AcceptConfig `json:"accept,omitempty"`

	// Share is who a ROOT-run host service lets use its local forwarder without the session
	// credential: `whisper service install --share-user` writes it, defaulting to the
	// user who ran sudo. nil means the config predates it; an empty list means nobody but the
	// service itself.
	Share *ShareConfig `json:"share,omitempty"`
}

// ShareConfig is the host service's share list.
type ShareConfig struct {
	Users []ShareUser `json:"users"`
}

// ShareUser is one listed user: the name it was given as (for messages) and the principal it
// resolved to at install, "u:<uid>" on unix or a SID on Windows, which is what is compared.
type ShareUser struct {
	Name string `json:"name"`
	ID   string `json:"id"`
}

// AcceptConfig is the durable form of `whisper connect --accept`.
type AcceptConfig struct {
	// Ports are the accept rules as they were typed: "22", or "2222=127.0.0.1:22".
	Ports []string `json:"ports"`
	// From are extra source addresses or prefixes admitted beyond the fleet.
	From []string `json:"from,omitempty"`
	// Public admits every caller, not only the fleet. It is honoured only together with
	// PublicConsentedAt, the moment someone said yes to it, so a hand edit that flips the
	// boolean alone does not open a port to the internet.
	Public            bool   `json:"public,omitempty"`
	PublicConsentedAt string `json:"public_consented_at,omitempty"`
}

// Paths bundles the resolved absolute paths for one project root, so callers never re-derive
// them (and so tests can point a whole run at a temp dir). Root is the project directory the
// user ran `whisper init` in.
type Paths struct {
	Root            string // the project root (where the user ran init)
	WhisperDir      string // <root>/.whisper
	ConfigFile      string // <root>/.whisper/config
	PIDFile         string // <root>/.whisper/connect.pid
	ProxyEnvFile    string // <root>/.whisper/proxy.env (dotenv proxy block - `whisper init python`)
	SensorSpoolFile string // <root>/.whisper/sensor.ndjson
	ClaudeDir       string // <root>/.claude
	ClaudeLocal     string // <root>/.claude/settings.local.json
	GitignoreFile   string // <root>/.gitignore
}

// PathsFor resolves every per-project path under root. root is cleaned to an absolute path
// when possible (so the deterministic port - derived from the abs path - is stable regardless
// of how the user spelled the directory). A non-absolute or unresolvable root is used as-is
// (best-effort; init still works, the port is just derived from what we were given).
func PathsFor(root string) Paths {
	abs, err := filepath.Abs(root)
	if err == nil {
		root = abs
	}
	root = filepath.Clean(root)
	whisper := filepath.Join(root, Dir)
	claude := filepath.Join(root, ".claude")
	return Paths{
		Root:            root,
		WhisperDir:      whisper,
		ConfigFile:      filepath.Join(whisper, configName),
		PIDFile:         filepath.Join(whisper, pidName),
		ProxyEnvFile:    filepath.Join(whisper, proxyEnvName),
		SensorSpoolFile: filepath.Join(whisper, sensorSpoolName),
		ClaudeDir:       claude,
		ClaudeLocal:     filepath.Join(claude, "settings.local.json"),
		GitignoreFile:   filepath.Join(root, ".gitignore"),
	}
}

// AssertSafeNamespace verifies the per-project `.whisper/` namespace is real and self-contained
// BEFORE any init target reads or writes inside it. It is the single guard every
// `whisper init <tool>` calls first, so the never-clobber-a-user-file invariant holds on the
// DEFAULT path - not merely inside one writer.
//
// Two escapes it closes: (1) a symlinked `.whisper` directory (`.whisper -> /outside`) would let
// every "namespaced" read/write land outside; (2) a planted leaf symlink (`.whisper/config` or
// `.whisper/agent -> ../.env`, which git can ship in a cloned repo) would let a plain read
// EXFILTRATE a user's secrets (ReadAgentFile/Load follow the link) or a plain write CLOBBER them
// (SaveAgent/Save use O_TRUNC, which follows a leaf symlink). We refuse with a clear, actionable
// error rather than an opaque failure (Postel: never a surprise, never an opaque 500).
func AssertSafeNamespace(p Paths) error {
	// (1) The directory: if it exists, it must be a real directory, not a symlink - and must
	// still resolve to a path inside the project root (defense against a symlinked component).
	if err := refuseUnsafeDir(p.WhisperDir, p.Root); err != nil {
		return err
	}
	// (2) The leaf files we read or write: none may be a symlink. The sensor spool is
	// in the list because the SERVICE daemon appends to it as root - a planted
	// symlink would turn telemetry into a root-append to an arbitrary file. The
	// runner has its own refusal (an Lstat just before open, made atomic by the
	// sink's O_NOFOLLOW open on non-Windows); this closes the init-time half.
	for _, f := range []string{p.ConfigFile, p.PIDFile, p.ProxyEnvFile, p.SensorSpoolFile, filepath.Join(p.WhisperDir, "agent")} {
		if err := refuseSymlink(f); err != nil {
			return err
		}
	}
	return nil
}

// refuseUnsafeDir is the directory half of AssertSafeNamespace, shared by every project
// directory this package writes into (.whisper/, .claude/): if dir exists it must be a real
// directory rather than a symlink, and it must still resolve inside root, which catches a
// symlinked component above it. A missing dir is fine; the caller creates it.
func refuseUnsafeDir(dir, root string) error {
	fi, err := os.Lstat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("could not check %s: %w", dir, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s is a symlink - refusing to use it (remove it and re-run)", dir)
	}
	if real, rerr := filepath.EvalSymlinks(dir); rerr == nil {
		if rootReal, perr := filepath.EvalSymlinks(root); perr == nil {
			if rel, relErr := filepath.Rel(rootReal, real); relErr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				return fmt.Errorf("%s resolves outside the project - refusing to use it", dir)
			}
		}
	}
	return nil
}

// valueError is one value a section's reader could not take. It names the key and what the key
// accepts, so Load passes it on as it is instead of calling the whole file corrupt.
type valueError struct{ msg string }

func (e *valueError) Error() string { return e.msg }

// Load reads + decodes `.whisper/config` at p.ConfigFile. A missing file returns (nil, nil) -
// "no project config" is not an error; the caller decides whether that is fatal. A present but
// malformed file IS an error (a clear, actionable one - never an opaque decode panic).
func Load(p Paths) (*Config, error) {
	// readProjectFile: run as root, a link planted at the config or in a parent is never
	// followed, and a fifo there cannot stall the read.
	b, err := readProjectFile(p.ConfigFile)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("could not read %s: %w", p.ConfigFile, err)
	}
	// Liberal-accept, part one: a UTF-8 BOM. Windows PowerShell 5.1's
	// `Set-Content -Encoding utf8` writes one on every file it touches, and
	// encoding/json refuses the leading U+FEFF with "invalid character 'ï'
	// looking for beginning of value" - which reads as file damage and sends the
	// reader off to re-run init on a config that is perfectly good. A BOM is a
	// difference of encoding, not of content, so we skip it and carry on.
	b = bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF})
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		var ve *valueError
		if errors.As(err, &ve) {
			return nil, fmt.Errorf("%s: %w", p.ConfigFile, err) // the file is sound; one value in it is not
		}
		return nil, fmt.Errorf("%s is corrupt (rewrite it, or re-run the `whisper init` that wrote it, with --force): %w", p.ConfigFile, err)
	}
	// Liberal-accept: normalise the tier; default a blank one to socks5.
	c.Tier = normalizeTier(c.Tier)
	return &c, nil
}

// Save writes `.whisper/config` (mode 0600, dir 0700), creating `.whisper/` as needed. It
// stamps the current SchemaVersion and normalises the tier so a written file is always
// canonical. Idempotent: re-saving overwrites cleanly (init re-run updates, never duplicates).
func Save(p Paths, c Config) error {
	if err := mkdirProject(p.WhisperDir, 0o700); err != nil {
		return fmt.Errorf("could not create %s: %w", p.WhisperDir, err)
	}
	c.SchemaVersion = SchemaVersion
	c.Tier = normalizeTier(c.Tier)
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	// Never follow a symlinked target (a planted .whisper/config -> ../.env would otherwise be
	// truncated), and write atomically (temp+rename) so a crash can't leave a half file.
	if err := refuseSymlink(p.ConfigFile); err != nil {
		return err
	}
	if err := writeFileAtomic(p.ConfigFile, b, 0o600); err != nil {
		return err
	}
	return nil
}

// normalizeTier maps a user-supplied tier string to the canonical token. Liberal-accept
// (Postel): trimmed + lower-cased, with "wg" as a friendly alias for wireguard; anything
// blank or unrecognised collapses to the safe default, "socks5".
func normalizeTier(tier string) string {
	switch strings.ToLower(strings.TrimSpace(tier)) {
	case "wireguard", "wg":
		return "wireguard"
	default:
		return "socks5"
	}
}

// ValidTier reports whether tier (after normalisation) is a tier we support - used by the
// init command to reject a typo'd --tier with a clear error rather than silently defaulting.
func ValidTier(tier string) bool {
	switch strings.ToLower(strings.TrimSpace(tier)) {
	case "", "socks5", "wireguard", "wg":
		return true
	default:
		return false
	}
}

// NormalizeTier is the exported form of normalizeTier (the init command needs it to echo the
// canonical tier it persisted).
func NormalizeTier(tier string) string { return normalizeTier(tier) }
