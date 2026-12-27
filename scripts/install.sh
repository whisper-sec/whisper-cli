#!/bin/sh
# -----------------------------------------------------------------------------
# install.sh - the ONE Whisper installer (POSIX).   curl -fsSL https://get.whisper.online | sh
#
#   curl -H "X-API-Key: whisper_live_xxx" https://get.whisper.online | sh   # zero prompts
#   curl https://get.whisper.online | sh -s -- whisper_live_xxx              # key as first arg
#   curl https://get.whisper.online | sh                                     # then: whisper
#
# This is the SAME installer that get.whisper.online serves - it is published here,
# in the public whisper-cli repo, so the entire install path is inspectable. By
# default it fetches the SIGNED binary from our own download endpoint, which is built
# from the same tree as the running service and so cannot lag behind it:
#
#   https://get.whisper.online/dl/<os>-<arch>/whisper
#
# To remove it again: curl -fsSL https://get.whisper.online/uninstall | sh
#
# Its job is SMALL and it does exactly three things, then hands off to the binary
# (plus the fleet auto-bind below, only for a captured run with an injected key):
#   1. get the right `whisper` binary onto disk, sha256-VERIFIED (and PGP-checked
#      against the pinned AS219419 release key when gpg is present; "the PGP layer"
#      below says what each level proves), atomically;
#   2. put it on PATH for real - future shells (rc files) AND this one (live PATH);
#   3. exec `whisper` (the guided flow owns login / agent / connect / verify).
#
# No tiers, no proxychains, no package manager, no python3, no DoH prose - `connect`
# is the binary's job. Requires only: curl (or wget) + sh + a sha256 tool.
#
# Output contract: ALL status to stderr, prefixed `whisper: `. Happy path = at most
# two lines, then it hands off:
#     whisper: installing…
#     whisper: installed ✓  (run: whisper)
#
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 viaGraph B.V. (Whisper Security)
# -----------------------------------------------------------------------------
set -eu

# --- output: every line to stderr, prefixed; the door speaks plain language ------
say()  { printf 'whisper: %s\n' "$*" >&2; }
# die: ONE friendly sentence, then exit 1. The only fatal on this path is "no key";
# everything else degrades. Never a stack trace, never a wall of text.
die()  { printf 'whisper: %s\n' "$*" >&2; exit 1; }
vsay() { if [ "${VERBOSE:-0}" = "1" ]; then printf 'whisper: %s\n' "$*" >&2; fi; }

# >>> privileged-paths
# ROOT NEVER FOLLOWS A PATH SOMEBODY ELSE CONTROLS. Run as root (`curl ... | sudo sh`, an RMM
# agent), this script works in places that can belong to another account: sudo keeps HOME on
# macOS and under -E, and a Homebrew Mac hands /usr/local/bin to the console user. Root does not
# write, read, delete or run through a path that account can change. So:
#   - work under a path another account controls runs AS that account (as_owner), where a link
#     leads only where they could already go and the kernel decides;
#   - where we cannot become them, the path is left alone and the caller says what to run instead;
#   - root runs only a binary that only root can change (uninstall.sh's root_exec_path; install.sh
#     runs only the copy it just put in such a directory).
# Not root: every helper runs the command directly, because the kernel already bounds us.

# path_trust PATH -> "root", "user NAME" or "open", judged over every directory from PATH up to
# /, twice: as written, each component as itself (so a link counts as its owner's), and as the
# kernel resolves the part that exists. "user NAME" is the one account other than root that owns
# components, the deepest of them. "open" means there is nobody to become and root has to stay
# out: a root-owned component can be changed by a group, or by everyone without the sticky bit; a
# component another account owns can be changed by everyone without the sticky bit; or two
# different accounts other than root own components, so the higher one can rename the lower one's
# directory away and put its own in its place. A component another account owns that its group
# may write is open unless that group is the owner's own (same name, the group per user that
# umask 002 gives ~/.local/bin). "root" means only root
# can change any of them; a directory writable only by group 0 (root on Linux, wheel on macOS)
# counts as root's, because that group is root's own. A missing component is skipped: whoever controls the existing directory
# above it decides what will appear there, so a missing name under a directory everyone may write
# (sticky or not, whoever owns it, /tmp included) is open: anyone can create it first.
path_trust() {
  case "$1" in /*) _pt_a="$1" ;; *) _pt_a="$(pwd)/$1" ;; esac
  _pt_e="$_pt_a"
  while [ ! -d "$_pt_e" ] && [ "$_pt_e" != / ]; do _pt_e="$(dirname "$_pt_e")"; done
  _pt_r="$(cd "$_pt_e" 2>/dev/null && pwd -P)" || _pt_r=""
  _pt_user=""; _pt_uid=""; _pt_open=0
  if [ "$_pt_e" != "$_pt_a" ]; then
    case "$(ls -ldn "$_pt_e" 2>/dev/null | awk 'NR==1{print $1}')" in
      d???????w*) _pt_open=1 ;;                 # a directory everyone may write
    esac
  fi
  for _pt_walk in written resolved; do
    if [ "$_pt_walk" = written ]; then _pt_p="$_pt_a"; else _pt_p="$_pt_r"; fi
    [ -n "$_pt_p" ] || { _pt_open=1; continue; }
    while :; do
      if [ -e "$_pt_p" ] || [ -L "$_pt_p" ]; then
        _pt_i="$(ls -ldn "$_pt_p" 2>/dev/null | awk 'NR==1{print $1" "$3" "$4}')"
        _pt_m="${_pt_i%% *}"; _pt_u="${_pt_i#* }"; _pt_g="${_pt_u#* }"; _pt_u="${_pt_u%% *}"
        if [ -z "$_pt_i" ]; then
          _pt_open=1
        elif [ "$_pt_u" != 0 ]; then
          if [ -z "$_pt_uid" ]; then
            _pt_uid="$_pt_u"; _pt_user="$(ls -ld "$_pt_p" 2>/dev/null | awk 'NR==1{print $3}')"
          elif [ "$_pt_u" != "$_pt_uid" ]; then
            _pt_open=1                            # a second account above the first can swap its directory
          fi
          case "$_pt_m" in
            l*|d????????[tT]*) : ;;
            ????????w*) _pt_open=1 ;;             # everyone may rename what it holds
            ?????w*)                              # its group may: fine only if the group is the owner's own
              _pt_on="$(ls -ld "$_pt_p" 2>/dev/null | awk 'NR==1{print $3" "$4}')"
              [ -n "$_pt_on" ] && [ "${_pt_on%% *}" = "${_pt_on#* }" ] || _pt_open=1 ;;
          esac
        else
          case "$_pt_m" in
            l*) : ;;                              # a link's mode means nothing; its owner and target do
            d????????[tT]*) : ;;                  # sticky: nobody else can rename what root owns in it
            ????????w*) _pt_open=1 ;;
            ?????w*) [ "$_pt_g" = 0 ] || _pt_open=1 ;;  # writable by group 0 (root, wheel) is still root's
          esac
        fi
      fi
      [ "$_pt_p" = / ] && break
      _pt_p="$(dirname "$_pt_p")"
    done
  done
  if [ "$_pt_open" = 1 ]; then printf 'open'
  elif [ -n "$_pt_user" ]; then printf 'user %s' "$_pt_user"
  else printf 'root'; fi
}

# as_owner PATH CMD... - run CMD with the reach of whoever controls PATH (see path_trust): as
# ourselves when we are not root or only root controls it, otherwise as the account that does,
# through sudo or runuser. Returns 125 WITHOUT running CMD when root must stay out and cannot
# become anybody; the caller says what to run by hand. Every path CMD names is absolute: it runs
# from /, because the account may not be able to enter our working directory.
as_owner() {
  _ao_path="$1"; shift
  if [ "$(id -u 2>/dev/null)" != 0 ]; then "$@"; return; fi
  _ao_t="$(path_trust "$_ao_path")"
  case "$_ao_t" in
    root)     "$@"; return ;;
    "user "*) _ao_u="${_ao_t#user }" ;;
    *)        return 125 ;;
  esac
  case "$_ao_u" in ''|*[!A-Za-z0-9._-]*) return 125 ;; esac
  case "$_ao_u" in *[!0-9]*) _ao_s="$_ao_u" ;; *) _ao_s="#$_ao_u" ;; esac
  if command -v sudo >/dev/null 2>&1 && sudo -n -u "$_ao_s" true >/dev/null 2>&1; then
    (cd / && sudo -n -u "$_ao_s" -- "$@"); return
  fi
  if command -v runuser >/dev/null 2>&1 && runuser -u "$_ao_u" -- true >/dev/null 2>&1; then
    (cd / && runuser -u "$_ao_u" -- "$@"); return
  fi
  return 125
}

# The writer every file in a home goes through, run as that home's owner: a fresh name from
# mktemp beside the target (created exclusively), filled from stdin, then renamed over the
# target. A rename replaces whatever sits at the name, link or not, and never writes through it.
# $1 is the file, $2 the umask for it.
PUT_FILE='umask "$2"; d=$(dirname "$1"); mkdir -p "$d" || exit 1
t=$(mktemp "$1.XXXXXX") || exit 1
if cat > "$t" && mv -f "$t" "$1"; then exit 0; fi
rm -f "$t"; exit 1'
# put_file FILE UMASK < content
put_file() { as_owner "$(dirname "$1")" sh -c "$PUT_FILE" sh "$1" "$2"; }
# get_file FILE: print FILE when it is a regular file, read with its owner's reach.
get_file() { as_owner "$(dirname "$1")" sh -c '[ -f "$1" ] && cat "$1"' sh "$1" 2>/dev/null; }
# <<< privileged-paths

# --- defaults (all overridable; zero-config by default) --------------------------
# CLI_BASE is where the binary + sha256 + asc live. DEFAULT = our own /dl, which comes
# out of the same build as the service we run.
#
# It used to default to this repo's GitHub Releases "latest", and that was the bug. That
# pointer only moves when a person pushes a vX.Y.Z tag, so it sat at v0.210.1 for eight
# days while /dl served 0.211.0, and everyone following our own documented one-liner got
# a stale CLI. It was not only a version number: 0.210.1 predates the darwin collectors,
# so every Mac user who followed our instructions got a sensor that collects nothing on
# their machine. /dl is produced by the same build as the service we run, so it cannot
# drift from what we are actually running.
#
# Both URL shapes are accepted (see asset_url), so exporting WHISPER_CLI_BASE at a GitHub
# release base still works as a fallback mirror. Liberal in what we accept.
CLI_BASE="${WHISPER_CLI_BASE:-https://get.whisper.online/dl}"
# The AS219419 release-signing key: its primary fingerprint (THE PIN, the one thing the PGP check
# trusts) and where its public key is published.
PGP_FPR="${WHISPER_PGP_FPR:-EFF1663D992539682106A5EAD0F70908CF3B7929}"
PGP_KEY_URL="${WHISPER_PGP_KEY_URL:-https://as219419.net/whisper-release.asc}"
# A second place to fetch the same public key when as219419.net is unreachable. It is served by
# the same gateway that serves the binary, so on its own it would prove nothing; it is only ever
# used after its fingerprint is checked against the pin above, which makes it a carrier for the
# pinned key's bytes and nothing more. The same check applies to the as219419.net copy.
PGP_KEY_FALLBACK="${WHISPER_PGP_KEY_FALLBACK:-https://cli.whisper.online/dl/whisper-pgp.asc}"
# Replacing the pin turns it into a suggestion: anything that can set this script's environment
# could point it at any key. So WHISPER_PGP_FPR is refused unless WHISPER_INSTALL_UNSAFE_KEY=1 is
# set as well, and then the run says, every time, that the key it checks against is not ours.
if [ -n "${WHISPER_PGP_FPR:-}" ]; then
  if [ "${WHISPER_INSTALL_UNSAFE_KEY:-0}" != "1" ]; then
    die "WHISPER_PGP_FPR would replace the pinned release key, so it is refused: unset it, or also set WHISPER_INSTALL_UNSAFE_KEY=1 to install against a key that is not Whisper's."
  fi
  say "WARNING: running with an UNPINNED release key ($PGP_FPR, from WHISPER_PGP_FPR): a passing signature check proves only that this key signed the download, not that Whisper did."
fi
# Resolved AFTER flag parsing (see below), so --dir and WHISPER_DIR still win. Empty here
# means "nobody has chosen yet".
DEST_DIR="${WHISPER_DIR:-}"
NO_PATH=0
FORCE_SHELL=""
ARG_KEY=""
ARG_FROM=""

# unknown_flag ARG: an unknown flag as it may be shown: what stands before the =, and never something as
# long as a key, because a mistyped --key can carry one onto the screen and into a log.
unknown_flag() {
  _uf="${1%%=*}"
  [ "${#_uf}" -lt 20 ] || _uf="one of ${#_uf} characters"
  say "ignoring unknown flag: $_uf"
}

# --- flags (liberal: any order; unknown ⇒ warn+ignore; first bare token = key) ---
# A key from here is judged by its form before it is used (take_key).
# Every read/shift is guarded - a trailing `--dir` with no value must NOT `shift 2`
# past the end (a fatal error under `set -eu` in dash). Degrade, never crash.
while [ $# -gt 0 ]; do
  case "$1" in
    --key)        if [ $# -ge 2 ]; then ARG_KEY="$2"; ARG_FROM="the value of --key"; shift 2; else shift; fi ;;
    --key=*)      ARG_KEY="${1#--key=}"; ARG_FROM="the value of --key"; shift ;;
    --dir)        if [ $# -ge 2 ]; then DEST_DIR="$2"; shift 2; else shift; fi ;;
    --dir=*)      DEST_DIR="${1#--dir=}"; shift ;;
    --no-path)    NO_PATH=1; shift ;;
    --shell)      if [ $# -ge 2 ]; then FORCE_SHELL="$2"; shift 2; else shift; fi ;;
    --shell=*)    FORCE_SHELL="${1#--shell=}"; shift ;;
    --verbose)    VERBOSE=1; shift ;;
    --shell-cli)  shift ;;   # accepted + ignored: clean-slate has no POSIX-shell CLI
    --)           shift ;;
    -*)           unknown_flag "$1"; shift ;;
    *)            [ -n "$ARG_KEY" ] || { ARG_KEY="$1"; ARG_FROM="the word given to the installer"; }; shift ;;
  esac
done

# --- where the binary lands -----------------------------------------------
# ROOT GETS A SYSTEM PATH. The Tier-1 host sensor is installed by root by necessity, and
# $HOME/.local/bin is /root/.local/bin, which is on no default PATH on Debian or RHEL. The
# installer was honest about that and printed an export line, but the export line IS the extra
# step: the next command an evaluator types is `whisper version`, and it failed.
#
# It also decided where the systemd unit points. A SYSTEM service with
# ExecStart=/root/.local/bin/whisper is fragile in ways that do not show on install day: /root
# may be a separate mount that is not up when the unit starts, a re-provisioned root home wipes
# the binary while the unit survives, and any hardening that sets ProtectHome= breaks it.
#
# So root defaults to /usr/local/bin - on PATH everywhere, in sudo's secure_path, and the
# conventional home for locally installed system binaries. An unprivileged user keeps
# $HOME/.local/bin, which is right and writable for them. An explicit --dir or WHISPER_DIR still
# wins for both, and if /usr/local/bin is somehow not writable we fall back rather than fail:
# the door never refuses to open.
#
# Root also only installs where nobody else can change the directory, because root goes on to
# RUN the binary it put down and runs only a file that only root can change. On a Homebrew Mac
# /usr/local/bin belongs to the console user, so root installs to /opt/whisper/bin there (the
# installer package's own directory), and the PATH fix below puts that on the user's PATH. An explicit --dir that
# another account controls is refused rather than quietly moved.
#
# /opt/whisper/bin comes BEFORE root's own $HOME/.local/bin. A Debian /usr/local/bin is
# root:staff 2775, which root must stay out of, and /root/.local/bin is a directory no other
# account can even enter, so a binary there runs for root and nobody else.
_euid=$(id -u 2>/dev/null || echo 1)
ROOT_MOVED=0
case "$DEST_DIR" in ''|/*) ;; *) DEST_DIR="$(pwd)/$DEST_DIR" ;; esac
if [ "$_euid" = 0 ]; then
  if [ -z "$DEST_DIR" ]; then
    for _cand in /usr/local/bin /opt/whisper/bin "$HOME/.local/bin"; do
      [ "$(path_trust "$_cand")" = root ] || continue
      if ( umask 022; mkdir -p "$_cand" ) 2>/dev/null && [ -w "$_cand" ]; then DEST_DIR="$_cand"; break; fi
    done
    [ -n "$DEST_DIR" ] || die "found no directory only root can change to install into (tried /usr/local/bin, /opt/whisper/bin and $HOME/.local/bin) - pass one with --dir."
    if [ "$DEST_DIR" != /usr/local/bin ] && [ "$(path_trust /usr/local/bin)" != root ]; then
      ROOT_MOVED=1
      say "installing to $DEST_DIR: another account can change /usr/local/bin, so root does not install there"
    fi
  else
    _trust="$(path_trust "$DEST_DIR")"
    if [ "$_trust" != root ]; then
      case "$_trust" in "user "*) _who="${_trust#user }" ;; *) _who="an account other than root" ;; esac
      die "refusing to install into $DEST_DIR as root: $_who can change it, and root installs only where nobody else can. Pick a directory only root can change (the default, /usr/local/bin, usually is), or run the installer without sudo."
    fi
    ( umask 022; mkdir -p "$DEST_DIR" ) 2>/dev/null || die "couldn't create $DEST_DIR - pick another with --dir."
  fi
elif [ -z "$DEST_DIR" ]; then
  DEST_DIR="$HOME/.local/bin"
fi

DEST="$DEST_DIR/whisper"

# --- require curl or wget, and a sha256 tool ------------------------------------
DL=""
if command -v curl >/dev/null 2>&1; then DL=curl
elif command -v wget >/dev/null 2>&1; then DL=wget
else die "needs curl or wget to download - install one and re-run."; fi

# --- ORIGIN PINNING -------------------------------------------------------
# An install reads THREE files from the download host: the binary, its .sha256 and its
# .asc. The download host has more than one origin and deploys roll one at a time, so
# a run can straddle two builds: for the length of every rollout, two origins serve
# different CLI builds, and nothing bound our three requests to one of them.
#
# A run that straddles them gets the binary from one origin and the signature from
# another. That is not a soft failure: sha256 says "checksum mismatch", and gpg says BAD
# signature and we refuse the install, with a message that reads like tampering when
# the truth is that we asked two different machines the same question. It is
# intermittent and depends only on where each request lands.
#
# So the three fetches are made one conversation with ONE origin. It costs no extra round
# trip: the binary download already tells us which address served it (curl's
# %{remote_ip}), and every later fetch is sent back to that address with --resolve.
#
# ORIGIN_PIN holds that curl argument, or is empty when we could not or should not
# pin. Empty means "behave exactly as before", which is what happens under wget (no
# --resolve), behind a redirect to another host (GitHub release assets 302 to a CDN,
# and those are immutable, so they cannot straddle anything), or if curl reports no
# address. The one case a pin can turn a success into a failure is an origin that dies
# in the second between our requests, and "couldn't fetch the checksum, try again" is the
# honest answer there.
ORIGIN_PIN=''

# url_hostport URL → "host:port", filling in the port the scheme implies.
url_hostport() {
  _rest="${1#*://}"; _hp="${_rest%%/*}"
  case "$_hp" in
    \[*)  printf '%s' "$_hp" ;;                     # IPv6 literal - left alone, see below
    *:*)  printf '%s' "$_hp" ;;
    *)    case "$1" in
            http://*) printf '%s:80'  "$_hp" ;;
            *)        printf '%s:443' "$_hp" ;;
          esac ;;
  esac
}

# fetch URL OUTFILE → 0 on a 2xx download, 1 otherwise (never throws). Postel: HTTPS is
# PINNED for production (the default get.whisper.online base is https - a real one-liner
# is always https, so a downgrade can't be forced on a user). We relax the pin ONLY when
# the URL is EXPLICITLY http:// - the only http base is a local/CI test gateway, by hand.
# GitHub release downloads 302-redirect to objects.githubusercontent.com, so we follow
# redirects (-L / wget default) while keeping every hop https.
# ORIGIN_PIN is deliberately unquoted: it is either empty (expands to no argument) or
# the two words `--resolve host:port:addr`.
fetch() {
  case "$1" in
    http://*)   # local / CI test gateway only - no TLS to pin
      # shellcheck disable=SC2086  # ORIGIN_PIN is empty or exactly `--resolve h:p:a`; the split is the point.
      if [ "$DL" = curl ]; then curl -fsSL ${ORIGIN_PIN} "$1" -o "$2"
      else                      wget -q -O "$2" "$1"; fi ;;
    *)          # https:// (production) and anything else - TLS-pinned
      # shellcheck disable=SC2086  # ORIGIN_PIN is empty or exactly `--resolve h:p:a`; the split is the point.
      if [ "$DL" = curl ]; then curl -fsSL --proto '=https' --tlsv1.2 ${ORIGIN_PIN} "$1" -o "$2"
      else                      wget -q --https-only --secure-protocol=TLSv1_2 -O "$2" "$1"; fi ;;
  esac
}

# fetch_pinning URL OUTFILE → same contract as fetch(), and on success sets ORIGIN_PIN
# to the address that actually served THIS response, so every sidecar fetched
# afterwards comes from the same origin. Use it for the first file of a multi-file
# download; use plain fetch() for the rest.
fetch_pinning() {
  ORIGIN_PIN=''
  # wget has no --resolve, so there is nothing to pin with. Fetch normally: the sha256
  # gate still catches a straddle, it just reports it as a checksum mismatch.
  if [ "$DL" != curl ]; then fetch "$1" "$2"; return $?; fi
  case "$1" in
    http://*) _w="$(curl -fsSL -w '%{remote_ip} %{url_effective}' "$1" -o "$2" 2>/dev/null)" || return 1 ;;
    *)        _w="$(curl -fsSL --proto '=https' --tlsv1.2 -w '%{remote_ip} %{url_effective}' "$1" -o "$2" 2>/dev/null)" || return 1 ;;
  esac
  _ip="${_w%% *}"
  _asked="$(url_hostport "$1")"
  _served="$(url_hostport "${_w#* }")"
  # Only pin when the bytes came from the host we asked for. A redirect to a CDN must
  # never pin the original name to the CDN's address.
  [ -n "$_ip" ] && [ "$_asked" = "$_served" ] || return 0
  # An IPv6 literal in the URL is already a single machine; there is no name to pin.
  case "$_asked" in \[*) return 0 ;; esac
  case "$_ip" in
    *:*) ORIGIN_PIN="--resolve ${_asked%:*}:${_asked##*:}:[$_ip]" ;;
    *)   ORIGIN_PIN="--resolve ${_asked%:*}:${_asked##*:}:$_ip" ;;
  esac
  vsay "pinned the checksum and signature to the origin that served the binary ($_ip)"
  return 0
}
# sha256_of FILE → hex digest on stdout, or empty if no tool is available.
sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
  elif command -v shasum   >/dev/null 2>&1; then shasum -a 256 "$1" | cut -d' ' -f1
  else printf ''; fi
}

# --- OS / arch detect (the SINGLE copy; mirrors platforms.txt) -------------------
detect_platform() {  # → sets OS + ARCH, or dies with a kind message
  _os="$(uname -s 2>/dev/null || echo unknown)"
  _arch="$(uname -m 2>/dev/null || echo unknown)"
  case "$_os" in
    Linux)  OS=linux ;;
    Darwin) OS=darwin ;;
    *)      die "no Whisper binary for your system ($_os) yet - we ship Linux and macOS. Tell us: hello@whisper.security" ;;
  esac
  # The map mirrors platforms.txt exactly. The second half is the embedded/router
  # tier: 32-bit ARM, RISC-V, both MIPS endiannesses and legacy x86, which the
  # Tier-A packages (meta-whisper, buildroot, openwrt) are parametric over. Linux
  # reports MIPS endianness in `uname -m` itself (mips vs mipsel), so no probe is
  # needed. armv8l is a 32-bit userland on 64-bit silicon, so it takes the arm
  # binary, not arm64.
  case "$_arch" in
    x86_64|amd64)             ARCH=amd64 ;;
    aarch64|arm64)            ARCH=arm64 ;;
    armv7l|armv7|armv8l|arm)  ARCH=arm ;;
    riscv64)                  ARCH=riscv64 ;;
    mips)                     ARCH=mips ;;
    mipsel|mipsle)            ARCH=mipsle ;;
    i386|i486|i586|i686|x86)  ARCH=386 ;;
    armv[45]*|armv6*)
      # Our arm build is ARMv7 (Go's default GOARM=7), so an ARMv6 or older core
      # would take an illegal instruction. Say that, rather than hand it a binary
      # that dies at the first hard-float opcode.
      die "your CPU ($_arch) is older than ARMv7, and the Whisper arm binary is built for ARMv7 and up. Tell us what you are running: hello@whisper.security" ;;
    *)
      die "no Whisper binary for your CPU ($_arch) yet. We ship amd64, arm64, arm (ARMv7), riscv64, mips, mipsle and 386 on Linux, and amd64 + arm64 on macOS. Tell us: hello@whisper.security" ;;
  esac
  # The embedded tier is Linux-only: platforms.txt has no darwin-arm, darwin-mips
  # and so on, so a mac that somehow reported one of those arches would otherwise
  # be sent to a download path that cannot exist.
  case "$OS-$ARCH" in
    linux-*|darwin-amd64|darwin-arm64) : ;;
    *) die "no Whisper binary for $OS on $_arch yet. On macOS we ship amd64 and arm64. Tell us: hello@whisper.security" ;;
  esac
}

# --- the PGP layer: what a download is checked against ---------------------------
# Two levels, and every run ends at one of them:
#
#   sha256 only     the binary matches the .sha256 published beside it. Both come from the same
#                   host over TLS, so this proves the bytes arrived intact and that the binary and
#                   its checksum belong together (it catches corruption, truncation, and a fetch
#                   that straddled two builds mid-deploy). It does NOT prove who built them: anyone
#                   who controls that host controls both files.
#   sha256 + PGP    as above, and the detached .asc is exactly one good signature, made by the
#                   AS219419 release key whose primary fingerprint is pinned in this script
#                   (PGP_FPR, near the top). That proves the bytes are the ones the holder of that
#                   key signed, wherever they were downloaded from. It does not prove the code is
#                   free of bugs, that this is the newest release, or anything about a key other
#                   than the pinned one.
#
# The pin is the only thing trusted. The public key is fetched from as219419.net, or from the
# gateway's copy if that is unreachable, and either copy is used only after its fingerprint is
# checked against the pin, so a host that serves the binary cannot also serve a key that vouches
# for it. The predicate refuses a revoked or expired key, a second signature beside a good one,
# and a signature by any key but the pinned one (the status parse below, shared with the release
# path). Rotating the key changes the pin here and the published key together, in one release; an
# older copy of this script then finds a key that is not its pin, says so, and stops at the sha256
# level rather than trusting it.
#
# sha256 is the HARD gate: a mismatch is always fatal. When the signature cannot be checked (no
# gpg, no .asc could be fetched, no usable copy of the pinned key) the install continues at the sha256
# level and prints one line saying so. When it CAN be checked and fails, the install is refused.
# A full verification is silent on the happy path; --verbose says it happened.
#
# >>> pgp-status-predicate
# pgp_status_ok <status-file> <gpg-exit> <primary-fpr>: is this the one good signature we expect?
# <status-file> holds what `gpg --status-fd` wrote for one `gpg --verify`, and <gpg-exit> is that
# run's exit code. Prints the reason and returns 1 on refusal. Every clause is required:
#   - none of BADSIG ERRSIG EXPSIG EXPKEYSIG REVKEYSIG NO_PUBKEY NODATA KEYEXPIRED KEYREVOKED;
#   - gpg exited 0 (necessary, never sufficient: GnuPG 2.4.4 exits 0 on a signature by an EXPIRED
#     key and prints VALIDSIG beside EXPKEYSIG, which is why `grep VALIDSIG` is not a check);
#   - exactly one NEWSIG, one GOODSIG and one VALIDSIG (a .asc can carry two signatures, and one
#     good one beside a stranger's must not pass);
#   - VALIDSIG's last field, the PRIMARY key's fingerprint, equals <primary-fpr> as a whole field,
#     and the field before it, the signature class, is 00 (a binary document signature).
# TRUST_UNDEFINED is expected (the key is in nobody's web of trust here) and is not a refusal.
pgp_status_ok() {
    _ps_file="$1"; _ps_rc="$2"; _ps_fpr="$3"
    for _ps_tok in BADSIG ERRSIG EXPSIG EXPKEYSIG REVKEYSIG NO_PUBKEY NODATA KEYEXPIRED KEYREVOKED; do
        if awk -v t="$_ps_tok" '$1 == "[GNUPG:]" && $2 == t { f = 1 } END { exit !f }' "$_ps_file"; then
            echo "gpg reports $_ps_tok"; return 1
        fi
    done
    if [ "$_ps_rc" -ne 0 ]; then echo "gpg exited $_ps_rc"; return 1; fi
    for _ps_tok in NEWSIG GOODSIG VALIDSIG; do
        _ps_n="$(awk -v t="$_ps_tok" '$1 == "[GNUPG:]" && $2 == t { n++ } END { print n + 0 }' "$_ps_file")"
        if [ "$_ps_n" != 1 ]; then
            if [ "$_ps_tok" = NEWSIG ]; then
                echo "the signature file carries $_ps_n signatures, expected exactly one"
            else
                echo "$_ps_n $_ps_tok lines, expected exactly one"
            fi
            return 1
        fi
    done
    _ps_primary="$(awk '$1 == "[GNUPG:]" && $2 == "VALIDSIG" { print $NF }' "$_ps_file")"
    _ps_class="$(awk '$1 == "[GNUPG:]" && $2 == "VALIDSIG" { print $(NF - 1) }' "$_ps_file")"
    [ "$_ps_primary" = "$_ps_fpr" ] || { echo "signed by primary key $_ps_primary, not $_ps_fpr"; return 1; }
    [ "$_ps_class" = 00 ] || { echo "signature class $_ps_class, expected 00 (a binary detached signature)"; return 1; }
    return 0
}
# <<< pgp-status-predicate

# pgp_import_pinned URL GNUPGHOME → 0 when the key fetched from URL, imported into a fresh private
# keyring, is exactly the pinned key: one primary, and its fingerprint is PGP_FPR. Otherwise sets
# _why and returns 1. Never touches the user's own ~/.gnupg.
pgp_import_pinned() {
  rm -rf "$2" 2>/dev/null || true
  if ! mkdir -p "$2" 2>/dev/null || ! chmod 700 "$2" 2>/dev/null; then
    _why="couldn't create a private keyring"; return 1
  fi
  if ! fetch "$1" "$2/release-key.asc" 2>/dev/null; then
    _why="couldn't fetch the release key from $1"; return 1
  fi
  if ! GNUPGHOME="$2" gpg --batch --quiet --import "$2/release-key.asc" >/dev/null 2>&1; then
    _why="couldn't import the release key from $1"; return 1
  fi
  _pk="$(GNUPGHOME="$2" gpg --batch --with-colons --fingerprint 2>/dev/null \
         | awk -F: '$1 == "pub" { w = 1; next } w && $1 == "fpr" { printf "%s%s", s, $10; s = " "; w = 0 }')"
  if [ "$_pk" != "$PGP_FPR" ]; then
    _why="the key served at $1 is ${_pk:-no key}, not the pinned release key $PGP_FPR"; return 1
  fi
  return 0
}

# pgp_verify FILE URL → 0 when verified, or when the signature could not be checked (one line says
# which); dies when a signature that could be checked is not the one good signature we expect.
pgp_verify() {
  _bin="$1"; _asc="$1.asc"
  if ! command -v gpg >/dev/null 2>&1; then
    say "verified the sha256 checksum only: gpg is not installed, so the PGP signature was not checked"
    return 0
  fi
  if ! fetch "$2.asc" "$_asc" 2>/dev/null; then
    rm -f "$_asc" 2>/dev/null || true
    say "verified the sha256 checksum only: the PGP signature could not be fetched, so it was not checked"
    return 0
  fi
  # The private keyring lives in a fresh directory from mktemp -d, and nowhere else: a guessable
  # fallback name is one somebody can create first. Run as root, it goes under /tmp unless only
  # root can change $TMPDIR, because whoever owns the directory a temp dir sits in can rename it
  # away and put a link in its place.
  _tbase="${TMPDIR:-/tmp}"
  if [ "$(id -u 2>/dev/null)" = 0 ] && [ "$(path_trust "$_tbase")" != root ]; then _tbase=/tmp; fi
  if ! _root="$(mktemp -d "${_tbase%/}/whisper-gpg.XXXXXX" 2>/dev/null)" || [ -z "$_root" ]; then
    rm -f "$_asc" 2>/dev/null || true
    say "verified the sha256 checksum only: couldn't create a private keyring, so the PGP signature was not checked"
    return 0
  fi
  chmod 700 "$_root" 2>/dev/null || true
  _home=""
  if pgp_import_pinned "$PGP_KEY_URL" "$_root/primary"; then
    _home="$_root/primary"
  else
    _why1="$_why"
    if [ -n "$PGP_KEY_FALLBACK" ] && pgp_import_pinned "$PGP_KEY_FALLBACK" "$_root/fallback"; then
      _home="$_root/fallback"
      vsay "took the pinned release key from $PGP_KEY_FALLBACK ($_why1)"
    elif [ -n "$PGP_KEY_FALLBACK" ]; then
      _why1="$_why1; $_why"
    fi
  fi
  if [ -z "$_home" ]; then
    rm -rf "$_root" "$_asc" 2>/dev/null || true
    say "verified the sha256 checksum only: $_why1, so the PGP signature was not checked"
    return 0
  fi
  _rc=0
  GNUPGHOME="$_home" gpg --batch --status-fd 3 --verify "$_asc" "$_bin" 3>"$_root/status" >/dev/null 2>&1 || _rc=$?
  if _why="$(pgp_status_ok "$_root/status" "$_rc" "$PGP_FPR")"; then
    vsay "verified the sha256 checksum and the PGP signature (AS219419 release key $PGP_FPR)"
    rm -rf "$_root" "$_asc" 2>/dev/null || true
    return 0
  fi
  rm -rf "$_root" "$_asc" "$_bin" 2>/dev/null || true
  die "the download's PGP signature did not verify against the AS219419 release key ($_why) - refusing to install."
}

# asset_url OS ARCH -> the URL of that platform's binary on the configured base.
# TWO layouts exist and we accept either, so WHISPER_CLI_BASE works whichever kind of
# mirror it names (Postel: liberal in what we accept):
#   our /dl        <base>/<os>-<arch>/whisper      (also .sha256 / .asc beside it)
#   a GH release   <base>/whisper-<os>-<arch>      (flat, the release-asset naming)
# The caller appends .sha256 and .asc to whatever comes back, and both layouts put those
# sidecars next to the binary, so one rule covers all three fetches.
# Normalise the base before building a URL. A person who exports WHISPER_CLI_BASE
# reaches for the HOST they know (https://cli.whisper.online), not the host plus the
# /dl path segment, and being liberal in what we accept means that has to work.
#
# It is not a cosmetic nicety. Without /dl the request lands on the site's catch-all,
# which answers 200 with the install SCRIPT, so the installer downloads a shell script
# as the binary, downloads the same script as its .sha256, and fails with "checksum
# mismatch" - a confusing error for what is really a wrong URL. The sha256 gate caught
# it, which is the gate working, but a clear message beats a caught mistake.
normalise_base() {
  _b="${1%/}"
  case "$_b" in
    *github.com*|*releases/download*|*releases/latest*) printf '%s' "$_b" ;;
    */dl)                                              printf '%s' "$_b" ;;
    *)                                                 printf '%s/dl' "$_b" ;;
  esac
}
CLI_BASE="$(normalise_base "$CLI_BASE")"

asset_url() {
  case "$CLI_BASE" in
    *github.com*|*releases/download*|*releases/latest*)
      printf '%s/whisper-%s-%s' "$CLI_BASE" "$1" "$2" ;;
    *)
      printf '%s/%s-%s/whisper' "$CLI_BASE" "$1" "$2" ;;
  esac
}

# --- download + verify + atomic install -----------------------------------------
install_binary() {
  detect_platform
  url="$(asset_url "$OS" "$ARCH")"
  mkdir -p "$DEST_DIR" || die "couldn't create $DEST_DIR - pick another with --dir."
  # A fresh name made exclusively by mktemp, never a guessable one: a name somebody can predict
  # is a name they can plant a link at first, and the download below opens it for writing.
  tmp="$(mktemp "$DEST.tmp.XXXXXX" 2>/dev/null)" || die "couldn't create a temporary file in $DEST_DIR - pick another dir with --dir."
  vsay "downloading $url"
  # fetch_pinning, not fetch: this is the first of three files from the same origin, and
  # it pins the checksum + signature to whichever origin serves this one.
  fetch_pinning "$url" "$tmp" || { rm -f "$tmp"; die "couldn't download the whisper binary - check your internet and try again."; }
  # Verify BEFORE we trust it. No sha tool ⇒ refuse (conservative in what we run).
  if ! fetch "$url.sha256" "$tmp.sha256"; then
    rm -f "$tmp" "$tmp.sha256"; die "couldn't fetch the checksum to verify the download safely - try again."
  fi
  want="$(cut -d' ' -f1 "$tmp.sha256")"
  got="$(sha256_of "$tmp")"
  if [ -z "$got" ]; then
    rm -f "$tmp" "$tmp.sha256"; die "can't verify the download safely on this machine (no sha256 tool) - install coreutils and re-run."
  fi
  if [ "$want" != "$got" ]; then
    # Say WHICH mismatch this is. A genuinely corrupt download and a URL that answered
    # with a web page are the same checksum failure and completely different problems,
    # and "try again" is useless advice for the second one. A Mach-O, an ELF and a PE
    # all start with a known magic; anything textual here means we were handed a page.
    if head -c 2 "$tmp" 2>/dev/null | LC_ALL=C grep -q '^#!' 2>/dev/null \
       || LC_ALL=C head -c 400 "$tmp" 2>/dev/null | LC_ALL=C grep -qiE '<!doctype|<html|^#!/' 2>/dev/null; then
      rm -f "$tmp" "$tmp.sha256"
      die "that URL answered with a page or a script, not a binary, so nothing was installed.
     tried:  $url
     Set WHISPER_CLI_BASE to the download host and we add the rest, e.g.
       WHISPER_CLI_BASE=https://cli.whisper.online
     or unset it entirely and the default just works."
    fi
    rm -f "$tmp" "$tmp.sha256"; die "the download didn't verify (checksum mismatch) - refusing to install. Try again."
  fi
  rm -f "$tmp.sha256"
  # Extra layer: best-effort PGP verify of the detached .asc (fail-soft; bad sig = fatal).
  pgp_verify "$tmp" "$url"
  chmod 0755 "$tmp" 2>/dev/null || true
  mv -f "$tmp" "$DEST" || { rm -f "$tmp"; die "couldn't write $DEST - pick another dir with --dir, or check permissions."; }
  # macOS Gatekeeper: clear the quarantine xattr + ad-hoc sign so first run isn't blocked.
  if [ "$OS" = darwin ]; then
    xattr -d com.apple.quarantine "$DEST" 2>/dev/null || true
    codesign -s - "$DEST" 2>/dev/null || true
  fi
}

# retire_stale_copy - the copy an older root install left in /usr/local/bin.
#
# An older install may have left a copy in /usr/local/bin. When root installs to
# /opt/whisper/bin that real binary stays where it was, and it is
# what every service, launchd job and cron entry that runs `whisper` by name finds first. So,
# acting as the owner of /usr/local/bin (as_owner, so their reach and no more), a regular file
# there that is a Whisper binary becomes a link to the one just installed, the layout the macOS
# package uses. A link is left alone (it is that layout already, or the owner's choice), and so
# is a file that is not ours: another tool is called whisper too. When the owner cannot be acted
# as, one line names the copy and the command that removes it.
retire_stale_copy() {
  [ "$ROOT_MOVED" = 1 ] || return 0
  _sl=/usr/local/bin/whisper
  [ "$DEST" != "$_sl" ] || return 0
  [ -f "$_sl" ] && [ ! -L "$_sl" ] || return 0
  _st="$(path_trust /usr/local/bin)"
  _as=""; case "$_st" in "user "*) _as=" as ${_st#user }" ;; esac
  _src=0
  as_owner /usr/local/bin grep -q 'security.whisper/cli' "$_sl" 2>/dev/null || _src=$?
  case "$_src" in
    0) ;;
    1) say "left $_sl alone: it is not a Whisper binary, but services, launchd jobs and cron that run \`whisper\` by name find it before $DEST"; return 0 ;;
    *) say "an older whisper at $_sl still runs for services, launchd jobs and cron; remove it$_as with: rm -f $_sl"; return 0 ;;
  esac
  _src=0
  as_owner /usr/local/bin ln -sfn "$DEST" "$_sl" 2>/dev/null || _src=$?
  if [ "$_src" = 0 ] && [ -L "$_sl" ] && [ "$(readlink "$_sl" 2>/dev/null)" = "$DEST" ]; then
    say "replaced the older copy at $_sl with a link to $DEST"
  else
    say "an older whisper at $_sl still runs for services, launchd jobs and cron; remove it$_as with: rm -f $_sl"
  fi
  return 0
}

# =================================================================================
# THE PATH FIX - never just print a tip.
#   (a) future shells: edit the RIGHT rc files idempotently (removable marker block);
#   (b) this shell now: mutate the live PATH + print the exact reactivation line;
#   (c) self-verify: a fresh login+interactive shell of each type must resolve whisper.
# =================================================================================
MARK_BEGIN='# >>> whisper >>>'
MARK_END='# <<< whisper <<<'

# block_for FILE → the marker block to write into FILE. fish gets fish syntax; every
# other (POSIX) file gets a guarded `export PATH=…` (only prepends if not already on
# PATH, so sourcing it twice is a no-op - no churn, idempotent at runtime too).
block_for() {
  case "$1" in
    *config.fish)
      printf '%s\n%s\n%s\n' "$MARK_BEGIN" "fish_add_path -p $DEST_DIR" "$MARK_END" ;;
    *)
      # shellcheck disable=SC2016  # $PATH is for the shell that reads the rc file, not expanded here
      printf '%s\ncase ":$PATH:" in *":%s:"*) ;; *) export PATH="%s:$PATH" ;; esac\n%s\n' \
        "$MARK_BEGIN" "$DEST_DIR" "$DEST_DIR" "$MARK_END" ;;
  esac
}

# edit_rc FILE - write/replace the marker block in FILE, idempotently. If a block is
# already present it is REPLACED (never a second appended); otherwise it is appended.
# Creates the file (and its parent dir) if missing. Liberal: a read-only HOME just
# warns and degrades - the live-PATH + exec path still works (the door never fails).
#
# The edit runs as whoever owns the file's directory (as_owner, under "privileged-paths"
# above), so a run as root with somebody else's HOME edits their files with their reach and
# no more. The replacement is written to a fresh mktemp name beside the file, given the
# file's own mode, and renamed over it.
RC_EDIT='umask 022; f=$1; d=$(dirname "$f")
mkdir -p "$d" 2>/dev/null || exit 2
# Only a regular file is edited: opening a FIFO or a device to append would block or write
# somewhere that is not a shell file.
if [ -e "$f" ] && [ ! -f "$f" ]; then exit 1; fi
if [ -f "$f" ] && grep -qF "$2" "$f" 2>/dev/null; then
  t=$(mktemp "$f.XXXXXX") || exit 1
  cp -p "$f" "$t" 2>/dev/null || :
  if awk -v b="$2" -v e="$3" -v repl="$4" '"'"'
    $0==b {inb=1; print repl; next}
    inb && $0==e {inb=0; next}
    !inb {print}
  '"'"' "$f" > "$t" && mv -f "$t" "$f"; then exit 0; fi
  rm -f "$t"; exit 1
fi
{ printf "\n%s\n" "$4" >> "$f"; } 2>/dev/null'
edit_rc() {
  _f="$1"
  _new="$(block_for "$_f")"
  _rc=0
  as_owner "$(dirname "$_f")" sh -c "$RC_EDIT" sh "$_f" "$MARK_BEGIN" "$MARK_END" "$_new" 2>/dev/null || _rc=$?
  case "$_rc" in
    0)   EDITED="$EDITED $_f" ;;
    2)   vsay "can't create $(dirname "$_f") - skipping $_f" ;;
    125) RC_LEFT="$RC_LEFT $_f" ;;
    *)   vsay "couldn't update $_f (read-only?) - skipping" ;;
  esac
  return 0
}

# login_shell_name → the user's login shell basename (sh/bash/zsh/fish/dash/…). Honors
# --shell, then $SHELL, then the passwd entry (getent on Linux, dscl on macOS).
login_shell_name() {
  if [ -n "$FORCE_SHELL" ]; then printf '%s' "$FORCE_SHELL"; return; fi
  _s="${SHELL:-}"
  if [ -z "$_s" ] && command -v getent >/dev/null 2>&1; then
    _s="$(getent passwd "$(id -un 2>/dev/null)" 2>/dev/null | cut -d: -f7)"
  fi
  if [ -z "$_s" ] && command -v dscl >/dev/null 2>&1; then
    _s="$(dscl . -read "/Users/$(id -un 2>/dev/null)" UserShell 2>/dev/null | awk '{print $2}')"
  fi
  printf '%s' "$(basename "${_s:-sh}")"
}

# zsh_dir → honor $ZDOTDIR for zsh rc files (falls back to $HOME).
zsh_dir() { printf '%s' "${ZDOTDIR:-$HOME}"; }

# fix_path - edit the right rc set for the detected shell (and any shell whose config
# already exists), always including ~/.profile as a universal floor.
fix_path() {
  EDITED=""
  RC_LEFT=""
  [ "$NO_PATH" = "1" ] && { say "skipping PATH edits (--no-path)."; return 0; }

  # We deliberately do NOT short-circuit when DEST_DIR is already on the CURRENT PATH.
  # Being on the installer's PATH never implies a brand-new terminal will inherit it.
  # The marker block is idempotent, so always writing it is correct (every future shell
  # of every type resolves) and harmless (a re-run just rewrites it).

  _sh="$(login_shell_name)"
  _zdir="$(zsh_dir)"

  # 1) the universal POSIX floor.
  edit_rc "$HOME/.profile"

  # 2) EVERY common interactive shell - UNCONDITIONALLY, creating the rc file if absent.
  # A user's NEXT shell is often NOT their login shell (a bash-login user opens zsh or
  # fish; a macOS-default-zsh user opens fish), and zsh/fish do NOT read ~/.profile.
  # Gating on the login shell, or on "config already exists", leaves those shells
  # stranded. So cover bash + zsh + fish for EVERYONE. The marker block makes every edit
  # idempotent, so over-covering a shell the user never opens is free and harmless.
  edit_rc "$HOME/.bashrc"
  edit_rc "$HOME/.bash_profile"
  edit_rc "$_zdir/.zshrc"
  edit_rc "$_zdir/.zprofile"
  # fish reads $XDG_CONFIG_HOME/fish when that is set, so an edit under ~/.config would be
  # one fish never sources. A relative value is invalid, and the XDG Base Directory spec
  # says to ignore it.
  case "${XDG_CONFIG_HOME:-}" in
    /*) _fishcfg="$XDG_CONFIG_HOME/fish" ;;
    *)  _fishcfg="$HOME/.config/fish" ;;
  esac
  edit_rc "$_fishcfg/config.fish"
  if [ -n "$RC_LEFT" ]; then
    say "left your shell files alone: they belong to another account, and this run as root could not act as it. As that account, run: $(reactivation_line) (or re-run the installer without sudo)"
  fi
  return 0
}

# reactivation_line → the exact one-liner to make THIS terminal see whisper now.
reactivation_line() {
  case "$(login_shell_name)" in
    fish) printf 'fish_add_path -p %s' "$DEST_DIR" ;;
    *)    # shellcheck disable=SC2016  # $PATH is for the shell the user pastes this into
          printf 'export PATH="%s:$PATH"' "$DEST_DIR" ;;
  esac
}

# _probe SHELLPATH FLAG CMD - spawn the shell ENV-SCRUBBED (DEST_DIR removed from PATH)
# as a fresh login+interactive shell and run CMD. Succeeds ONLY if the installer's rc
# edits put whisper back - never via an inherited live PATH. $_scrub is set by self_verify.
# The probe starts a login shell that sources the rc files in $HOME, so it runs as whoever owns
# $HOME, never as root.
# WHISPER_INSTALLED carries the path just installed into the probe as data, so the check below
# compares files without quoting a path into a command line.
_probe() {
  if [ -n "${ZDOTDIR:-}" ]; then
    as_owner "$HOME" env -i HOME="$HOME" TERM="${TERM:-xterm}" ZDOTDIR="$ZDOTDIR" PATH="$_scrub" WHISPER_INSTALLED="$DEST" "$1" "$2" "$3" >/dev/null 2>&1
  else
    as_owner "$HOME" env -i HOME="$HOME" TERM="${TERM:-xterm}" PATH="$_scrub" WHISPER_INSTALLED="$DEST" "$1" "$2" "$3" >/dev/null 2>&1
  fi
}

# self_verify - spawn a FRESH login+interactive shell of each available type, with the
# environment SCRUBBED of DEST_DIR, and assert `whisper` resolves to THE BINARY JUST INSTALLED
# (test -ef: the same file, so a link to it counts and an older copy earlier on PATH does not).
# Returns 0 only if every spawned shell finds it. (The env-scrub is essential: without it the
# probe inherits main's live PATH and false-passes.)
self_verify() {
  _ok=0   # 0 = success (shell convention); set to 1 the moment any spawned shell fails
  # A login shell opens every startup file below, and opening a FIFO blocks for ever (an
  # interactive bash even ignores the TERM a timeout would send). So a startup file that is
  # not a regular file means no probe at all: it would hang the install, not test it.
  _zd="${ZDOTDIR:-$HOME}"
  for _sf in "$HOME/.profile" "$HOME/.bashrc" "$HOME/.bash_profile" "$HOME/.bash_login" \
             "$_zd/.zshenv" "$_zd/.zprofile" "$_zd/.zshrc" "$_zd/.zlogin" "$HOME/.config/fish/config.fish"; do
    if [ -e "$_sf" ] && [ ! -f "$_sf" ]; then
      vsay "$_sf is not a regular file - skipping the fresh-shell check"
      return 0
    fi
  done
  _sh="$(login_shell_name)"
  FAILED_SHELL=""
  # The PATH the probes inherit, with DEST_DIR removed - only an rc edit can re-add it.
  _scrub="$(printf '%s' ":$PATH:" | sed "s|:$DEST_DIR:|:|g; s|^:*||; s|:*\$||")"
  [ -n "$_scrub" ] || _scrub="/usr/local/bin:/usr/bin:/bin"
  # shellcheck disable=SC2016  # expanded by the probe shell, from its own environment
  _sh_is_ours='_w=$(command -v whisper) && [ "$_w" -ef "$WHISPER_INSTALLED" ]'
  # shellcheck disable=SC2016  # fish syntax, expanded by fish; the external test has -ef everywhere
  _fish_is_ours='command test (command -s whisper) -ef "$WHISPER_INSTALLED"'
  _checked=""
  for cand in "$_sh" bash zsh fish sh; do
    case " $_checked " in *" $cand "*) continue ;; esac
    _checked="$_checked $cand"
    _shbin="$(command -v "$cand" 2>/dev/null)" || continue
    [ -n "$_shbin" ] || continue
    case "$cand" in
      fish)        if _probe "$_shbin" -lc "$_fish_is_ours";          then vsay "verified in fish";  else _ok=1; FAILED_SHELL="$FAILED_SHELL $cand"; fi ;;
      sh|dash|ash) if _probe "$_shbin" -lc "$_sh_is_ours";            then vsay "verified in $cand"; else _ok=1; FAILED_SHELL="$FAILED_SHELL $cand"; fi ;;
      *)           if _probe "$_shbin" -lic "$_sh_is_ours";           then vsay "verified in $cand"; else _ok=1; FAILED_SHELL="$FAILED_SHELL $cand"; fi ;;
    esac
  done
  return "$_ok"
}

# --- key handoff: write a valid key to the config so the binary picks it up -------
# Ladder: server-injected WHISPER_KEY > --key/first-token > $WHISPER_API_KEY > existing.
# The installer NEVER prompts for a key - the binary's guided flow does (device-flow too).
# Path: ~/.config/whisper/key is where the binary's own key ladder reads (the 2026-08
# brand rename; the binary migrates a legacy ~/.config/whisper-ns only when the new dir
# is absent, so writing the legacy path here would strand the key on a host that already
# has ~/.config/whisper - we write the real path the binary reads).
#
# Two rules guard a key that is already saved:
#   - what does not have the form of a key is refused with one line, and the saved key stays;
#   - a different saved key is kept in key.replaced, a 0600 file beside it, before it is replaced.
#     There is one such copy, the last key that was replaced, so old keys do not gather in files.

# key_form KEY: 0 when KEY can be an API key. It is the form our servers accept, no narrower: 20 to
# 256 characters, no space or control character. Not every key begins with whisper_live_, so a
# prefix is not asked for. NAME=value, a URL and an MCP token are never keys (the = that ends some
# encodings is fine).
key_form() {
  case "$1" in
    ''|*[![:graph:]]*|*://*|[Ww][Mm][Cc][Pp]*) return 1 ;;
    *=*) case "${1#*=}" in *[!=]*) return 1 ;; esac ;;
  esac
  [ "${#1}" -ge 20 ] && [ "${#1}" -le 256 ]
}

# trim TEXT: TEXT without the white space around it (a pasted line end is not part of a key).
trim() {
  _t="${1#"${1%%[![:space:]]*}"}"
  printf '%s' "${_t%"${_t##*[![:space:]]}"}"
}

# take_key: the key this run was given, in NEW_KEY, or KEY_REFUSED=1. A variable that is refused is
# also taken out of this run, so the binary does not pick it up from there. KEY_WHY says what was
# wrong with a key that is not the one saved now, and is empty when nothing was.
NEW_KEY=""
KEY_REFUSED=0
KEY_WHY=""
take_key() {
  NEW_KEY="${WHISPER_KEY:-}"; _from="WHISPER_KEY"
  [ -n "$NEW_KEY" ] || { NEW_KEY="$ARG_KEY"; _from="$ARG_FROM"; }
  [ -n "$NEW_KEY" ] || { NEW_KEY="${WHISPER_API_KEY:-}"; _from="WHISPER_API_KEY"; }
  NEW_KEY="$(trim "$NEW_KEY")"
  [ -n "$NEW_KEY" ] || return 0
  key_form "$NEW_KEY" && return 0
  say "$_from is not an API key, so it is ignored and a key you saved before is not changed (a key has 20 to 256 characters and no spaces, and usually begins with whisper_live_)"
  NEW_KEY=""
  KEY_REFUSED=1; KEY_WHY="is not one"
  unset WHISPER_KEY WHISPER_API_KEY
}

# keep_key KEY: keep KEY, the one that is about to be replaced, in key.replaced beside the key file, in
# the CLI's own directory, which the uninstaller removes whole. What is no key is not kept, and it
# leaves an earlier copy alone; an enrolled host's own agent key has its place in agent-key already.
# Non-zero when the copy could not be made.
keep_key() {
  key_form "$1" || return 0
  [ "$1" != "$(get_file "$HOME/.config/whisper/agent-key" | sed -n 2p)" ] || return 0
  printf '%s' "$1" | put_file "$HOME/.config/whisper/key.replaced" 077 2>/dev/null || return 1
  KEPT=1
  say "another API key was saved here: it is kept in $HOME/.config/whisper/key.replaced"
}

# not_saved WHY: the key of this run was not saved, so what is saved is still another one. A key
# that came as an argument is then unknown to the binary, and the run must bind nothing with the
# other; one that came in a variable is still there for it.
not_saved() {
  say "didn't save your key: $1"
  KEY_WHY="could not be saved"
  case "$_from" in WHISPER_KEY|WHISPER_API_KEY) ;; *) KEY_REFUSED=1 ;; esac
}

# close_moved FILE: a file that was moved whole keeps the rights it had, so those of other accounts are
# taken away. A link is left alone: its rights are those of what it points to.
close_moved() {
  case "$(as_owner "$(dirname "$1")" ls -ld "$1" 2>/dev/null)" in
    -???------*|l*) ;;
    *) as_owner "$(dirname "$1")" chmod go= "$1" 2>/dev/null ||
         say "other accounts may be able to read $1, and this run could not change that: remove it if you do not need it" ;;
  esac
}

save_key() {
  _k="$NEW_KEY"; KEPT=0
  if [ -n "$_k" ]; then
    _dir="$HOME/.config/whisper"
    _old="$(get_file "$_dir/key")" || {
      _old=""
      if as_owner "$_dir" test -e "$_dir/key" 2>/dev/null; then
        # A file that cannot be read, such as one an earlier sudo run left as root's, is kept whole.
        if as_owner "$_dir" test -f "$_dir/key" && as_owner "$_dir" mv -f "$_dir/key" "$_dir/key.replaced" 2>/dev/null; then
          KEPT=1
          say "what was saved here could not be read: it is kept in $_dir/key.replaced"
          close_moved "$_dir/key.replaced"
        else
          not_saved "$_dir/key is there and could not be read, so it was not replaced. Move it away, then run: whisper login"
          return 0
        fi
      fi
    }
    _old="$(trim "$_old")"
    if [ -n "$_old" ] && [ "$_old" != "$_k" ] && ! keep_key "$_old"; then
      not_saved "another one is saved in $_dir/key and could not be copied, so it was not replaced. Move it away, then run: whisper login"
      return 0
    fi
    # put_file (under "privileged-paths" above): a fresh file renamed into place, written as
    # whoever owns the directory, so it never writes through a link. The key goes on stdin.
    _rc=0
    printf '%s' "$_k" | put_file "$HOME/.config/whisper/key" 077 2>/dev/null || _rc=$?
    if [ "$_rc" = 125 ]; then
      not_saved "$HOME belongs to another account, and this run as root could not act as it. As that account, run: whisper login"
      return 0
    elif [ "$_rc" != 0 ] && [ "$_old" != "$_k" ]; then # the same key again is saved already
      not_saved "$_dir/key could not be written. Make room or make it writable, then run: whisper login"
      return 0
    fi
    # Belt-and-braces: mirror the key to the legacy pre-rename path too, so an
    # endpoint that ends up with an OLDER cached binary (whose ladder reads only
    # ~/.config/whisper-ns/key) still resolves it from disk with no env present -
    # e.g. the documented no-env `curl -fsSL https://get.whisper.online/uninstall | sh` revoke.
    # uninstall.sh removes both copies; drop this once the renamed release is universal.
    _was="$(get_file "$HOME/.config/whisper-ns/key")" || _was=""
    _was="$(trim "$_was")"
    if [ -z "$_was" ] || [ "$_was" = "$_k" ] || [ "$_was" = "$_old" ] || [ "$KEPT" = 1 ] || keep_key "$_was"; then
      printf '%s' "$_k" | put_file "$HOME/.config/whisper-ns/key" 077 2>/dev/null || true
    fi
  fi
}

# =================================================================================
# FLEET AUTO-BIND - silent /128 identity for RMM / fleet deploys.
#
# When a fleet tool (NinjaOne, Intune, Jamf, plain SSH-for-loops) runs this installer
# with a key and no terminal, the endpoint should come up with its routable Whisper
# /128 identity bound - zero clicks, zero prompts. Opt-in ladder (liberal in what we
# accept, conservative in what we do):
#
#   WHISPER_AUTOBIND=1|yes|true|on   bind (register-then-identity ladder, any TTY state)
#   WHISPER_AUTOBIND=register        bind via op:register ONLY  (a per-endpoint agent)
#   WHISPER_AUTOBIND=identity        bind via op:identity ONLY  (this key's own /128)
#   WHISPER_AUTOBIND=0|no|off|false  never bind, not even inferred
#   (unset)                          INFERRED only when stdout is NOT a tty AND the
#                                    key was INJECTED on THIS run as WHISPER_KEY (the
#                                    RMM script-variable / X-API-Key header shape).
#                                    A persistent WHISPER_API_KEY export or a --key
#                                    argument NEVER infers a bind - a Dockerfile RUN
#                                    or CI job with the documented env convention
#                                    must not silently mint a routable /128 it never
#                                    asked for. Those callers opt in explicitly with
#                                    WHISPER_AUTOBIND=1. An interactive `curl | sh`
#                                    (tty stdout) is untouched either way.
#
# Semantics: the default ladder first mints a PER-ENDPOINT agent (op:register via
# `whisper create --register`, labelled with this host's name) so a whole site can
# share ONE RMM-injected site key and still get distinct per-endpoint /128s; if the
# key may not register (scope-limited per-device keys), it falls back to the key's own
# op:identity /128 (idempotent server-side: one key = one /128, reused). Idempotent
# across re-runs: a successful bind records a marker (~/.config/whisper/bound) and a
# re-run re-prints the same line without touching the control plane. Fail-soft: any
# bind failure warns and leaves the CLI installed - never a hard fail.
# =================================================================================

# json_field JSON KEY → the value of KEY (or empty). A deliberately tiny, dependency-
# free extractor (no jq on a fleet endpoint) that understands BOTH envelope shapes the
# control plane emits: object records (`"address":"2a04:…"`) and the columnar result
# (`"columns":["agent","address",…],"rows":[["…","2a04:…",…]]` - the shape op:register/
# op:identity return today). The values we pull (address / fqdn / ptr / agent) never
# contain commas, quotes or escapes, so plain comma-splitting the row is sound.
json_field() {
  printf '%s\n' "$1" | awk -v k="$2" '
    { json = json $0 }
    END {
      # Shape 1: an object record - "k":"v" anywhere.
      pat = "\"" k "\"[[:space:]]*:[[:space:]]*\"[^\"]*\""
      if (match(json, pat)) {
        s = substr(json, RSTART, RLENGTH)
        sub(/^"[^"]*"[[:space:]]*:[[:space:]]*"/, "", s)
        sub(/"$/, "", s)
        print s
        exit
      }
      # Shape 2: columnar - find the "columns":[…] array that CONTAINS k (envelopes
      # nest an outer op/ok/status columns array we must skip), then read the first
      # row of the "rows":[[…]] that follows it and print the value at k'\''s index.
      rest = json
      while (match(rest, /"columns"[[:space:]]*:[[:space:]]*\[[^]]*\]/)) {
        cols = substr(rest, RSTART, RLENGTH)
        rest = substr(rest, RSTART + RLENGTH)
        if (index(cols, "\"" k "\"") == 0) continue
        if (!match(rest, /"rows"[[:space:]]*:[[:space:]]*\[\[[^]]*\]/)) continue
        row = substr(rest, RSTART, RLENGTH)
        sub(/^"columns"[[:space:]]*:[[:space:]]*\[/, "", cols)
        sub(/\]$/, "", cols)
        sub(/^"rows"[[:space:]]*:[[:space:]]*\[\[/, "", row)
        sub(/\]$/, "", row)
        nc = split(cols, C, ",")
        split(row, R, ",")
        for (i = 1; i <= nc; i++) {
          c = C[i]; gsub(/^[[:space:]]*"/, "", c); gsub(/"[[:space:]]*$/, "", c)
          if (c == k) {
            v = R[i]; gsub(/^[[:space:]]*"/, "", v); gsub(/"[[:space:]]*$/, "", v)
            if (v != "null") print v
            exit
          }
        }
        exit
      }
    }'
}

# autobind_wanted → 0 when this run should silently bind a /128, else 1.
autobind_wanted() {
  # Liberal-accept (Postel): case-fold the token so WHISPER_AUTOBIND=Yes / TRUE / ON
  # (a common env-var convention) is honoured, not silently ignored.
  case "$(printf '%s' "${WHISPER_AUTOBIND:-}" | tr '[:upper:]' '[:lower:]')" in
    0|no|off|false)                  return 1 ;;
    1|yes|true|on|register|identity) return 0 ;;
  esac
  # Unset ⇒ infer the fleet shape: output captured (stdout not a tty) + the key
  # INJECTED on this run as WHISPER_KEY (RMM variable / gateway header bake). The
  # persistent $WHISPER_API_KEY convention and --key/first-token deliberately do
  # NOT infer - conservative in what we do: no surprise identities from a
  # Dockerfile RUN or a redirected install (explicit WHISPER_AUTOBIND=1 covers those).
  [ ! -t 1 ] || return 1
  [ -n "${WHISPER_KEY:-}" ] || return 1
  return 0
}

# fleet_autobind - bind this endpoint's /128 via the binary's own non-interactive
# enroll (`whisper enroll`), then print ONE line:  bound <addr>  (<fcrdns-name>).
# Sets BOUND=1 on success (including the already-bound re-run). Never fails the install.
fleet_autobind() {
  _cfgdir="$HOME/.config/whisper"
  _marker="$_cfgdir/bound"
  # Idempotent re-run: a prior bind is recorded in the marker - re-print it, zero calls.
  # Read with the reach of whoever owns the directory, never root's: see get_file.
  _mtext="$(get_file "$_marker")" || _mtext=""
  if [ -n "$_mtext" ]; then
    _addr="$(printf '%s\n' "$_mtext" | sed -n 's/^address=//p' | head -n 1)"
    _name="$(printf '%s\n' "$_mtext" | sed -n 's/^name=//p' | head -n 1)"
    if [ -n "$_addr" ]; then
      say "bound $_addr  (${_name:-no name}) [already bound]"
      BOUND=1
      return 0
    fi
  fi
  # A run whose key was refused, or not saved, binds nothing: the saved key may be another account's.
  if [ "$KEY_REFUSED" != 0 ]; then
    say "nothing was bound: the key this run was given $KEY_WHY. Run the installer again with the key, or run: whisper enroll"
    return 0
  fi
  [ -x "$DEST" ] || { say "auto-bind skipped: no whisper binary at $DEST"; return 0; }
  # The agent's human name: this endpoint's hostname, with a safe fallback.
  _host="$(hostname 2>/dev/null || uname -n 2>/dev/null || printf 'endpoint')"
  [ -n "$_host" ] || _host="endpoint"
  # the bind ladder lives in the BINARY now (`whisper enroll`), not here. One
  # implementation, one marker format, one place to fix - the shell half of this used to
  # be reimplemented in the macOS first-run agent too, and a host bound by any third route
  # got no marker at all and shipped nothing.
  #
  # The probe is not ceremony: WHISPER_CLI_BASE can point this installer at any mirror or
  # release base, including one that serves a CLI older than the verb, and that binary still
  # binds through the legacy ladder below. Delete the fallback once no base we accept can
  # serve a CLI older than 0.212.0.
  if "$DEST" enroll --help >/dev/null 2>&1; then
    if "$DEST" enroll --name "$_host" >/dev/null 2>&1; then
      # enroll wrote the marker; read back what it recorded rather than re-deriving it.
      _mtext="$(get_file "$_marker")" || _mtext=""
      _addr="$(printf '%s\n' "$_mtext" | sed -n 's/^address=//p' | head -n 1)"
      _name="$(printf '%s\n' "$_mtext" | sed -n 's/^name=//p' | head -n 1)"
      if [ -n "$_addr" ]; then
        say "bound $_addr  (${_name:-no reverse name yet})"
        BOUND=1
        return 0
      fi
    fi
    say "couldn't bind a /128 identity (key refused or control plane unreachable) - whisper is installed; bind later with: whisper enroll"
    return 0
  fi

  # --- legacy ladder: pre-0.212.0 binaries, which have no `enroll` ------------------
  # The binary resolves the key itself (env WHISPER_KEY/WHISPER_API_KEY, else the file
  # save_key just wrote) - the key never appears on argv.
  _out=""
  _mode=""
  # Bind-mode ladder. Compute the mode list with a STANDALONE case, never a `case` inside
  # $(...): macOS /bin/sh is bash 3.2, whose command-substitution parser misreads the `)` in
  # the case patterns and dies with "syntax error near `;;`". A plain var + word-split
  # for-loop is POSIX-portable to every shell (bash 3.2, dash, busybox ash, zsh).
  case "${WHISPER_AUTOBIND:-}" in
    register) _modes='register' ;;
    identity) _modes='identity' ;;
    *)        _modes='register identity' ;;
  esac
  # --reuse makes the register bind IDEMPOTENT on the endpoint name. A re-run
  # of this installer (a sensor/binary upgrade, a re-imaged box, a lost marker, a
  # different $HOME than the first bind) re-finds the agent already registered under
  # this hostname and returns its EXISTING /128, instead of minting a duplicate that
  # strands the old identity and moves the telemetry. A genuinely fresh endpoint
  # still mints; the identity mode below is server-side idempotent already (one key,
  # one /128).
  for _m in $_modes; do
    case "$_m" in
      register) _out="$("$DEST" create --register --reuse --name "$_host" --json 2>/dev/null)" || _out="" ;;
      identity) _out="$("$DEST" create --name "$_host" --json 2>/dev/null)" || _out="" ;;
    esac
    _addr="$(json_field "$_out" address)"
    [ -z "$_addr" ] && _addr="$(json_field "$_out" addr128)"
    if [ -n "$_addr" ]; then _mode="$_m"; break; fi
  done
  if [ -z "${_addr:-}" ]; then
    say "couldn't bind a /128 identity (key refused or control plane unreachable) - whisper is installed; bind later with: whisper create --name $_host"
    return 0
  fi
  # FCrDNS name: the forward fqdn (which is also the PTR's target - dig -x <addr>
  # answers exactly this name); the envelope's `ptr` field is the ip6.arpa OWNER name.
  _fcrdns="$(json_field "$_out" fqdn)"
  [ -n "$_fcrdns" ] || _fcrdns="$(json_field "$_out" ptr)"
  _fcrdns="${_fcrdns%.}"
  _agent="$(json_field "$_out" agent)"
  # NOTE: an op:register envelope also carries the minted agent's own api_key (shown
  # once). It lives only in this shell's memory: we parse what we need and drop it -
  # never printed, never persisted (the endpoint keeps ONLY the key the RMM injected).
  _out=""
  # Record the bind (no secrets) so a re-run is idempotent and uninstall can revoke.
  printf 'mode=%s\naddress=%s\nname=%s\nagent=%s\nbound_at=%s\n' \
      "$_mode" "$_addr" "$_fcrdns" "$_agent" "$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date)" \
      | put_file "$_marker" 077 2>/dev/null || vsay "couldn't write the bind marker - re-runs will re-check with the server"
  # Pin the binary's chosen agent to THIS identity (so a later `whisper connect` binds
  # it with zero config) - but never clobber an agent a human already picked.
  if [ -n "$_agent" ] && ! as_owner "$_cfgdir" test -e "$_cfgdir/agent" 2>/dev/null; then
    printf '%s' "$_agent" | put_file "$_cfgdir/agent" 077 2>/dev/null || true
  fi
  say "bound $_addr  (${_fcrdns:-no reverse name yet})"
  BOUND=1
  return 0
}

# =================================================================================
# main
# =================================================================================
take_key
say "installing…"
install_binary
retire_stale_copy
save_key
fix_path

# capture whether the PARENT shell already had DEST_DIR, BEFORE the line
# below adds it to ours. fix_path only edits rc files and never assigns a live
# PATH, so this is still genuinely the caller's environment.
#
# fix_path's own comment states the converse of this and has done all along:
# "Being on the installer's PATH never implies a brand-new terminal will inherit
# it." The mirror is what bit us. Editing an rc file never implies THIS terminal
# can see it either, and a `curl | sh` install has no way to change the shell
# that invoked it. Saying "run: whisper" to a shell that cannot run it is the
# whole of the bug.
PARENT_HAD_DEST=0
case ":$PATH:" in *":$DEST_DIR:"*) PARENT_HAD_DEST=1 ;; esac

# Make THIS shell's child (the exec below) see DEST_DIR even before any rc runs.
case ":$PATH:" in *":$DEST_DIR:"*) ;; *) PATH="$DEST_DIR:$PATH"; export PATH ;; esac

# Self-verify in a fresh shell BEFORE we claim success (the headline-bug oracle).
# Not when the rc files were left alone (see fix_path): there is nothing for a fresh shell to find.
if [ "${NO_PATH:-0}" != "1" ] && [ -z "${RC_LEFT:-}" ]; then
  if ! self_verify; then
    say "installed to $DEST, but \`whisper\` in a fresh ${FAILED_SHELL:-shell} is not that binary (missing from PATH, or another copy comes first)."
    say "to use it in THIS terminal now, run:  $(reactivation_line)"
    say "new terminals should already work; if not, re-run the installer."
    # Not fatal: the binary still works by absolute path; the door never fails.
  fi
fi

# Success line + handoff. On a TTY, exec the guided flow (by ABSOLUTE path so it never
# depends on PATH). No TTY ⇒ print the one-line next step.
# only promise what this terminal can actually do. A TTY run execs the
# guided flow below by absolute path, so it is fine either way; a piped run
# returns to a shell whose PATH we could not touch.
if [ "$PARENT_HAD_DEST" = "1" ] || { [ -t 0 ] && [ -t 1 ]; }; then
  say "installed ✓  (run: whisper)"
else
  # One line, per the lean-output contract (at most two status lines on the happy
  # path): the command that works HERE, plus what new terminals will do.
  #
  # The second clause is NOT a constant. With --no-path (or NO_PATH=1) no rc file
  # was edited, so promising that new terminals already work would be the same
  # untrue-by-default claim this whole change exists to remove, just moved one
  # sentence along.
  if [ "${NO_PATH:-0}" = "1" ]; then
    say "installed ✓  (not on PATH: $(reactivation_line) - and add it to your shell rc yourself, --no-path was passed)"
  else
    say "installed ✓  (this shell: $(reactivation_line) - new terminals already work)"
  fi
fi

# Fleet auto-bind: silent, idempotent, fail-soft - see the section above. Runs
# before the TTY handoff so an explicit WHISPER_AUTOBIND=1 binds even on a terminal
# (the guided flow then simply finds its identity already in place).
BOUND=0
if autobind_wanted; then
  fleet_autobind || true
fi

# Host sensor - OPT-IN ONLY, never default-on. The bare one-liner never installs
# it: at most the fleet auto-bind above mints identity + resolver. Observing a
# host is an explicit choice, never a side effect of minting a /128, so this is
# deliberately NOT inferred from WHISPER_AUTOBIND or the fleet shape. Set WHISPER_SENSOR=1 (or yes/true/on)
# to ALSO install + enable + start the separate whisper-sensor service via the
# binary's own installer. Fail-soft: a sensor failure warns with the one command
# to run later and NEVER fails the install.
case "$KEY_WHY:$(printf '%s' "${WHISPER_SENSOR:-}" | tr '[:upper:]' '[:lower:]')" in
  :1|:yes|:true|:on)
    # One identity for mint → sensor. The sensor ships its telemetry under this
    # endpoint's OWN /128 (keyless-on-/128, else keyed-fallback), so a bound /128
    # is a PRECONDITION. If this run has not already bound one (an interactive
    # one-liner, where autobind_wanted is false), bind it now: enabling the sensor
    # is an explicit opt-in, so binding the identity it needs is a precondition,
    # not a surprise. fleet_autobind is idempotent and fail-soft.
    if [ "$BOUND" != 1 ]; then
      fleet_autobind || true
    fi
    if [ -x "$DEST" ] && "$DEST" service install --now --sensor >/dev/null 2>&1; then
      say "sensor service installed + running (whisper-sensor)"
    else
      say "couldn't enable the sensor service - whisper is installed; enable later with: whisper service install --now --sensor"
    fi
    ;;
  *:1|*:yes|*:true|*:on)
    # The sensor sends what it sees to the account of the key that is saved. When this run's key was
    # refused or not saved, that can be another account, so nothing of it is started.
    say "the sensor was not installed: the key this run was given $KEY_WHY, and one saved before may be another account's. Run the installer again with the key"
    ;;
esac

if [ -t 0 ] && [ -t 1 ] && [ -x "$DEST" ]; then
  exec "$DEST"
elif [ "$BOUND" != 1 ] && [ "$PARENT_HAD_DEST" = "1" ]; then
  # "run: whisper" only to a shell that can actually run it. When the
  # parent lacks DEST_DIR the success line above has already given the command
  # that works here, so repeating a second, wrong instruction would be worse
  # than saying nothing.
  say "installed to $DEST - run: whisper"
fi
