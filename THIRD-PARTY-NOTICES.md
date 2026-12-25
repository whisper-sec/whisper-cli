# Third-party notices

The `whisper` CLI is licensed under the MIT License (see `LICENSE`). The published
binaries also embed and link the third-party material below, each under its own licence.

This file is generated from the build itself (the modules that the program links on each
system it is published for, and the rule files' own provenance headers for the embedded
corpora), so it describes what the release actually ships rather than what anyone
remembered to add. A module that only some systems need is listed too. The sections on
Mozilla's certificates, on the two lists and on Go are written by hand from their sources.

## Embedded data

### Mozilla CA certificate list

- File: `internal/client/cabundle/mozilla-cacert.pem`
- The set of trust roots published by Mozilla (not Whisper-authored).
- Licence: Mozilla Public License 2.0 (MPL-2.0) - https://www.mozilla.org/MPL/2.0/

### Sigma detection rules (79 files)

- The embedded Sigma rule set, compiled into the binary.
- 34 are bundled from SigmaHQ (https://github.com/SigmaHQ/sigma).
  - Licence: Detection Rule License (DRL) 1.1 -
    https://github.com/SigmaHQ/Detection-Rule-License
  - DRL 1.1 permits commercial use, redistribution in a commercial product and sale. Its
    obligation is attribution, and every rule carries its own `author:`, `references:` and,
    where adapted, a header stating what was changed and why (DRL 1.1 section 3(a)). Those
    headers travel inside the binary.
- 45 are first-party Whisper Security rules (`author: Whisper Security (viaGraph B.V.)`).
  - Licence: MIT License, Copyright (c) 2026 viaGraph B.V. Each rule carries
    `SPDX-License-Identifier: MIT` and the full MIT notice in its own header, inside the binary.
  - Releases up to and including v0.229.3 shipped these rules with a DRL 1.1 header. That
    grant stands for those copies; the rules themselves are MIT from here on.

### YARA rules

- The embedded YARA rule set, compiled into the binary: 10 rules in 5 files.
- `apt_lnx_kobalos.yar` (2 rules): Marc-Etienne M.Leveille (ESET), BSD-2-Clause. Source: eset/malware-ioc (via Neo23x0/signature-base yara/apt_lnx_kobalos.yar).
- `eicar.yar` (1 rule): Whisper Security (viaGraph B.V.), MIT. Source: our own self-test rule; it matches the standard EICAR test string (https://www.eicar.org), which is not ours.
- `gen_lnx_malware_indicators.yar` (1 rule): Florian Roth (Nextron Systems), DRL-1.1. Source: Neo23x0/signature-base yara/gen_lnx_malware_indicators.yar.
- `macos_whisper_indicators.yar` (5 rules): Whisper Security (viaGraph B.V.), MIT. Source: our own rules.
- `mal_lnx_plague.yar` (1 rule): Pezier Pierre-Henri, DRL-1.1. Source: Neo23x0/signature-base yara/mal_lnx_plague.yar.

### Known-bad TLS client fingerprints (97)

- Compiled into the published programs.
- Taken from the SSL Blacklist (SSLBL) of abuse.ch, its list of JA3 fingerprints:
  https://sslbl.abuse.ch/blacklist/
- Licence: free to use without limitations according to CC0, by section 3.4 of the terms:
  https://abuse.ch/terms-of-use/

### Known vulnerable drivers (40 hashes)

- Compiled into the published programs.
- The header of this file names another list as its origin.
- The data of the LOLDrivers project, read on 25 December 2026, has all 40 of the hashes
  and 44 of the 45 file names in it: https://github.com/magicsword-io/LOLDrivers
  The name it does not have is `dbk32.sys`.
- Licence of that data: Apache License 2.0 - https://www.apache.org/licenses/LICENSE-2.0
- Three of the file names are also named by public CVE records (https://www.cve.org):
  `asio3.sys` by CVE-2025-1533, `zamguard64.sys` by CVE-2024-1853 and `winring0x64.sys`
  by CVE-2019-7240.

## Go standard library and runtime

- Part of every program: https://go.dev
- Licence: BSD-3-Clause, Copyright 2009 The Go Authors - https://go.dev/LICENSE

## Linked Go modules (51)

| Module | Version | Licence |
| --- | --- | --- |
| `filippo.io/edwards25519` | v1.2.0 | BSD-3-Clause |
| `github.com/BobuSumisu/aho-corasick` | v1.0.3 | MIT |
| `github.com/PaesslerAG/gval` | v1.0.0 | BSD-3-Clause |
| `github.com/PaesslerAG/jsonpath` | v0.1.1 | BSD-3-Clause |
| `github.com/alecthomas/participle` | v0.7.1 | MIT |
| `github.com/atotto/clipboard` | v0.1.4 | BSD-3-Clause |
| `github.com/aymanbagabas/go-osc52/v2` | v2.0.1 | MIT |
| `github.com/bradleyjkemp/sigma-go` | v0.6.6 | MIT |
| `github.com/catppuccin/go` | v0.3.0 | MIT |
| `github.com/charmbracelet/bubbles` | v1.0.0 | MIT |
| `github.com/charmbracelet/bubbletea` | v1.3.10 | MIT |
| `github.com/charmbracelet/colorprofile` | v0.4.1 | MIT |
| `github.com/charmbracelet/huh` | v1.0.0 | MIT |
| `github.com/charmbracelet/lipgloss` | v1.1.0 | MIT |
| `github.com/charmbracelet/x/ansi` | v0.11.6 | MIT |
| `github.com/charmbracelet/x/cellbuf` | v0.0.15 | MIT |
| `github.com/charmbracelet/x/exp/strings` | v0.0.0-20240722160745-212f7b056ed0 | MIT |
| `github.com/charmbracelet/x/term` | v0.2.2 | MIT |
| `github.com/cilium/ebpf` | v0.22.0 | MIT |
| `github.com/clipperhouse/displaywidth` | v0.9.0 | MIT |
| `github.com/clipperhouse/stringish` | v0.1.1 | MIT |
| `github.com/clipperhouse/uax29/v2` | v2.5.0 | MIT |
| `github.com/cloudflare/circl` | v1.6.4 | BSD-3-Clause |
| `github.com/dustin/go-humanize` | v1.0.1 | MIT |
| `github.com/erikgeiser/coninput` | v0.0.0-20211004153227-1c3628e74d0f | MIT |
| `github.com/google/btree` | v1.1.2 | Apache-2.0 |
| `github.com/inconshreveable/mousetrap` | v1.1.0 | Apache-2.0 |
| `github.com/kardianos/service` | v1.3.0 | Zlib |
| `github.com/lucasb-eyer/go-colorful` | v1.3.0 | MIT |
| `github.com/mattn/go-isatty` | v0.0.20 | MIT |
| `github.com/mattn/go-localereader` | v0.0.1 | MIT (stated in its README) |
| `github.com/mattn/go-runewidth` | v0.0.19 | MIT |
| `github.com/miekg/dns` | v1.1.72 | BSD-3-Clause |
| `github.com/mitchellh/hashstructure/v2` | v2.0.2 | MIT |
| `github.com/muesli/ansi` | v0.0.0-20230316100256-276c6243b2f6 | MIT |
| `github.com/muesli/cancelreader` | v0.2.2 | MIT |
| `github.com/muesli/termenv` | v0.16.0 | MIT |
| `github.com/rivo/uniseg` | v0.4.7 | MIT |
| `github.com/smallstep/pkcs7` | v0.2.3 | MIT (vendors BSD-3-Clause) |
| `github.com/spf13/cobra` | v1.10.2 | Apache-2.0 |
| `github.com/spf13/pflag` | v1.0.10 | BSD-3-Clause |
| `github.com/xo/terminfo` | v0.0.0-20220910002029-abceb7e1c41e | MIT |
| `golang.org/x/crypto` | v0.60.0 | BSD-3-Clause |
| `golang.org/x/net` | v0.64.0 | BSD-3-Clause |
| `golang.org/x/sys` | v0.50.0 | BSD-3-Clause |
| `golang.org/x/text` | v0.44.0 | BSD-3-Clause |
| `golang.org/x/time` | v0.7.0 | BSD-3-Clause |
| `golang.zx2c4.com/wintun` | v0.0.0-20230126152724-0fa3db229ce2 | MIT |
| `golang.zx2c4.com/wireguard` | v0.0.0-20260522210424-ecfc5a8d5446 | MIT |
| `gopkg.in/yaml.v3` | v3.0.1 | Apache-2.0 AND MIT |
| `gvisor.dev/gvisor` | v0.0.0-20250503011706-39ed1f5ac29c | Apache-2.0 AND MIT |
