# -----------------------------------------------------------------------------
# install.ps1 - the ONE Whisper installer (Windows).
#
#   irm https://get.whisper.online/install.ps1 | iex
#   irm https://get.whisper.online | iex                 # bare form works too (UA-detected)
#
# This is the SAME installer that get.whisper.online serves - published here, in the
# public whisper-cli repo, so the entire install path is inspectable. By default it
# fetches the SIGNED whisper.exe from our own download endpoint, which is built from
# the same tree as the running service and so cannot lag behind it:
#
#   https://get.whisper.online/dl/windows-<arch>/whisper.exe
#
# To remove it again: irm https://get.whisper.online/uninstall.ps1 | iex
#
# To download from another base (a mirror, or a build under test), set $WhisperCliBase in the
# same session first. It takes the same forms as WHISPER_CLI_BASE:
#
#   $WhisperCliBase = 'https://cli.example.net'; irm https://get.whisper.online/install.ps1 | iex
#
# An elevated run ignores WHISPER_CLI_BASE (see "defaults" below) but honours $WhisperCliBase: a
# variable of the running session is set by whoever runs this script, not inherited from the
# user's environment. It stays set for the rest of that session, so a later install in the same
# window uses the same base until it is removed. It is a variable rather than a parameter so that nothing has to come first
# in the file: the gateway puts the caller's key on the first line, and a param block that is not
# the first statement stops being one.
#
# Mirrors install.sh: get the right whisper.exe onto disk (sha256-VERIFIED, atomic,
# and PGP-checked against the pinned AS219419 release key when gpg is present; "the
# PGP layer" below says what each level proves), put it on the USER PATH (no admin; elevated,
# the machine Path), then run
# `whisper` (the guided flow owns the rest). On ANY failure it prints ONE friendly
# sentence - never a PowerShell stack trace. Requires nothing but PowerShell 5+.
#
# Output contract: mirror POSIX - two lines, then run whisper:
#     whisper: installing…
#     whisper: installed (run: whisper)
#
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 viaGraph B.V. (Whisper Security)
# -----------------------------------------------------------------------------
$ErrorActionPreference = 'Stop'
# Ensure TLS 1.2+ (older .NET defaults to TLS 1.0). Tls13 may be absent on .NET 4.x,
# so OR it in only when the enum value exists - never fail the install over the enum.
try {
    $proto = [Net.SecurityProtocolType]::Tls12
    if ([enum]::IsDefined([Net.SecurityProtocolType], 'Tls13')) {
        $proto = $proto -bor [Net.SecurityProtocolType]::Tls13
    }
    [Net.ServicePointManager]::SecurityProtocol = $proto
} catch { }

function Say($msg) { [Console]::Error.WriteLine("whisper: $msg") }

# --- the PGP layer: what a download is checked against -------------------------
# Two levels, and every run ends at one of them:
#
#   sha256 only     whisper.exe matches the .sha256 published beside it. Both come from the
#                   same host over TLS, so this proves the bytes arrived intact and belong to
#                   that checksum. It does NOT prove who built them: anyone who controls that
#                   host controls both files.
#   sha256 + PGP    as above, and the detached .asc is exactly one good signature, made by the
#                   AS219419 release key whose primary fingerprint is pinned in this script
#                   ($pgpFpr below). That proves the bytes are the ones the holder of that key
#                   signed, wherever they came from. It does not prove the code is free of bugs,
#                   that this is the newest release, or anything about any other key.
#
# The pin is the only thing trusted. The public key is fetched from as219419.net, or from the
# gateway's copy if that is unreachable, and either copy is used only after its fingerprint is
# checked against the pin. Rotating the key changes the pin here and the published key together;
# an older copy of this script then finds a key that is not its pin, says so, and stops at the
# sha256 level. When the signature cannot be checked (no gpg, no .asc, no usable copy of the
# pinned key) the install continues at the sha256 level and prints one line saying so; when it
# CAN be checked and fails, the install is refused. install.sh runs the same checks.
#
# >>> pgp-layer
# Invoke-WhisperGpg: gpg with its stderr discarded and the exit code kept. Windows PowerShell
# 5.1 turns a native command's redirected stderr into errors, which 'Stop' makes fatal, and gpg
# writes its human-readable report to stderr on every run, so the preference is relaxed here only.
function Invoke-WhisperGpg {
    param([string]$Gpg, [string]$GnupgHome, [string[]]$GpgArgs)
    $ErrorActionPreference = 'Continue'
    $saved = $env:GNUPGHOME
    $env:GNUPGHOME = $GnupgHome
    try {
        $out = @(& $Gpg @GpgArgs 2>$null)
        $script:WhisperGpgExit = $LASTEXITCODE
        return ,$out
    } finally {
        if ($null -eq $saved) { Remove-Item -Path Env:GNUPGHOME -ErrorAction SilentlyContinue } else { $env:GNUPGHOME = $saved }
    }
}

# >>> pgp-status-predicate (PowerShell)
# The clauses of pgp_status_ok in install.sh, in the same order, over the same `gpg --status-fd`
# lines. Returns $null for the one good signature we expect, otherwise the reason. Fields are
# compared whole and case-sensitively, never as a regex over the line: GnuPG exits 0 on a signature
# by an EXPIRED key and prints VALIDSIG beside EXPKEYSIG, and a .asc can carry a stranger's
# signature beside a good one.
function Test-WhisperPgpStatus {
    param([string[]]$Lines, [int]$ExitCode, [string]$Fpr)
    $count = New-Object 'System.Collections.Generic.Dictionary[string,int]'
    $validsig = $null
    foreach ($line in @($Lines)) {
        $f = @(([string]$line).Trim() -split '\s+')
        if ($f.Count -lt 2 -or $f[0] -cne '[GNUPG:]') { continue }
        if ($count.ContainsKey($f[1])) { $count[$f[1]] += 1 } else { $count[$f[1]] = 1 }
        if ($f[1] -ceq 'VALIDSIG') { $validsig = $f }
    }
    foreach ($tok in @('BADSIG', 'ERRSIG', 'EXPSIG', 'EXPKEYSIG', 'REVKEYSIG', 'NO_PUBKEY', 'NODATA', 'KEYEXPIRED', 'KEYREVOKED')) {
        if ($count.ContainsKey($tok)) { return "gpg reports $tok" }
    }
    if ($ExitCode -ne 0) { return "gpg exited $ExitCode" }
    foreach ($tok in @('NEWSIG', 'GOODSIG', 'VALIDSIG')) {
        $n = 0
        if ($count.ContainsKey($tok)) { $n = $count[$tok] }
        if ($n -ne 1) {
            if ($tok -ceq 'NEWSIG') { return "the signature file carries $n signatures, expected exactly one" }
            return "$n $tok lines, expected exactly one"
        }
    }
    $primary = $validsig[$validsig.Count - 1]
    $class = $validsig[$validsig.Count - 2]
    if ($primary -cne $Fpr) { return "signed by primary key $primary, not $Fpr" }
    if ($class -cne '00') { return "signature class $class, expected 00 (a binary detached signature)" }
    return $null
}
# <<< pgp-status-predicate

# Import-WhisperPinnedKey: fetch the key at $Url into a fresh private keyring and keep it only if
# that keyring then holds exactly one primary key, the pinned one. Returns $null when it does,
# otherwise the reason. Never touches the user's own keyring.
function Import-WhisperPinnedKey {
    param([string]$Gpg, [string]$GnupgHome, [string]$Url, [string]$Fpr)
    Remove-Item -Recurse -Force $GnupgHome -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force -Path $GnupgHome | Out-Null
    $keyFile = Join-Path $GnupgHome 'release-key.asc'
    try { Invoke-WebRequest -Uri $Url -OutFile $keyFile -UseBasicParsing } catch { return "couldn't fetch the release key from $Url" }
    $null = Invoke-WhisperGpg -Gpg $Gpg -GnupgHome $GnupgHome -GpgArgs @('--batch', '--quiet', '--import', $keyFile)
    if ($script:WhisperGpgExit -ne 0) { return "couldn't import the release key from $Url" }
    $colons = Invoke-WhisperGpg -Gpg $Gpg -GnupgHome $GnupgHome -GpgArgs @('--batch', '--with-colons', '--fingerprint')
    $primaries = @()
    $afterPub = $false
    foreach ($row in $colons) {
        $c = ([string]$row).Split(':')
        if ($c[0] -ceq 'pub') { $afterPub = $true; continue }
        if ($afterPub -and $c[0] -ceq 'fpr') { $primaries += $c[9]; $afterPub = $false }
    }
    $held = $primaries -join ' '
    if ($held -cne $Fpr) {
        if (-not $held) { $held = 'no key' }
        return "the key served at $Url is $held, not the pinned release key $Fpr"
    }
    return $null
}

# Find-WhisperGpg: the gpg this run may execute, or $null with the reason in
# $script:WhisperGpgWhy.
#
# Unelevated, gpg comes from PATH: the process runs as the user, so a gpg on the user's own PATH
# runs with nothing the user did not already have.
#
# Elevated it never comes from PATH, because every user Path carries
# %LOCALAPPDATA%\Microsoft\WindowsApps, which the unelevated half of the account can write.
# Only the fixed install places of GnuPG/Gpg4win and of Git for
# Windows are looked at, under the Program Files known folders (read from the system, not from
# the environment the user can set), and one is used only when gpg.exe and every directory above
# it are owned by SYSTEM, Administrators or TrustedInstaller and its own directory lets nobody
# else add a file to it (gpg loads its DLLs from there). $Candidates is for the tests.
function Find-WhisperGpg {
    param([switch]$Elevated, [string[]]$Candidates)
    $script:WhisperGpgWhy = 'gpg is not installed'
    if (-not $Elevated) {
        $cmd = Get-Command gpg -ErrorAction SilentlyContinue
        if ($cmd) { return $cmd.Source }
        return $null
    }
    if (-not $Candidates) {
        $Candidates = @()
        foreach ($pf in @([Environment]::GetFolderPath('ProgramFiles'), [Environment]::GetFolderPath('ProgramFilesX86')) | Where-Object { $_ } | Select-Object -Unique) {
            $Candidates += @((Join-Path $pf 'GnuPG\bin\gpg.exe'), (Join-Path $pf 'Gpg4win\bin\gpg.exe'), (Join-Path $pf 'Git\usr\bin\gpg.exe'))
        }
    }
    $seen = @()
    foreach ($c in $Candidates) {
        if (-not (Test-Path -LiteralPath $c -PathType Leaf)) { continue }
        $dir = Split-Path -Parent $c
        $why = $null
        if (-not (Test-WhisperMachineOwnedPath $dir)) { $why = "a directory above it is not owned by SYSTEM or Administrators, or is a link" }
        if (-not $why) { $why = Test-WhisperDirLocked $dir }
        if (-not $why) { $why = Get-WhisperEntryVerdict $c }
        if (-not $why) { return $c }
        $seen += "$c $why"
    }
    if ($seen) {
        $script:WhisperGpgWhy = 'no gpg an administrator can trust was found (' + ($seen -join '; ') + ')'
    } else {
        $script:WhisperGpgWhy = 'gpg is not installed where an elevated run may use it (Program Files\GnuPG, Gpg4win or Git)'
    }
    return $null
}

# Invoke-WhisperPgpCheck: the PGP layer for one downloaded file. Returns normally when the
# signature verified or could not be checked (one line says which); throws when a signature that
# could be checked is not the one good signature we expect.
#
# The keyrings live in a fresh directory under $HomeRoot, removed afterwards. Unelevated that is
# the user's TEMP. Elevated it is the protected install directory, and the keyring directory is
# made there with an Administrators owner and a protected DACL, so an elevated gpg reads no
# gpg.conf from the user's own TEMP.
function Invoke-WhisperPgpCheck {
    param([string]$File, [string]$Url, [string]$Fpr, [string]$KeyUrl, [string]$KeyFallback, [switch]$Elevated, [string]$HomeRoot)
    $gpgExe = Find-WhisperGpg -Elevated:$Elevated
    if (-not $gpgExe) {
        Say "verified the sha256 checksum only: $($script:WhisperGpgWhy), so the PGP signature was not checked"
        return
    }
    $asc = "$File.asc"
    try { Invoke-WebRequest -Uri "$Url.asc" -OutFile $asc -UseBasicParsing } catch {
        Remove-Item -Force $asc -ErrorAction SilentlyContinue
        Say 'verified the sha256 checksum only: the PGP signature could not be fetched, so it was not checked'
        return
    }
    if (-not $HomeRoot) { $HomeRoot = [System.IO.Path]::GetTempPath() }
    $root = Join-Path $HomeRoot ("whisper-gpg-" + [System.Guid]::NewGuid().ToString('N'))
    try {
        if ($Elevated) { New-WhisperMachineDir -Path $root -Root $root }
        $gpgHome = Join-Path $root 'primary'
        $why = Import-WhisperPinnedKey -Gpg $gpgExe -GnupgHome $gpgHome -Url $KeyUrl -Fpr $Fpr
        if ($why -and $KeyFallback) {
            $gpgHome = Join-Path $root 'fallback'
            $why2 = Import-WhisperPinnedKey -Gpg $gpgExe -GnupgHome $gpgHome -Url $KeyFallback -Fpr $Fpr
            if ($why2) { $why = "$why; $why2" } else { $why = $null }
        }
        if ($why) {
            Say "verified the sha256 checksum only: $why, so the PGP signature was not checked"
            return
        }
        $status = Invoke-WhisperGpg -Gpg $gpgExe -GnupgHome $gpgHome -GpgArgs @('--batch', '--status-fd', '1', '--verify', $asc, $File)
        $why = Test-WhisperPgpStatus -Lines $status -ExitCode $script:WhisperGpgExit -Fpr $Fpr
        if ($why) {
            Remove-Item -Force $File -ErrorAction SilentlyContinue
            throw "the download's PGP signature did not verify against the AS219419 release key ($why) - refusing to install."
        }
    } finally {
        Remove-Item -Recurse -Force $root -ErrorAction SilentlyContinue
        Remove-Item -Force $asc -ErrorAction SilentlyContinue
    }
}
# <<< pgp-layer

# --- the user Path, read and written as the registry holds it ----------------
# [Environment]::GetEnvironmentVariable('Path', 'User') hands back the value with every
# %VAR% already expanded, and SetEnvironmentVariable writes it back as REG_SZ. So one
# install used to freeze a stock REG_EXPAND_SZ Path (%USERPROFILE%\AppData\Local\Microsoft\
# WindowsApps;) into literal paths and change its type, and an entry an admin wrote as
# %JAVA_HOME%\bin stopped following JAVA_HOME. This reads the raw text with
# DoNotExpandEnvironmentNames, appends one entry, and writes it back with the kind it had,
# so every byte we did not add is left as it was. A value that ended with ';' keeps its
# trailing ';' after our entry, which is what lets uninstall.ps1 restore it exactly.
# Returns 'added', 'present', 'foreign' (the value is not text, so we leave it alone) or
# 'unsupported' (not Windows). $SubKey is under HKCU; the tests point it at a scratch key.
# -Machine writes the machine Path under HKLM instead, the same way: an elevated install puts
# %ProgramFiles%\Whisper there, ahead of every user Path, and leaves the user Path of whoever
# runs it (SYSTEM, under an RMM) alone.
function Add-WhisperUserPath {
    param([string]$Dir, [string]$SubKey, [switch]$Machine)
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { return 'unsupported' }
    if (-not $SubKey) { $SubKey = if ($Machine) { 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment' } else { 'Environment' } }
    $hive = if ($Machine) { [Microsoft.Win32.Registry]::LocalMachine } else { [Microsoft.Win32.Registry]::CurrentUser }
    $key = $hive.CreateSubKey($SubKey)
    try {
        $kind = [Microsoft.Win32.RegistryValueKind]::ExpandString
        $raw  = ''
        if ($key.GetValueNames() -contains 'Path') {
            $kind = $key.GetValueKind('Path')
            if ($kind -ne [Microsoft.Win32.RegistryValueKind]::String -and $kind -ne [Microsoft.Win32.RegistryValueKind]::ExpandString) { return 'foreign' }
            $raw = [string]$key.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        }
        $want = $Dir.TrimEnd('\')
        foreach ($p in ($raw -split ';')) {
            if ($p -eq '') { continue }
            # Liberal in what we accept: %LOCALAPPDATA%\Whisper\bin is the same entry.
            if ($p.TrimEnd('\') -ieq $want -or [Environment]::ExpandEnvironmentVariables($p).TrimEnd('\') -ieq $want) { return 'present' }
        }
        $new = if ($raw -eq '') { $Dir } elseif ($raw.EndsWith(';')) { "$raw$Dir;" } else { "$raw;$Dir" }
        $key.SetValue('Path', $new, $kind)
        return 'added'
    } finally {
        $key.Close()
    }
}

# Get-WhisperUserCopy: the per-user whisper an elevated install would leave behind: the binary in
# $Dir (%LOCALAPPDATA%\Whisper\bin) when it is there, else $Dir itself when the user Path still
# names it, else $null. It only looks; nothing in the profile is touched.
function Get-WhisperUserCopy {
    param([string]$Dir, [string]$SubKey = 'Environment')
    if (-not $Dir) { return $null }
    $exe = Join-Path $Dir 'whisper.exe'
    if (Test-Path -LiteralPath $exe -PathType Leaf) { return $exe }
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { return $null }
    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($SubKey)
    if (-not $key) { return $null }
    try {
        if (-not ($key.GetValueNames() -contains 'Path')) { return $null }
        $raw = [string]$key.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        $want = $Dir.TrimEnd('\')
        foreach ($p in ($raw -split ';')) {
            if ($p -ne '' -and ($p.TrimEnd('\') -ieq $want -or [Environment]::ExpandEnvironmentVariables($p).TrimEnd('\') -ieq $want)) { return $Dir }
        }
        return $null
    } finally { $key.Close() }
}

# Write-WhisperUserCopyNote: say that an older per-user whisper is still there, and how to remove
# it. Both lines are fixed text: the shell that runs the command looks the directory up itself.
function Write-WhisperUserCopyNote {
    $dir = if ($env:LOCALAPPDATA) { Join-Path $env:LOCALAPPDATA 'Whisper\bin' } else { $null }
    if (-not $(try { Get-WhisperUserCopy -Dir $dir } catch { $null })) { return }
    Say 'an older per-user whisper is still in %LOCALAPPDATA%\Whisper\bin (the machine copy now comes first on PATH). To remove it, close this administrator window, open a normal PowerShell and run there:'
    Say '  Remove-Item -Recurse -LiteralPath "$env:LOCALAPPDATA\Whisper\bin"'
}

# Test-WhisperKeyForm: can $Key be an API key? It is the form our servers accept, no narrower: 20 to
# 256 characters, no space or control character. Not every key begins with whisper_live_, so a
# prefix is not asked for. NAME=value, a URL and an MCP token are never keys (the = that ends some
# encodings is fine).
function Test-WhisperKeyForm([string]$Key) {
    if ($Key.Length -lt 20 -or $Key.Length -gt 256) { return $false }
    if ($Key -match '[\s\p{Cc}]' -or $Key -match '=[^=]' -or $Key -match '://' -or $Key -match '^wmcp') { return $false }
    return $true
}

# Save-WhisperKeyFile: write $Key to $KeyFile. A different key that is saved there is first kept in
# key.replaced beside it, and the line says where. There is one such copy, the last key that was
# replaced. Returns $null, or why the key was not saved; the file is
# then as it was.
function Save-WhisperKeyFile([string]$KeyFile, [string]$Key) {
    try {
        $null = New-Item -ItemType Directory -Force -Path (Split-Path -Parent $KeyFile) -ErrorAction Stop
        if (Test-Path -LiteralPath $KeyFile) {
            $old = ([IO.File]::ReadAllText($KeyFile)).Trim()
            # An enrolled host's own agent key has its place in agent-key already. Only an elevated run
            # can read that file; any other run takes it as not known, and keeps the copy.
            $agentFile = Join-Path (Split-Path -Parent $KeyFile) 'agent-key'
            $agentKey = ''
            try { if (Test-Path -LiteralPath $agentFile) { $agentKey = ([IO.File]::ReadAllText($agentFile) -split '\s+')[1] } } catch { $agentKey = '' }
            if ($old -cne $Key -and $old -cne $agentKey -and (Test-WhisperKeyForm $old)) {
                $kept = "$KeyFile.replaced"
                [IO.File]::Copy($KeyFile, $kept, $true)
                Say "another API key was saved here: it is kept in $kept"
            }
        }
        # -NoNewline semantics: the saved key is byte-for-byte what the binary expects.
        [IO.File]::WriteAllText($KeyFile, $Key)
        return $null
    } catch {
        return [string]$_.Exception.Message
    }
}

# Save-WhisperKey: hand $Key to `whisper login -`, which reads the key from stdin, so it never
# sits on a command line, where process-creation auditing (event 4688), Sysmon and EDR tools
# record it. Returns $null when the CLI saved it, otherwise the CLI's own last line, so the one
# line we print says why.
function Save-WhisperKey([string]$Exe, [string]$Key) {
    $ErrorActionPreference = 'Continue'
    try {
        $out = @($Key | & $Exe login - 2>&1 | ForEach-Object { ([string]$_).Trim() } | Where-Object { $_ })
        if ($LASTEXITCODE -eq 0) {
            foreach ($l in $out) { if ($l -match 'it is kept in ') { Say ($l -replace '^whisper:\s*', '') } }
            return $null
        }
        $line = if ($out.Count) { [string]$out[$out.Count - 1] } else { "whisper login exited $LASTEXITCODE" }
        return ($line -replace '^whisper:\s*', '')
    } catch {
        return [string]$_.Exception.Message
    }
}

# Invoke-WhisperCli: run the CLI, keep what it printed, and judge it by its exit code alone.
# Windows PowerShell 5.1 turns every line a native command writes to a redirected stderr into an
# error record, and under 'Stop' the first one ends the call. The CLI writes its progress to
# stderr, so a bind that worked looked like one that failed. 'Continue' holds inside this function
# only. Returns .Code (-1 when the binary could not be started) and .Lines, trimmed.
function Invoke-WhisperCli([string]$Exe, [string[]]$CliArgs) {
    $ErrorActionPreference = 'Continue'
    $PSNativeCommandUseErrorActionPreference = $false
    try {
        $out = @(& $Exe @CliArgs 2>&1 | ForEach-Object { ([string]$_).Trim() } | Where-Object { $_ })
        return [pscustomobject]@{ Code = $LASTEXITCODE; Lines = $out }
    } catch {
        return [pscustomobject]@{ Code = -1; Lines = @([string]$_.Exception.Message) }
    }
}

# Get-WhisperReason: the last line a failed run printed, as the reason to repeat.
function Get-WhisperReason($Run) {
    if ($Run.Lines.Count) { return ([string]$Run.Lines[$Run.Lines.Count - 1] -replace '^whisper:\s*', '') }
    return "exit code $($Run.Code)"
}

# Get-WhisperKeySource: which API key `whisper enroll` will bind with, in the CLI's own order, or
# $null when there is none. It names the place and never the key. With WHISPER_NO_KEY_FILE set the
# CLI does not open the key file, so the file does not count here either.
function Get-WhisperKeySource([string]$KeyFile) {
    foreach ($n in @('WHISPER_API_KEY', 'WHISPER_KEY')) {
        if (-not [string]::IsNullOrWhiteSpace([Environment]::GetEnvironmentVariable($n, 'Process'))) { return "the API key in $n" }
    }
    $off = ([string][Environment]::GetEnvironmentVariable('WHISPER_NO_KEY_FILE', 'Process')).Trim()
    if ($off -and $off -notin @('0', 'false', 'no', 'off')) { return $null }
    if ($KeyFile -and (Test-Path -LiteralPath $KeyFile -PathType Leaf)) { return "the API key saved in $KeyFile" }
    return $null
}

# Connect-WhisperHost: bind this host to its /128 with `whisper enroll`, saying first which key it
# binds with and then how it went. Returns $true when the host is bound. With no key a host that is
# already bound stays bound (enroll calls nothing then); any other is refused, and the line says
# where a key can come from. A failed bind never fails the install.
function Connect-WhisperHost([string]$Exe, [string]$KeyFile) {
    $source = Get-WhisperKeySource $KeyFile
    if ($source) { Say "binding this host with $source" }
    $run = Invoke-WhisperCli $Exe @('enroll')
    if ($run.Code -eq 0) {
        $line = @($run.Lines | Where-Object { $_ -match '^whisper: (already )?bound ' })
        if ($line.Count) { Say ($line[0] -replace '^whisper:\s*', '') } else { Say 'this host is bound' }
        return $true
    }
    if (-not $source) {
        Say "this host is not bound: there is no API key to bind it with. Set WHISPER_KEY, or run: whisper login. Then run: whisper enroll"
        return $false
    }
    Say "couldn't bind this host with $source ($(Get-WhisperReason $run)) - whisper is installed; bind later with: whisper enroll"
    return $false
}

# Test-WhisperPlainBase: is this download base made only of characters a plain URL uses? Only such a
# base may stand inside a printed command. PowerShell ends a quoted string at the curly quotes
# U+2018 to U+201B as well as at ', so this lists what may pass, not what must be escaped.
function Test-WhisperPlainBase([string]$Base) {
    return $Base -cmatch '\A[A-Za-z0-9._~:/%\[\]-]+\z'
}

# Install-WhisperSensor: bind this host, then install and start the sensor service. $KeyWhy says what
# was wrong with the key this run was given, '' for nothing: then neither is done, because the sensor
# would send what it sees to the account of a key that was saved before.
function Install-WhisperSensor([string]$Exe, [string]$KeyFile, [string]$KeyWhy) {
    if ($KeyWhy) {
        Say "nothing was bound and the sensor was not installed: the key this run was given $KeyWhy, and one saved before may be another account's. Run the installer again with the key"
        return
    }
    # Bind this host first, as install.sh does: enroll keeps the agent's own key, and the
    # sensor install below gives the service that key and removes the account key.
    $null = Connect-WhisperHost -Exe $Exe -KeyFile $KeyFile
    $run = Invoke-WhisperCli $Exe @('service', 'install', '--now', '--sensor')
    if ($run.Code -eq 0) {
        Say 'sensor service installed + running (whisper-sensor)'
    } else {
        Say "couldn't enable the sensor service ($(Get-WhisperReason $run)) - whisper is installed; from an elevated PowerShell run: whisper service install --now --sensor"
    }
}

# Start-StoppedSensor: a sensor that was running before the upgrade runs after it, with the key it had.
# $KeyWhy says what was wrong with the key this run was given, '' for nothing. $KeyKept says that key was
# refused before anything was written, so the sensor's own key is the one it had: it runs again, and the line
# says so. With a key that could not be saved nobody knows that, so the sensor stays stopped.
function Start-StoppedSensor([bool]$Stopped, [string]$KeyWhy, [bool]$KeyKept) {
    if (-not $Stopped) { return }
    if ($KeyWhy -and -not $KeyKept) {
        Say "the sensor that was running here was stopped for the upgrade and stays stopped, because the key this run was given $KeyWhy. To start it with the key it had, run: Start-Service whisper-sensor"
        return
    }
    try {
        Start-Service 'whisper-sensor' -ErrorAction Stop
        if ($KeyWhy) {
            Say "the sensor that was running here runs again (whisper-sensor), with the key it had: the key this run was given $KeyWhy and changed nothing"
        } else {
            Say 'the sensor that was running here runs again (whisper-sensor)'
        }
    } catch {
        Say "the sensor that was running here could not be started again ($([string]$_.Exception.Message)) - run: Start-Service whisper-sensor"
    }
}

# Get-WhisperElevatedLine: the one command that finishes a sensor install from an elevated
# PowerShell: it puts whisper where only administrators can change it, binds the host and starts the
# service. A key that is saved for this account is found again by the elevated run; without one
# ($NeedKey) the line asks for it, unseen, so that no key is on the screen or kept in a history.
# $Base is the base someone chose with $WhisperCliBase, '' for none. A base from the environment is never passed on:
# an elevated run ignores that variable, and a line it is told to paste must not bring it back.
# A base with a character a URL does not need is left out (Test-WhisperPlainBase).
function Get-WhisperElevatedLine([string]$Base, [bool]$NeedKey) {
    $line = "`$env:WHISPER_SENSOR='1'; "
    if ($NeedKey) { $line += "`$env:WHISPER_KEY=(New-Object Net.NetworkCredential('',(Read-Host 'Whisper API key' -AsSecureString))).Password; " }
    if (Test-WhisperPlainBase $Base) { $line += "`$WhisperCliBase='$Base'; " }
    return $line + 'irm https://get.whisper.online/install.ps1 | iex'
}

# >>> protected-dir
# AN ELEVATED SESSION NEVER FOLLOWS A PATH ANOTHER ACCOUNT CONTROLS. Elevated, this script can
# write where its user cannot, but the same user's unelevated processes still own its profile
# (%LOCALAPPDATA%, %USERPROFILE%), and any user can create a directory under %ProgramData% first
# and own it. An elevated write, delete or exec does not pass through a junction or symlink on
# such a path. So an elevated run only writes, deletes and runs in
# directories owned by SYSTEM, Administrators or TrustedInstaller, with no reparse point on the
# way, and makes its own with a protected DACL. Anything else it leaves alone and says so.
#
# The owner rule is strict: SYSTEM, Administrators or TrustedInstaller, never the running
# account, because on a UAC client the same user SID also runs unelevated, and an owner can
# always rewrite a DACL. What an elevated run makes is therefore owned by Administrators
# outright (Set-WhisperOwnerAdmins), whatever owner the token would have given it.
#
# A file owned by the running account (which an earlier run or the CLI may have made) is
# re-owned to Administrators and kept, not set aside, but only inside a directory that was
# ALREADY locked when this run found it: owned by SYSTEM, Administrators or TrustedInstaller,
# with a DACL that lets nobody else create, change or delete anything in it (Test-WhisperDirLocked,
# the same "already locked" test the CLI's own guard uses). Nobody but an administrator could
# have put a file there, so its owner is an artefact of the token. A link, or a file
# with a second name, is never adopted. A directory that was open to others until this run, or
# is owned by any other account (the running one included), proves nothing about what is inside
# it: such a directory is set aside and made again, and in a directory that was open, an entry
# owned outside the three trusted accounts is set aside too, the running account's included.

function Test-WhisperElevated {
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { return $false }
    $p = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    return $p.IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)
}

# Test-WhisperTrustedSid: SYSTEM, Administrators or TrustedInstaller, the accounts an elevated
# writer may share a directory with.
function Test-WhisperTrustedSid([Security.Principal.SecurityIdentifier]$Sid) {
    if (-not $Sid) { return $false }
    return ($Sid.IsWellKnown([Security.Principal.WellKnownSidType]::LocalSystemSid) -or
            $Sid.IsWellKnown([Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid) -or
            $Sid.Value -eq 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
}

# Test-WhisperEntry: is there an entry at $Path at all? Unlike Test-Path, true for a link whose
# target is gone, which is still a name somebody put there.
function Test-WhisperEntry([string]$Path) {
    try { $null = [IO.File]::GetAttributes($Path); return $true } catch { return $false }
}

# Use-WhisperAclApi: on pwsh 7 the ACL calls below live in an assembly that is not always loaded
# yet; on Windows PowerShell 5.1 they are methods of the .NET Framework types and this is a no-op.
function Use-WhisperAclApi {
    if (-not ('System.IO.FileSystemAclExtensions' -as [type])) {
        try { Add-Type -AssemblyName System.IO.FileSystem.AccessControl -ErrorAction Stop } catch { }
    }
}

# Set-WhisperDirDacl: give an existing directory the protected DACL, and nothing else (owner and
# group are left as they are). Windows PowerShell 5.1 and pwsh 7 reach the same call by
# different names.
function Set-WhisperDirDacl([string]$Path, [string]$Sddl) {
    Use-WhisperAclApi
    $di = New-Object IO.DirectoryInfo $Path
    $sec = Get-Acl -LiteralPath $Path
    $sec.SetSecurityDescriptorSddlForm($Sddl, [Security.AccessControl.AccessControlSections]::Access)
    if ('System.IO.FileSystemAclExtensions' -as [type]) { [System.IO.FileSystemAclExtensions]::SetAccessControl($di, $sec) } else { $di.SetAccessControl($sec) }
}

# Get-WhisperEntryVerdict: $null when the entry at $Path is a real file or directory a trusted
# account owns, otherwise why not. A reparse point (symlink, junction, mount point) is judged
# by its attributes alone and never opened through.
function Get-WhisperEntryVerdict([string]$Path) {
    $attr = [IO.File]::GetAttributes($Path)
    if ($attr -band [IO.FileAttributes]::ReparsePoint) { return 'is a symlink or junction' }
    $owner = (Get-Acl -LiteralPath $Path).GetOwner([Security.Principal.SecurityIdentifier])
    if (-not (Test-WhisperTrustedSid $owner)) {
        $name = try { $owner.Translate([Security.Principal.NTAccount]).Value } catch { [string]$owner }
        return "is owned by $name, not by SYSTEM or Administrators"
    }
    return $null
}

# Set-WhisperOwnerAdmins: make Administrators the owner of the file or directory at $Path, and
# change nothing else. A fresh security object carries only the owner, so only the owner is
# written. An elevated token holds Administrators as a group it may assign as owner.
function Set-WhisperOwnerAdmins([string]$Path) {
    Use-WhisperAclApi
    $ba = New-Object Security.Principal.SecurityIdentifier([Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid, $null)
    if ([IO.File]::GetAttributes($Path) -band [IO.FileAttributes]::Directory) {
        $info = New-Object IO.DirectoryInfo $Path; $sec = New-Object Security.AccessControl.DirectorySecurity
    } else {
        $info = New-Object IO.FileInfo $Path; $sec = New-Object Security.AccessControl.FileSecurity
    }
    $sec.SetOwner($ba)
    if ('System.IO.FileSystemAclExtensions' -as [type]) { [System.IO.FileSystemAclExtensions]::SetAccessControl($info, $sec) } else { $info.SetAccessControl($sec) }
}

# Test-WhisperDirLocked: $null when the directory at $Path is a real directory a trusted account
# owns and nobody else may create, change or delete anything in, otherwise why not. Only ACEs
# that apply to the directory itself count; an inherit-only one (CREATOR OWNER, say) grants
# nothing here.
function Test-WhisperDirLocked([string]$Path) {
    $why = Get-WhisperEntryVerdict $Path
    if ($why) { return $why }
    $acl = Get-Acl -LiteralPath $Path
    # write data or add a file, append or add a subdirectory, delete a child, delete, change the
    # DACL, take ownership, generic all, generic write
    $writeMask = 0x500d0046
    foreach ($r in @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))) {
        if ($r.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow) { continue }
        if ($r.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) { continue }
        if (-not ([int]$r.FileSystemRights -band $writeMask)) { continue }
        if (Test-WhisperTrustedSid $r.IdentityReference) { continue }
        $name = try { $r.IdentityReference.Translate([Security.Principal.NTAccount]).Value } catch { [string]$r.IdentityReference }
        return "lets $name change what it holds"
    }
    return $null
}

# Get-WhisperLinkCount: how many names the file at $Path has. A second name could sit in a
# directory another account controls, so such a file is never adopted.
function Get-WhisperLinkCount([string]$Path) {
    if (-not ('WhisperNative.FileInfo' -as [type])) {
        Add-Type -Namespace WhisperNative -Name FileInfo -MemberDefinition @'
// A FILETIME is two DWORDs, so Pack = 4: with 8-byte packing every field after Attributes moves
// 4 bytes and Links reads the file index instead.
[System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential, Pack = 4)]
public struct BY_HANDLE_FILE_INFORMATION {
    public uint Attributes; public long Created; public long Accessed; public long Written;
    public uint Volume; public uint SizeHigh; public uint SizeLow; public uint Links; public uint IndexHigh; public uint IndexLow;
}
[System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
public static extern bool GetFileInformationByHandle(Microsoft.Win32.SafeHandles.SafeFileHandle h, out BY_HANDLE_FILE_INFORMATION info);
'@
    }
    $fs = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete)
    try {
        $info = New-Object WhisperNative.FileInfo+BY_HANDLE_FILE_INFORMATION
        if (-not [WhisperNative.FileInfo]::GetFileInformationByHandle($fs.SafeFileHandle, [ref]$info)) { return 0 }
        return [int]$info.Links
    } finally { $fs.Dispose() }
}

# Resolve-WhisperOwnEntry: Get-WhisperEntryVerdict for an entry of one of whisper's own
# directories. When that directory was already locked ($DirLocked) and the entry is a real
# directory, or a file with one name, owned by the running account, it is re-owned to
# Administrators and kept (see the owner rule above). In a directory that was open, a file with a
# second name is set aside even when a trusted account owns it: the other name can sit where
# another account may change it. Everything else is judged as before.
function Resolve-WhisperOwnEntry([string]$Path, [bool]$DirLocked) {
    $why = Get-WhisperEntryVerdict $Path
    if (-not $why -and -not $DirLocked) {
        # The entry can vanish between the listing and here; then there is nothing to judge.
        # Any other failure to read it (access denied, say) is a reason to set it aside.
        try { $attr = [IO.File]::GetAttributes($Path) }
        catch [IO.FileNotFoundException], [IO.DirectoryNotFoundException] { return $null }
        catch { return 'could not be inspected' }
        if (-not ($attr -band [IO.FileAttributes]::Directory)) {
            $links = try { Get-WhisperLinkCount $Path } catch { 0 }
            if ($links -lt 1) { return 'could not read its name count' }
            if ($links -ne 1) { return "has $links names" }
        }
        return $null
    }
    if (-not $why -or -not $DirLocked) { return $why }
    $attr = [IO.File]::GetAttributes($Path)
    if ($attr -band [IO.FileAttributes]::ReparsePoint) { return $why }
    $owner = (Get-Acl -LiteralPath $Path).GetOwner([Security.Principal.SecurityIdentifier])
    if ($owner -ne [Security.Principal.WindowsIdentity]::GetCurrent().User) { return $why }
    if (-not ($attr -band [IO.FileAttributes]::Directory)) {
        $links = try { Get-WhisperLinkCount $Path } catch { 0 }
        if ($links -ne 1) { return "$why, and has $links names" }
    }
    Set-WhisperOwnerAdmins $Path
    return (Get-WhisperEntryVerdict $Path)
}

# Test-WhisperMachineOwnedPath: is every existing directory from the volume root down to $Path
# a real directory owned by a trusted account? The test an elevated run applies before it
# touches a path it did not create, such as a profile directory.
function Test-WhisperMachineOwnedPath([string]$Path) {
    $full = [IO.Path]::GetFullPath($Path)
    $cur = [IO.Path]::GetPathRoot($full)
    foreach ($c in ($full.Substring($cur.Length) -split '\\' | Where-Object { $_ -ne '' })) {
        $cur = Join-Path $cur $c
        if (-not (Test-WhisperEntry $cur)) { return $true }
        if (Get-WhisperEntryVerdict $cur) { return $false }
    }
    return $true
}

# Move-WhisperAside: rename an entry we cannot trust out of the way, in its own directory. A
# rename moves the entry itself, link or not, never what a link points at.
function Move-WhisperAside([string]$Path, [string]$Why) {
    $aside = "$Path.untrusted-" + [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffffff')
    if ([IO.File]::GetAttributes($Path) -band [IO.FileAttributes]::Directory) { [IO.Directory]::Move($Path, $aside) } else { [IO.File]::Move($Path, $aside) }
    [Console]::Error.WriteLine("whisper: $Path $Why; moved it to $aside")
}

# New-WhisperMachineDir: make $Path, below the directory $Root that is ours, safe for an
# elevated run to write in and run from. Above $Root nothing is moved: a reparse point or an
# untrusted owner there is refused. From $Root down, a directory another account made, or a
# link at its name, is set aside and made again; a missing one is created with the protected
# DACL already in place (SYSTEM and Administrators full control, Users read and execute, the
# same one the CLI gives its own machine directories); an existing trusted one gets that DACL,
# and anything an untrusted account left in it is set aside, except what the owner rule above
# re-owns and keeps.
function New-WhisperMachineDir([string]$Path, [string]$Root) {
    Use-WhisperAclApi
    # The CLI's machine DACL, OWNER RIGHTS included: READ_CONTROL only, so whoever owns an entry
    # gains no implicit right to rewrite its DACL.
    $sddl = 'D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)(A;OICI;RC;;;OW)'
    $full = [IO.Path]::GetFullPath($Path).TrimEnd('\')
    $rootFull = [IO.Path]::GetFullPath($Root).TrimEnd('\')
    if ($full -ine $rootFull -and -not $full.StartsWith("$rootFull\", [StringComparison]::OrdinalIgnoreCase)) {
        throw "$Path is not under $Root"
    }
    for ($attempt = 0; $attempt -lt 3; $attempt++) {
        $redo = $false
        $cur = [IO.Path]::GetPathRoot($full)
        foreach ($c in ($full.Substring($cur.Length) -split '\\' | Where-Object { $_ -ne '' })) {
            $cur = Join-Path $cur $c
            $ours = ($cur -ieq $rootFull) -or $cur.StartsWith("$rootFull\", [StringComparison]::OrdinalIgnoreCase)
            if (Test-WhisperEntry $cur) {
                $why = Get-WhisperEntryVerdict $cur
                if ($why -and -not $ours) { throw "refusing to write under $cur as an administrator: it $why" }
                if ($why) { Move-WhisperAside $cur $why; $redo = $true; break }
                if ($ours) {
                    # Judged before the DACL below closes it: was it locked when we found it?
                    $locked = -not (Test-WhisperDirLocked $cur)
                    if (-not $locked) { Set-WhisperOwnerAdmins $cur }
                    Set-WhisperDirDacl $cur $sddl
                    foreach ($e in @(Get-ChildItem -LiteralPath $cur -Force -ErrorAction SilentlyContinue)) {
                        if ($e.Name -like '*.untrusted-*') { continue }
                        $ewhy = Resolve-WhisperOwnEntry $e.FullName $locked
                        if ($ewhy) { Move-WhisperAside $e.FullName $ewhy }
                    }
                }
                continue
            }
            if (-not $ours) { throw "$cur does not exist" }
            # Owned by Administrators from the first instant where the token allows it (an elevated
            # token does), so it never depends on what the account's default owner happens to be.
            $made = $false
            foreach ($form in @("O:BA$sddl", $sddl)) {
                $sec = New-Object Security.AccessControl.DirectorySecurity
                $sec.SetSecurityDescriptorSddlForm($form)
                try {
                    if ('System.IO.FileSystemAclExtensions' -as [type]) {
                        [void][System.IO.FileSystemAclExtensions]::Create((New-Object IO.DirectoryInfo $cur), $sec)
                    } else {
                        [void][IO.Directory]::CreateDirectory($cur, $sec)
                    }
                    $made = $true; break
                } catch { if (Test-WhisperEntry $cur) { $made = $true; break } }
            }
            if (-not $made) { throw "couldn't create $cur" }
            # CreateDirectory succeeds on a directory that already exists, so whoever won the race
            # to make it is checked like any other.
            $why = Get-WhisperEntryVerdict $cur
            if ($why) { Move-WhisperAside $cur $why; $redo = $true; break }
        }
        if (-not $redo) { return }
    }
    throw "refusing to write under $Path as an administrator: another account keeps making its directories"
}
# <<< protected-dir

try {
    Say 'installing…'

    # Elevated, the process environment comes from the user's own registry hive, so the three
    # overrides that pick the download and the signing key are not read from it: they are cleared
    # for the defaults below, put back straight after, and one line says they were ignored.
    $elevated = Test-WhisperElevated
    $heldEnv = @{}
    if ($elevated) {
        foreach ($n in @('WHISPER_CLI_BASE', 'WHISPER_PGP_FPR', 'WHISPER_INSTALL_UNSAFE_KEY')) {
            $v = [Environment]::GetEnvironmentVariable($n, 'Process')
            if ($v) { $heldEnv[$n] = $v; [Environment]::SetEnvironmentVariable($n, $null, 'Process') }
        }
        if ($heldEnv.Count) { Say "ignoring $(@($heldEnv.Keys | Sort-Object) -join ', '): an elevated run does not take these from the environment" }
    }

    # --- defaults (overridable via $WhisperCliBase or env; zero-config by default) --
    # DEFAULT = our own /dl. GitHub "latest" only moves when a person pushes a
    # tag, so it sat at v0.210.1 for eight days while /dl served 0.211.0. /dl comes out
    # of the same build as the service we run, so it cannot drift. Both layouts accepted below.
    # $WhisperCliBase comes first: whoever runs this script set it for this run. Get-Variable, so
    # a caller under Set-StrictMode, where an unset variable is an error, is not refused.
    $chosenBase = Get-Variable -Name WhisperCliBase -ValueOnly -ErrorAction SilentlyContinue
    $cliBase = if ($chosenBase) { [string]$chosenBase } elseif ($env:WHISPER_CLI_BASE) { $env:WHISPER_CLI_BASE } else { 'https://get.whisper.online/dl' }
    # Normalise the base exactly as install.sh does (Postel: liberal in what we accept).
    # Someone who exports WHISPER_CLI_BASE reaches for the HOST they know
    # (https://cli.whisper.online), not that host plus the /dl path segment.
    #
    # It is not a cosmetic nicety. Without /dl the request lands on the site catch-all,
    # which answers 200 with the install SCRIPT, so we would save a shell script as
    # whisper.exe, fetch the same script again as its .sha256, and fail with "checksum
    # mismatch" - a confusing error for what is really a wrong URL. The sha256 gate
    # catches it either way; a clear URL beats a caught mistake.
    $cliBase = $cliBase.TrimEnd('/')
    if ($cliBase -notmatch 'github\.com|releases/(download|latest)' -and $cliBase -notmatch '/dl$') {
        $cliBase = "$cliBase/dl"
    }
    # The AS219419 release-signing key fingerprint + where its public key is published.
    $pgpFpr    = if ($env:WHISPER_PGP_FPR) { $env:WHISPER_PGP_FPR } else { 'EFF1663D992539682106A5EAD0F70908CF3B7929' }
    $pgpKeyUrl = if ($env:WHISPER_PGP_KEY_URL) { $env:WHISPER_PGP_KEY_URL } else { 'https://as219419.net/whisper-release.asc' }
    # The gateway's copy of the same key, used only if as219419.net is unreachable, and only after
    # its fingerprint is checked against the pin (see the PGP layer above).
    $pgpKeyFallback = if ($env:WHISPER_PGP_KEY_FALLBACK) { $env:WHISPER_PGP_KEY_FALLBACK } else { 'https://cli.whisper.online/dl/whisper-pgp.asc' }
    # Replacing the pin turns it into a suggestion, so WHISPER_PGP_FPR is refused unless
    # WHISPER_INSTALL_UNSAFE_KEY=1 is set as well, and then every run says the key is not ours.
    if ($env:WHISPER_PGP_FPR) {
        if ($env:WHISPER_INSTALL_UNSAFE_KEY -ne '1') {
            throw "WHISPER_PGP_FPR would replace the pinned release key, so it is refused: unset it, or also set WHISPER_INSTALL_UNSAFE_KEY=1 to install against a key that is not Whisper's."
        }
        Say "WARNING: running with an UNPINNED release key ($pgpFpr, from WHISPER_PGP_FPR): a passing signature check proves only that this key signed the download, not that Whisper did."
    }
    foreach ($n in $heldEnv.Keys) { [Environment]::SetEnvironmentVariable($n, $heldEnv[$n], 'Process') }
    # Where the binary lands. Unelevated: %LOCALAPPDATA%\Whisper\bin, the user's own, no admin.
    # Elevated (an RMM, or WHISPER_SENSOR=1, which needs it): %ProgramFiles%\Whisper, the same
    # place the sensor installer uses. An elevated run goes on to RUN the binary, and the
    # sensor service it installs runs it as LocalSystem for good, so it must sit where only
    # administrators can change it, not in %LOCALAPPDATA%, which the user's unelevated processes
    # own (see "protected-dir").
    # %ProgramFiles% is read from the system, never from the environment.
    if ($elevated) {
        $destDir = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Whisper'
        New-WhisperMachineDir -Path $destDir -Root $destDir
    } else {
        $destDir = Join-Path $env:LOCALAPPDATA 'Whisper\bin'
    }
    $dest    = Join-Path $destDir 'whisper.exe'

    # --- arch detect (mirrors platforms.txt: windows-amd64 / windows-arm64) ------
    $arch = switch ($env:PROCESSOR_ARCHITECTURE) {
        'AMD64' { 'amd64' }
        'ARM64' { 'arm64' }
        'x86'   { throw '64-bit Windows is required - this looks like 32-bit Windows.' }
        default { throw "no Whisper binary for your CPU ($($env:PROCESSOR_ARCHITECTURE)) yet - tell us: hello@whisper.security" }
    }

    # --- download + verify + atomic install --------------------------------------
    # TWO layouts exist and we accept either (see the note on $cliBase above):
    #   our /dl        <base>/windows-<arch>/whisper.exe
    #   a GH release   <base>/whisper-windows-<arch>.exe
    # Both put .sha256 and .asc beside the binary, so the fetches below are unchanged.
    $url = if ($cliBase -match 'github\.com|releases/(download|latest)') {
        "$cliBase/whisper-windows-$arch.exe"
    } else {
        "$cliBase/windows-$arch/whisper.exe"
    }
    if (-not $elevated) { New-Item -ItemType Directory -Force -Path $destDir | Out-Null }
    $tmp = Join-Path $destDir ("whisper.exe.tmp." + [System.Guid]::NewGuid().ToString('N'))
    try {
        Invoke-WebRequest -Uri $url -OutFile $tmp -UseBasicParsing
    } catch {
        throw "couldn't download the whisper binary - check your internet and try again."
    }
    # Fetch the checksum and verify BEFORE we trust it (conservative in what we run).
    $sumTmp = "$tmp.sha256"
    try {
        Invoke-WebRequest -Uri "$url.sha256" -OutFile $sumTmp -UseBasicParsing
    } catch {
        Remove-Item -Force $tmp, $sumTmp -ErrorAction SilentlyContinue
        throw "couldn't fetch the checksum to verify the download safely - try again."
    }
    $want = ((Get-Content -Raw $sumTmp).Trim() -split '\s+')[0].ToLower()
    $got  = (Get-FileHash -Algorithm SHA256 -Path $tmp).Hash.ToLower()
    Remove-Item -Force $sumTmp -ErrorAction SilentlyContinue
    if ($want -ne $got) {
        Remove-Item -Force $tmp -ErrorAction SilentlyContinue
        throw "the download didn't verify (checksum mismatch) - refusing to install. Try again."
    }

    # --- the PGP layer (see "the PGP layer" at the top): sha256 above is the HARD gate;
    # this checks the detached signature against the pinned key when it can, says so in one
    # line when it cannot, and refuses when a signature it could check is not the good one.
    $gpgHomeRoot = if ($elevated) { $destDir } else { $null }
    Invoke-WhisperPgpCheck -File $tmp -Url $url -Fpr $pgpFpr -KeyUrl $pgpKeyUrl -KeyFallback $pgpKeyFallback -Elevated:$elevated -HomeRoot $gpgHomeRoot

    # An upgrade over a running sensor: the service holds whisper.exe open, so it is stopped
    # first (the `service install --now` below starts it again, or else Start-StoppedSensor does).
    $sensorStopped = $false
    if ($elevated -and (Test-Path -LiteralPath $dest)) {
        $svc = Get-Service 'whisper-sensor' -ErrorAction SilentlyContinue
        if ($svc -and $svc.Status -ne 'Stopped') {
            $sensorStopped = $true
            Stop-Service 'whisper-sensor' -Force -ErrorAction SilentlyContinue
            for ($i = 0; $i -lt 20 -and (Get-Service 'whisper-sensor' -ErrorAction SilentlyContinue).Status -ne 'Stopped'; $i++) { Start-Sleep -Milliseconds 300 }
        }
    }
    # Atomic-ish replace: Move-Item -Force over the destination.
    Move-Item -Force -Path $tmp -Destination $dest
    # Owned by Administrators whatever owner the token would give a new file, so a later run
    # (and the CLI) finds a binary it can trust (see "protected-dir").
    if ($elevated) { Set-WhisperOwnerAdmins $dest }
    # Clear the Mark-of-the-Web so SmartScreen doesn't block first run.
    Unblock-File -Path $dest -ErrorAction SilentlyContinue

    # --- key handoff: a server-injected $env:WHISPER_KEY -> the key file the BINARY reads.
    # That file is $HOME\.config\whisper\key on EVERY platform: client.DefaultKeyFile() is
    # os.UserHomeDir() + .config/whisper/key with no Windows branch, and os.UserHomeDir() on
    # Windows is %USERPROFILE%.
    #
    # Elevated, the key is handed to the binary (`whisper login`) instead: the CLI writes it
    # through its own guarded path, which refuses a junction or link in the profile; this
    # script's plain write does not make that check.
    # The key goes in on stdin, never as an argument (Save-WhisperKey).
    $home_ = if ($env:USERPROFILE) { $env:USERPROFILE } else { $HOME }
    $keyDir = Join-Path (Join-Path $home_ '.config') 'whisper'
    $keyFile = Join-Path $keyDir 'key'
    #
    # A value that does not have the form of a key is refused with one line and taken out of this
    # run: a key saved before stays as it is, and nothing is bound, because the saved key may be
    # another account's.
    $newKey = ([string]$env:WHISPER_KEY).Trim()
    $keyProblem = ''
    $keyRefused = $false
    if ($newKey -and -not (Test-WhisperKeyForm $newKey)) {
        $keyProblem = 'is not one'
        $keyRefused = $true
        $env:WHISPER_KEY = $null
        Say 'WHISPER_KEY is not an API key, so it is ignored and a key you saved before is not changed (a key has 20 to 256 characters and no spaces, and usually begins with whisper_live_)'
    } elseif ($newKey) {
        $keyWhy = if ($elevated) { Save-WhisperKey -Exe $dest -Key $newKey } else { Save-WhisperKeyFile -KeyFile $keyFile -Key $newKey }
        if ($keyWhy) { $keyProblem = 'could not be saved'; Say "couldn't save your key ($keyWhy) - run: whisper login" }
    }

    # --- THE PATH FIX (Windows): append %LOCALAPPDATA%\Whisper\bin to the USER Path
    # (no admin), idempotently + deduped; broadcast WM_SETTINGCHANGE so NEW processes
    # see it; set the CURRENT process Path so the immediate `whisper` below works.
    # The value keeps its registry kind and its unexpanded %VARS% (Add-WhisperUserPath).
    # Elevated, %ProgramFiles%\Whisper goes on the MACHINE Path instead. Windows puts the
    # machine Path before the user Path, so an older %LOCALAPPDATA%\Whisper\bin no longer wins,
    # and under SYSTEM (an RMM) nobody's user Path is edited at all.
    $pathScope = if ($elevated) { 'machine' } else { 'user' }
    $pathEdit = try { Add-WhisperUserPath -Dir $destDir -Machine:$elevated } catch { 'failed' }
    if ($pathEdit -eq 'foreign') {
        Say "the $pathScope PATH is not a text value, so it was left as it is - add $destDir to it by hand"
    } elseif ($pathEdit -eq 'failed') {
        Say "couldn't update the $pathScope PATH - add $destDir to it by hand, or run whisper by its full path"
    }
    if ($elevated) {
        Write-WhisperUserCopyNote
    }
    if ($pathEdit -eq 'added') {
        # Broadcast the environment change so already-open Explorer/new shells pick it up.
        try {
            if (-not ('Win32.NativeMethods' -as [type])) {
                Add-Type -Namespace Win32 -Name NativeMethods -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("user32.dll", SetLastError = true, CharSet = System.Runtime.InteropServices.CharSet.Auto)]
public static extern System.IntPtr SendMessageTimeout(System.IntPtr hWnd, uint Msg, System.UIntPtr wParam, string lParam, uint fuFlags, uint uTimeout, out System.UIntPtr lpdwResult);
'@
            }
            $HWND_BROADCAST = [System.IntPtr]0xffff
            $WM_SETTINGCHANGE = 0x1a
            $result = [System.UIntPtr]::Zero
            [void][Win32.NativeMethods]::SendMessageTimeout($HWND_BROADCAST, $WM_SETTINGCHANGE, [System.UIntPtr]::Zero, 'Environment', 2, 5000, [ref]$result)
        } catch {
            # Broadcasting is best-effort - new terminals will still pick up the User Path.
        }
    }
    # Make THIS process see it now so the `whisper` call below resolves.
    if (($env:Path -split ';') -notcontains $destDir) {
        if ($elevated) { $env:Path = "$destDir;$env:Path" } else { $env:Path = "$env:Path;$destDir" }
    }

    Say 'installed ✓  (run: whisper)'

    # --- optional host sensor, same opt-in as POSIX (WHISPER_SENSOR=1) ------------
    # Parity with install.sh, which has had this from the start: an RMM or an MDM that
    # sets one environment variable gets a managed endpoint with no second step and
    # no Terminal session. It runs the very SAME command a human would, through the
    # binary just installed, so the two routes cannot drift. Installing a Windows
    # service needs an elevated session. When the shell is not elevated nothing of it is
    # started, neither the bind nor the service, and the one command that does all of it
    # is printed instead.
    $wantSensor = $env:WHISPER_SENSOR -and $env:WHISPER_SENSOR -notin @('0', 'no', 'false', 'off')
    if ($wantSensor -and -not $elevated) {
        $savedKey = -not $keyProblem -and (Test-Path -LiteralPath $keyFile -PathType Leaf)
        Say 'the host sensor is not installed: a Windows service needs an administrator. To bind this host and start the sensor, run this one line in an elevated PowerShell (Run as administrator):'
        Say "  $(Get-WhisperElevatedLine -Base ([string]$chosenBase) -NeedKey (-not $savedKey))"
        if ($chosenBase -and -not (Test-WhisperPlainBase ([string]$chosenBase))) {
            Say 'That line downloads from the default base: the one in $WhisperCliBase has characters that do not belong in a URL, so it is not repeated here.'
        } elseif (-not $chosenBase -and $cliBase -ne 'https://get.whisper.online/dl') {
            Say 'That line downloads from the default base. This run used another one, from WHISPER_CLI_BASE, which an elevated run ignores; to use it there too, set $WhisperCliBase to it first.'
        }
    } elseif ($wantSensor) {
        Install-WhisperSensor -Exe $dest -KeyFile $keyFile -KeyWhy $keyProblem
    }
    if (-not $wantSensor -or $keyProblem) { Start-StoppedSensor -Stopped $sensorStopped -KeyWhy $keyProblem -KeyKept $keyRefused }

    Say 'on PATH for new terminals; running it now…'

    # --- hand off to the guided flow (by full path so it never depends on PATH) ---
    & $dest
}
catch {
    # ONE friendly sentence - never a PowerShell stack / ScriptStackTrace.
    Say ([string]$_.Exception.Message)
    exit 1
}
