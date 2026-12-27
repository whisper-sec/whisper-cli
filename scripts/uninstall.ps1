# -----------------------------------------------------------------------------
# uninstall.ps1 - the ONE Whisper uninstaller (Windows).
#
#   irm https://get.whisper.online/uninstall.ps1 | iex
#   irm https://get.whisper.online/uninstall | iex        # bare form works too (UA-detected)
#
# The exact mirror of install.ps1, in reverse, and the Windows twin of uninstall.sh.
# An MSP must be able to rip Whisper out of a fleet as cleanly as it went in, on
# every platform we install on - and Windows had no uninstaller at all for a while,
# so the only published way off a machine was to delete a folder by hand and leave
# the /128 routing.
#
# It does four things, in order:
#   1. stop any running whisper connect daemon (the detached __connect-daemon);
#   2. REVOKE the /128 identity this install bound (op:revoke via `whisper kill
#      --revoke`, falling back to an op:identity release), so the address, its PTR
#      and its egress tokens are torn down fleet-wide - verifiable with `dig -x`;
#      PLUS a best-effort release of any identity a human created here interactively
#      (`whisper create` pins the agent file but writes no bind marker);
#   3. remove %LOCALAPPDATA%\Whisper\bin from the USER Path (elevated, %ProgramFiles%\Whisper
#      from the machine Path too), idempotently, and broadcast WM_SETTINGCHANGE so open
#      shells see it;
#   4. remove whisper.exe and the CLI's config/state (key, agent, bind marker). Elevated, that
#      takes in what the services kept in LocalSystem's profile, once no Whisper service is left.
#
# Keep the identity registered and remove only the software:
#   $env:WHISPER_KEEP_IDENTITY='1'; irm https://get.whisper.online/uninstall.ps1 | iex
#
# Ethos = install.ps1's ethos: ALL status to stderr prefixed `whisper: `, idempotent
# (a re-run is a clean no-op), fail-soft (a step that cannot run warns and moves on -
# the uninstall never hard-fails), ONE friendly sentence on error, never a stack
# trace. Revocation runs FIRST, while the binary and the key still exist.
#
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 viaGraph B.V. (Whisper Security)
# -----------------------------------------------------------------------------
$ErrorActionPreference = 'Continue'

function Say($msg) { [Console]::Error.WriteLine("whisper: $msg") }

# --- the user Path, read and written as the registry holds it ----------------
# The inverse of install.ps1's Add-WhisperUserPath. [Environment]::GetEnvironmentVariable
# would hand back every %VAR% already expanded and SetEnvironmentVariable would write the
# result back as REG_SZ, so this reads the raw text with DoNotExpandEnvironmentNames,
# drops only the entries that are our bin directory (written literally or as %VARS%), and
# writes the rest back verbatim, empty segments and a trailing ';' included, with the kind
# the value had. Install then uninstall leaves the value byte-for-byte as it was.
# Returns 'removed', 'absent', 'foreign' (the value is not text, so we leave it alone) or
# 'unsupported' (not Windows). $SubKey is under HKCU; the tests point it at a scratch key.
# -Machine edits the machine Path under HKLM instead, where an elevated install.ps1 puts
# %ProgramFiles%\Whisper.
function Remove-WhisperUserPath {
    param([string]$Dir, [string]$SubKey, [switch]$Machine)
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { return 'unsupported' }
    if (-not $SubKey) { $SubKey = if ($Machine) { 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment' } else { 'Environment' } }
    $hive = if ($Machine) { [Microsoft.Win32.Registry]::LocalMachine } else { [Microsoft.Win32.Registry]::CurrentUser }
    $key = $hive.OpenSubKey($SubKey, $true)
    if (-not $key) { return 'absent' }
    try {
        if (-not ($key.GetValueNames() -contains 'Path')) { return 'absent' }
        $kind = $key.GetValueKind('Path')
        if ($kind -ne [Microsoft.Win32.RegistryValueKind]::String -and $kind -ne [Microsoft.Win32.RegistryValueKind]::ExpandString) { return 'foreign' }
        $raw  = [string]$key.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        $want = $Dir.TrimEnd('\')
        $segs = @($raw -split ';')
        $kept = @($segs | Where-Object {
            -not ($_ -ne '' -and ($_.TrimEnd('\') -ieq $want -or [Environment]::ExpandEnvironmentVariables($_).TrimEnd('\') -ieq $want))
        })
        if ($kept.Count -eq $segs.Count) { return 'absent' }
        $key.SetValue('Path', ($kept -join ';'), $kind)
        return 'removed'
    } finally {
        $key.Close()
    }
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

# Get-WhisperMachineBinVerdict: $null when an elevated run may run and then delete $Bin, the
# machine copy in $Dir, otherwise the exact reason, naming the path it is about. Every directory
# from the volume root down must be a real directory a trusted account owns, and so must the
# binary; a binary that only carries the running account as owner (the UAC default owner) is
# re-owned and accepted when $Dir was already locked (Resolve-WhisperOwnEntry).
function Get-WhisperMachineBinVerdict([string]$Bin, [string]$Dir) {
    $full = [IO.Path]::GetFullPath($Dir)
    $cur = [IO.Path]::GetPathRoot($full)
    foreach ($c in ($full.Substring($cur.Length) -split '\\' | Where-Object { $_ -ne '' })) {
        $cur = Join-Path $cur $c
        if (-not (Test-WhisperEntry $cur)) { return "$cur does not exist" }
        $why = Get-WhisperEntryVerdict $cur
        if ($why) { return "$cur $why" }
    }
    $dirWhy = Test-WhisperDirLocked $Dir
    $why = Resolve-WhisperOwnEntry $Bin (-not $dirWhy)
    if ($why -and $dirWhy) { return "$Bin $why, and $Dir $dirWhy" }
    if ($why) { return "$Bin $why" }
    return $null
}

# Get-WhisperSystemProfile: the profile directory of LocalSystem, the account the Whisper services
# run as. Read from the profile list, with the Windows directory taken from the system and not from
# the environment; the fixed default when that entry cannot be read.
function Get-WhisperSystemProfile {
    $windows = [Environment]::GetFolderPath('Windows')
    if (-not $windows) { return $null }
    $path = ''
    try {
        $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\S-1-5-18')
        if ($key) {
            try { $path = [string]$key.GetValue('ProfileImagePath', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) } finally { $key.Close() }
        }
    } catch { }
    $path = $path -replace '^%(systemroot|windir)%', $windows.Replace('$', '$$')
    if (-not $path -or $path.Contains('%')) { $path = Join-Path $windows 'System32\config\systemprofile' }
    return $path
}

# Remove-WhisperEmptyDirs: remove $Dir and every directory below it that holds no file, deepest
# first, and return the path of everything that stays. A link is never entered and stays too.
function Remove-WhisperEmptyDirs([string]$Dir) {
    foreach ($e in @(Get-ChildItem -LiteralPath $Dir -Force -ErrorAction SilentlyContinue)) {
        if ($e.PSIsContainer -and -not ($e.Attributes -band [IO.FileAttributes]::ReparsePoint)) { Remove-WhisperEmptyDirs $e.FullName }
        else { $e.FullName }
    }
    # Directory.Delete refuses a directory that is not empty, which is the point of using it.
    try { [IO.Directory]::Delete($Dir) } catch { }
}

# Remove-WhisperServiceProfile: remove what the Whisper services kept in the profile $ProfileDir:
# the key, the agent and its key, the bind marker (.config\whisper), and the key file of an older
# layout. The sensor's own state under AppData\Local\Whisper is taken by `whisper service
# uninstall`, which keeps files a response action quarantined; here only empty directories of it
# go, and anything still inside is named. A directory another account could have changed is not
# touched, and is named with the reason. Returns .Removed and .Lines, one per thing worth saying.
function Remove-WhisperServiceProfile([string]$ProfileDir) {
    $lines = @(); $removed = $false
    $config = Join-Path $ProfileDir '.config\whisper'
    $legacy = Join-Path $ProfileDir '.config\whisper-ns'
    $state = Join-Path $ProfileDir 'AppData\Local\Whisper'
    foreach ($d in @($config, $legacy, $state)) {
        if (-not (Test-WhisperEntry $d)) { continue }
        $why = $null
        if (-not (Test-WhisperMachineOwnedPath $d)) { $why = 'it, or a directory above it, is a link or is not owned by SYSTEM or Administrators' }
        else { $why = Test-WhisperDirLocked $d; if ($why) { $why = "it $why" } }
        if ($why) { $lines += "left $d in place: $why. Check it, then remove it by hand"; continue }
        if ($d -eq $state) {
            $left = @(Remove-WhisperEmptyDirs $d)
            if ($left.Count) { $lines += "left in ${d}: $($left -join ', ') - remove what you don't need by hand" }
        } elseif ($d -eq $legacy) {
            # Only the files the CLI wrote there, then the directory if that left it empty.
            foreach ($f in @('key', 'agent', 'bound')) { Remove-Item -Force -ErrorAction SilentlyContinue -LiteralPath (Join-Path $d $f) }
            try { [IO.Directory]::Delete($d) } catch { }
        } else {
            Remove-Item -Recurse -Force -ErrorAction SilentlyContinue -LiteralPath $d
        }
        if (-not (Test-WhisperEntry $d)) { $lines += "removed $d"; $removed = $true }
        elseif ($d -ne $state) { $lines += "couldn't remove all of $d - remove it by hand" }
    }
    return [pscustomobject]@{ Removed = $removed; Lines = $lines }
}

$didAnything = $false

try {
    # --- where things are (mirrors install.ps1 exactly) --------------------------
    $destDir = if ($env:WHISPER_DIR) { $env:WHISPER_DIR } else { Join-Path $env:LOCALAPPDATA 'Whisper\bin' }
    $bin     = Join-Path $destDir 'whisper.exe'
    # The CLI's own state dir. client.DefaultKeyFile() is os.UserHomeDir() +
    # .config/whisper on EVERY platform, and os.UserHomeDir() on Windows is
    # %USERPROFILE% - so this is the directory that actually holds the key, the
    # pinned agent and the bind marker.
    $userHome  = if ($env:USERPROFILE) { $env:USERPROFILE } else { $HOME }
    $cfgDir    = Join-Path (Join-Path $userHome '.config') 'whisper'
    $legacyDir = Join-Path (Join-Path $userHome '.config') 'whisper-ns'
    # An earlier install.ps1 wrote the injected key to %APPDATA%\whisper-ns\key,
    # a path the binary never read. Nothing depends on it, but leaving a key file
    # behind after an uninstall would be a credential we abandoned on the disk.
    $strayKeyDir = if ($env:APPDATA) { Join-Path $env:APPDATA 'whisper-ns' } else { $null }

    # The elevated layout (install.ps1 run as an administrator): %ProgramFiles%\Whisper, with
    # %ProgramFiles% read from the system, never from the environment.
    $programFiles = [Environment]::GetFolderPath('ProgramFiles')
    $machineDir = if ($programFiles) { Join-Path $programFiles 'Whisper' } else { $null }
    $machineBin = if ($machineDir) { Join-Path $machineDir 'whisper.exe' } else { $null }

    # Elevated, this script touches the profile only when nobody but SYSTEM and Administrators
    # can change it (an RMM running as LocalSystem has its own such profile). An administrator's
    # own profile also belongs to the same account's unelevated processes, which could put a
    # junction on the path and aim an elevated delete, or swap whisper.exe before we run it
    # (see "protected-dir" above). That half is left for a normal PowerShell to finish.
    $elevated = Test-WhisperElevated
    $profileOk = $true
    if ($elevated) {
        foreach ($d in @($destDir, $cfgDir, $legacyDir, $strayKeyDir)) {
            if ($d -and -not (Test-WhisperMachineOwnedPath $d)) { $profileOk = $false }
        }
        if (-not $profileOk) {
            Say 'running elevated: your per-user files are left alone here. Run this uninstaller again from a normal (not elevated) PowerShell to revoke the identity and remove them.'
        }
    }
    # The binary this run may execute. Elevated, only a copy no other account can change is run:
    # the machine copy, or the per-user one when the profile passed the test above.
    $machineBinOk = $false
    $machineWhy = $null
    if ($machineBin -and (Test-WhisperEntry $machineBin)) {
        if ($elevated) {
            $machineWhy = try { Get-WhisperMachineBinVerdict $machineBin $machineDir } catch { "could not be checked ($($_.Exception.Message))" }
        } elseif (-not (Test-WhisperMachineOwnedPath $machineDir)) {
            $machineWhy = "$machineDir is not owned by SYSTEM or Administrators"
        } else {
            $machineWhy = Get-WhisperEntryVerdict $machineBin
            if ($machineWhy) { $machineWhy = "$machineBin $machineWhy" }
        }
        $machineBinOk = -not $machineWhy
    }
    if ($elevated) {
        $bin = if ($machineBinOk) { $machineBin } elseif ($profileOk) { $bin } else { $null }
    } elseif (-not (Test-Path -LiteralPath $bin) -and $machineBin -and (Test-Path -LiteralPath $machineBin)) {
        $bin = $machineBin
    }

    $keepIdentity = $false
    if ($env:WHISPER_KEEP_IDENTITY -and $env:WHISPER_KEEP_IDENTITY -notin @('0', 'no', 'false', 'off')) {
        $keepIdentity = $true
    }

    # Elevated, with per-user state this run must not read, the identity in it can only be revoked
    # by a normal run, and that run needs a whisper.exe. Revoking here through the machine copy is
    # not safe: elevated, the CLI reads the key and the bind marker from the same profile, which
    # the account's unelevated half controls, and it either refuses them or (an older CLI) follows
    # whatever that half put there. So the machine copy is kept, and the order is printed: the
    # normal uninstall first, then this one again.
    $revokeFirst = $elevated -and -not $profileOk -and -not $keepIdentity -and $machineBinOk -and
                   ((Test-WhisperEntry $cfgDir) -or (Test-WhisperEntry $legacyDir))

    # --- 1. stop the connect daemon ----------------------------------------------
    # `whisper connect --ensure` runs a detached hidden `__connect-daemon`. Match on
    # the COMMAND LINE, not the image name, so a user's own `whisper` in the
    # foreground is not killed out from under them.
    try {
        $procs = Get-CimInstance Win32_Process -Filter "Name='whisper.exe'" -ErrorAction Stop |
                 Where-Object { $_.CommandLine -and $_.CommandLine -match '__connect-daemon' }
        foreach ($p in $procs) {
            Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue
            Say 'stopped the whisper connect daemon'
            $didAnything = $true
        }
    } catch { }

    # --- 2. revoke the bound /128 -------------------------------------------------
    # Reads the bind marker the installer's fleet auto-bind wrote (mode/address/agent)
    # and tears the identity down through the binary's own paths, with the key resolved
    # by the binary's own ladder. Fail-soft: a revoke that cannot run prints the exact
    # central command and moves on.
    function Get-MarkerField($path, $name) {
        if (-not (Test-Path $path)) { return '' }
        foreach ($line in (Get-Content -ErrorAction SilentlyContinue $path)) {
            if ($line -match "^$name=(.*)$") { return $Matches[1].Trim() }
        }
        return ''
    }
    function Invoke-Whisper($whisperArgs) {
        return ((Invoke-WhisperCode $whisperArgs) -eq 0)
    }

    # The binary's exit code, or -1 when it could not run. `kill --revoke` exits 3 when the
    # account has no agent by that name: nothing is left to revoke, which is not a failure.
    function Invoke-WhisperCode($whisperArgs) {
        if (-not $bin -or -not (Test-Path -LiteralPath $bin)) { return -1 }
        try {
            $null = & $bin @whisperArgs 2>&1
            return $LASTEXITCODE
        } catch { return -1 }
    }

    if ($keepIdentity) {
        Say 'keeping the /128 identity registered (WHISPER_KEEP_IDENTITY)'
    } elseif ($profileOk) {
        $marker = Join-Path $cfgDir 'bound'
        if (-not (Test-Path $marker)) {
            $legacyMarker = Join-Path $legacyDir 'bound'
            if (Test-Path $legacyMarker) { $marker = $legacyMarker }
        }
        $addr  = Get-MarkerField $marker 'address'
        $agent = Get-MarkerField $marker 'agent'
        $mode  = Get-MarkerField $marker 'mode'
        if ($addr) {
            $target = if ($agent) { $agent } else { $addr }
            if (-not $bin -or -not (Test-Path -LiteralPath $bin)) {
                Say "can't revoke $addr here (no whisper.exe at $bin) - revoke it centrally: whisper kill $target --yes --revoke"
            } else {
                $done = $false
                $gone = $false
                if ($mode -eq 'identity') {
                    $done = Invoke-Whisper @('kill', $addr, '--yes')
                    if (-not $done) {
                        $rc = Invoke-WhisperCode @('kill', $target, '--yes', '--revoke')
                        $done = ($rc -eq 0); $gone = ($rc -eq 3)
                    }
                } else {
                    $rc = Invoke-WhisperCode @('kill', $target, '--yes', '--revoke')
                    $done = ($rc -eq 0); $gone = ($rc -eq 3)
                    if (-not $done -and -not $gone) { $done = Invoke-Whisper @('kill', $addr, '--yes') }
                }
                if ($done) {
                    Say "revoked $addr (identity, PTR and egress tokens withdrawn)"
                    $didAnything = $true
                } elseif ($gone) {
                    Say "$addr was already revoked: your account has no agent by that name any more, so there was nothing to withdraw"
                } else {
                    Say "couldn't revoke $addr (no account key here: a host keeps only its agent's own key, which cannot revoke its agent; or the control plane is unreachable) - revoke it centrally, from your account: whisper kill $target --yes --revoke"
                }
            }
        }

        # 2b. an interactively-created pinned identity writes no bind marker, and
        # removing the config below would delete the only local record of it.
        $pin = ''
        foreach ($d in @($cfgDir, $legacyDir)) {
            $agentFile = Join-Path $d 'agent'
            if (-not $pin -and (Test-Path $agentFile)) {
                $pin = (Get-Content -First 1 -ErrorAction SilentlyContinue $agentFile)
                if ($pin) { $pin = $pin.Trim() }
            }
        }
        if ($pin -and $pin -ne $agent -and $pin -ne $addr) {
            if (-not $bin -or -not (Test-Path -LiteralPath $bin)) {
                Say "can't release the pinned identity $pin here (no whisper.exe at $bin) - release it centrally: whisper kill $pin --yes"
            } else {
                $done = Invoke-Whisper @('kill', $pin, '--yes')
                if (-not $done) { $done = Invoke-Whisper @('kill', $pin, '--yes', '--revoke') }
                if ($done) {
                    Say "released the pinned identity $pin (it no longer routes)"
                    $didAnything = $true
                } else {
                    Say "couldn't release the pinned identity $pin (no usable key, or the control plane is unreachable) - release it centrally: whisper kill $pin --yes"
                }
            }
        }
    }

    # --- 3. take the bin directory back off the USER Path -------------------------
    # The inverse of install.ps1's PATH fix, compared the same way (trailing-slash
    # and case insensitive), and only rewriting the value when an entry was removed.
    # The value keeps its registry kind and its unexpanded %VARS% (Remove-WhisperUserPath).
    if ($machineDir) { $null = try { Remove-WhisperUserPath -Dir $machineDir } catch { 'failed' } }
    $machinePathEdit = 'absent'
    if ($machineDir -and $elevated -and -not $revokeFirst -and -not ($machineBin -and (Test-WhisperEntry $machineBin) -and -not $machineBinOk)) {
        $machinePathEdit = try { Remove-WhisperUserPath -Dir $machineDir -Machine } catch { 'failed' }
        if ($machinePathEdit -eq 'removed') { Say "removed $machineDir from the machine PATH"; $didAnything = $true }
        elseif ($machinePathEdit -eq 'failed') { Say "couldn't update the machine PATH - remove $machineDir from it by hand" }
    }
    $pathEdit = try { Remove-WhisperUserPath -Dir $destDir } catch { 'failed' }
    if ($pathEdit -eq 'foreign') {
        Say "your user PATH is not a text value, so it was left as it is - remove $destDir from it by hand if it is there"
    } elseif ($pathEdit -eq 'failed') {
        Say "couldn't update your user PATH - remove $destDir from it by hand"
    }
    if ($pathEdit -eq 'removed') {
        Say "removed $destDir from your PATH"
        $didAnything = $true
    }
    if ($pathEdit -eq 'removed' -or $machinePathEdit -eq 'removed') {
        try {
            if (-not ('Win32.NativeMethods' -as [type])) {
                Add-Type -Namespace Win32 -Name NativeMethods -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("user32.dll", SetLastError = true, CharSet = System.Runtime.InteropServices.CharSet.Auto)]
public static extern System.IntPtr SendMessageTimeout(System.IntPtr hWnd, uint Msg, System.UIntPtr wParam, string lParam, uint fuFlags, uint uTimeout, out System.UIntPtr lpdwResult);
'@
            }
            $result = [System.UIntPtr]::Zero
            [void][Win32.NativeMethods]::SendMessageTimeout([System.IntPtr]0xffff, 0x1a, [System.UIntPtr]::Zero, 'Environment', 2, 5000, [ref]$result)
        } catch { }
    }

    # --- 4. remove the binary and the CLI's own state -----------------------------
    # The machine copy (elevated install), with the sensor service it may have installed.
    $explained = $false
    if ($revokeFirst) {
        Say "kept ${machineBin}: the identity in your profile can only be revoked through it. Run this uninstaller from a normal (not elevated) PowerShell first, then once more from an elevated one to remove the machine copy."
        $explained = $true
    } elseif ($elevated -and $machineWhy) {
        Say "left $machineBin in place: $machineWhy. Check it, then remove it by hand if it is yours."
        $explained = $true
    } elseif ($elevated -and $machineBinOk) {
        try { $null = & $machineBin service uninstall --sensor 2>&1; if ($LASTEXITCODE -eq 0) { Say 'removed the host sensor service'; $didAnything = $true } } catch { }
        Remove-Item -Force -ErrorAction SilentlyContinue -LiteralPath $machineBin
        if (Test-Path -LiteralPath $machineBin) { Say "couldn't remove $machineBin - remove it by hand" }
        else { Say "removed $machineBin"; $didAnything = $true }
        Get-ChildItem -ErrorAction SilentlyContinue -LiteralPath $machineDir -Filter 'whisper.exe.tmp.*' |
            Remove-Item -Force -ErrorAction SilentlyContinue
        if (-not (Get-ChildItem -Force -ErrorAction SilentlyContinue -LiteralPath $machineDir)) {
            Remove-Item -Force -ErrorAction SilentlyContinue -LiteralPath $machineDir
        }
    } elseif (-not $elevated -and $machineBin -and (Test-Path -LiteralPath $machineBin)) {
        Say "$machineBin was installed by an administrator - remove it by running this uninstaller from an elevated PowerShell"
    }
    # What the services kept in LocalSystem's profile, once none of them is left to read it. When
    # this run IS LocalSystem (an RMM) that profile is the one the steps below remove.
    $serviceProfile = if ($elevated -and -not $revokeFirst) { Get-WhisperSystemProfile } else { $null }
    if ($serviceProfile -and (Join-Path $serviceProfile '.config\whisper') -ine $cfgDir) {
        $serviceDir = Join-Path $serviceProfile '.config\whisper'
        # A service just removed can be listed for a moment longer.
        for ($i = 0; $i -lt 10; $i++) {
            $services = @(Get-Service -Name 'whisper-sensor', 'whisper-connect' -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
            if (-not $services.Count -or -not (Test-WhisperEntry $serviceDir)) { break }
            Start-Sleep -Milliseconds 300
        }
        if ($services.Count) {
            if (Test-WhisperEntry $serviceDir) {
                Say "kept ${serviceDir}: the $($services -join ' and ') service on this machine still reads it"
                $explained = $true
            }
        } else {
            # Both layouts are read, and a pinned agent as well: it writes no bind marker.
            $used = @(); $seen = @()
            foreach ($d in @($serviceDir, (Join-Path $serviceProfile '.config\whisper-ns'))) {
                if (-not (Test-WhisperMachineOwnedPath $d)) { continue }
                $addr = Get-MarkerField (Join-Path $d 'bound') 'address'
                $agent = Get-MarkerField (Join-Path $d 'bound') 'agent'
                $pin = [string](Get-Content -First 1 -ErrorAction SilentlyContinue -LiteralPath (Join-Path $d 'agent'))
                if ($addr -and $seen -notcontains $addr) {
                    $used += [pscustomobject]@{ Name = $addr; Target = $(if ($agent) { $agent } else { $addr }) }
                    $seen += @($addr, $agent)
                }
                if ($pin.Trim() -and $seen -notcontains $pin.Trim()) {
                    $used += [pscustomobject]@{ Name = $pin.Trim(); Target = $pin.Trim() }
                    $seen += $pin.Trim()
                }
            }
            $swept = Remove-WhisperServiceProfile $serviceProfile
            foreach ($line in $swept.Lines) { Say $line; $explained = $true }
            if ($swept.Removed) { $didAnything = $true }
            # The service held only its agent's own key, which cannot revoke its agent, so each
            # identity is named: its only record on this machine has just been removed.
            if (-not $keepIdentity) {
                foreach ($u in $used) {
                    Say "LocalSystem on this machine used $($u.Name). If it is still registered, revoke it from your account: whisper kill $($u.Target) --yes --revoke"
                }
            }
        }
    }
    if (-not $profileOk) {
        if ($didAnything) { Say 'uninstalled the machine-wide part ✓' }
        elseif ($explained) { Say 'nothing else removed here' }
        elseif ($machineBin) { Say "nothing removed here: there is no machine-wide copy at $machineBin" }
        else { Say 'nothing removed here: %ProgramFiles% is not set, so there is no machine-wide copy to look for' }
        return
    }
    $userBin = Join-Path $destDir 'whisper.exe'
    if (Test-Path -LiteralPath $userBin) {
        Remove-Item -Force -ErrorAction SilentlyContinue -LiteralPath $userBin
        if (Test-Path -LiteralPath $userBin) { Say "couldn't remove $userBin - remove it by hand" }
        else { Say "removed $userBin"; $didAnything = $true }
    }
    Get-ChildItem -ErrorAction SilentlyContinue -Path $destDir -Filter 'whisper.exe.tmp.*' |
        Remove-Item -Force -ErrorAction SilentlyContinue
    if ((Test-Path $destDir) -and -not (Get-ChildItem -Force -ErrorAction SilentlyContinue $destDir)) {
        Remove-Item -Force -ErrorAction SilentlyContinue $destDir
    }
    # The CLI's own state dir goes wholesale: key, agent pin, bind marker, sessions.
    if (Test-Path $cfgDir) {
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $cfgDir
        $didAnything = $true
    }
    # The legacy dirs: remove ONLY the CLI's files, then the dir if that left it empty.
    foreach ($d in @($legacyDir, $strayKeyDir)) {
        if ($d -and (Test-Path $d)) {
            foreach ($f in @('key', 'agent', 'bound')) {
                Remove-Item -Force -ErrorAction SilentlyContinue (Join-Path $d $f)
            }
            if (-not (Get-ChildItem -Force -ErrorAction SilentlyContinue $d)) {
                Remove-Item -Force -ErrorAction SilentlyContinue $d
            }
        }
    }

    if ($didAnything) { Say 'uninstalled ✓' } else { Say 'nothing to uninstall - already clean ✓' }
}
catch {
    # ONE friendly sentence - never a PowerShell stack / ScriptStackTrace.
    Say ([string]$_.Exception.Message)
    exit 1
}
