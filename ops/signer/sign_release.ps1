<#
.SYNOPSIS
Signs one cretula release manifest (release-v<version>.txt) with the release
key on the inserted hardware token.

.DESCRIPTION
Runs in the maintainer's everyday Windows account, started by
bin\run.ps1 (desktop icon "Sign cretula release") after the hash check.
This file is ASCII only; every sentence the owner reads comes from
messages.zh-TW.txt next to it.

Real mode:
  0. Stops if SafeNet Authentication Client's "single logon" (a PIN reused
     by other programs) is set to anything but 0 under HKLM or HKCU,
     policies included (read only; off by default). It also stops if a
     token is already inserted (it goes in only when step 4 asks).
  1. Reads the release keys from bin\release-key.conf (next to this file):
     plain data, parsed line by line as key=value with a fixed set of keys,
     never run. Its SHA-256 is in bin\reviewed.sha256 like the scripts, and
     run.ps1 prints its content and hash before every run.
  2. Takes exactly one release-v<version>.txt from
     %USERPROFILE%\cretula-sign\inbox\.
     Everything in inbox is untrusted: the size is checked before reading,
     the bytes are read once and checked against the strict manifest format
     (VERIFYING.md, "What is signed"; scripts/release_manifest.sh). Anything
     else stops the script.
  3. Shows the version, commit, ci run, every artifact with its hash and
     the number of files. The list was put there by the AI assistant, so
     it is checked against GitHub, not against this screen. The script asks
     api.github.com (anonymous GET requests only) whether
       - the commit is on main of cretula/cretula (compare
         heads/main...<commit> says identical or behind; a tag called main
         is not the branch), and
       - the newest cretula/release-list status on that commit was made by
         GitHub Actions (github-actions[bot], id 41898282), says success,
         and its description is exactly
         "release-v<version>.txt sha256=<SHA-256 of this list> ci-run=<id>".
     The release-candidate workflow writes that status after its candidate
     job built the list with that commit's own scripts and cargo (nothing
     there is pinned), so the status says what that job recorded, not that
     reviewed scripts built it; the recomputation with reviewed scripts
     (RELEASING.md, step 3) is what checks the content. A token with only
     the Contents permission cannot write a status (that takes Commit
     statuses). If GitHub says the commit is not on main, or the status
     differs or was made by anyone else, the screen says which and the
     script stops (exit 2). If main has newer commits, the owner types y to go on. If GitHub
     cannot be asked (no network, rate limit, any other answer) or has no
     such status, the screen says why and offers the manual check: the
     owner types the first 8 and the last 8 characters of the list's
     SHA-256 as the summary of the release-candidate run shows them (a
     different value stops the script, exit 2), then compares the commit
     and the ci run with the same summary; Enter continues.
  4. Only then asks for the token to be inserted (Enter when done), finds
     the one inserted token by its serial number and picks that
     token's release key from release-key.conf. No parameter chooses a key;
     the owner keys never appear here (they are used only by rotate.ps1).
  5. Builds the SSHSIG signed data for namespace cretula-release, writes it
     to signed-data.bin in a new folder under %TEMP% and keeps that file
     open read only (other programs may read it, not write, rename or
     delete it) until step 6 is done, and signs it with
     `pkcs11-tool --login --sign --mechanism SHA512-RSA-PKCS`: one
     PIN entry, one signature. pkcs11-tool keeps the console for itself (no
     output is redirected, so its PIN prompt shows at once whichever stream
     it uses). The key is never loaded into ssh-agent. A failed login (wrong
     PIN or anything else) stops at once; nothing is retried. The token
     flags before and after tell a wrong PIN apart, when the token reports
     them.
  6. Wraps the signature in the SSHSIG armor with the pinned public key and
     checks it twice against that pinned key in namespace cretula-release:
     RSA PKCS#1 v1.5 SHA-512 in .NET, and `ssh-keygen -Y verify`. If it was
     not made by the pinned release key over these bytes, or pkcs11-tool
     fails after the PIN, nothing is written to the outbox and the script
     stops: it reads signed-data.bin again and says whether it was swapped,
     and the screen says to treat it as one signature over unknown content
     (RELEASING.md, "If the signing screen shows a failure it cannot
     explain").
  7. Writes the exact signed bytes and the .sig to
     %USERPROFILE%\cretula-sign\outbox\ as new files (never over an
     existing one), and tells the owner to pull the token out.

Before step 0 it locks down how commands are found, as run.ps1 does (no
module loads on its own, PSModulePath is $PSHOME\Modules, every cmdlet used
is checked with Get-Command), so a module left in a folder of PSModulePath
is never loaded.

Pinning the release key guards against mistakes, not against an edited
script or key file. AI assistants run in the same Windows account, and
nothing on this machine keeps a program there from changing these files,
reading the screen and keyboard, changing this process while it runs, or
using the token while it is inserted; such a program can make every line
of this screen look as it should while the token signs something else.
What limits that: the token goes in only when step 4 asks and comes out
right after; the release workflow accepts only a list for a commit on main
whose ci passed and whose rebuild gives the same hashes. run.ps1 takes this
file from main (ops/signer in cretula/cretula) only when its SHA-256 is
pinned in a workflow file, so whoever can change workflow files on main
can change it.

-Rehearsal: the same steps with a throwaway Ed25519 key made in %TEMP% and
the built-in `ssh-keygen -Y sign`; the token is never touched. The manifest
is the one in -RehearsalInbox (or the inbox above) when there is one,
otherwise a built-in sample. A list from the inbox is checked against GitHub
and the result is shown; nothing stops on it. With no GitHub page to read, a
rehearsal then shows the 8 + 8 characters to type; ended input (no console)
skips that question.
A rehearsal only reports what the single logon check would do; it never
looks for a token. -RehearsalWrongSigner signs with a second
throwaway key to show that the pinned-key check stops the script. A
rehearsal also reports whether bin\release-key.conf is present and well
formed, without needing it.

Exit codes: 0 signed and checked; 2 manifest refused (its format, GitHub,
or the 8 + 8 characters); 3 signature not made
by the pinned key over this list, or signed-data.bin swapped while the
token signed; 1 anything else (cancelled, token, PIN, tools, setup).
#>

[CmdletBinding()]
param(
    [switch]$Rehearsal,
    [string]$RehearsalInbox,
    [switch]$RehearsalWrongSigner
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# As in run.ps1: no module loads on its own, PSModulePath is only
# $PSHOME\Modules, the two modules used are imported from there by full
# path, and every command used below must be the cmdlet of the module named
# for it. A module that a program in this account put into a folder of
# PSModulePath is then never loaded; other ways for such a program to change
# this process or the screen remain (RELEASING.md, step 4).
$PSModuleAutoLoadingPreference = 'None'
$env:PSModulePath = [IO.Path]::Combine($PSHOME, 'Modules')
foreach ($lockModule in @('Microsoft.PowerShell.Utility', 'Microsoft.PowerShell.Management')) {
    Microsoft.PowerShell.Core\Import-Module -Name ([IO.Path]::Combine($PSHOME, 'Modules', $lockModule, $lockModule + '.psd1'))
}
$UsedCmdlets = @{
    'Microsoft.PowerShell.Core' = @('ForEach-Object', 'Set-StrictMode', 'Where-Object')
    'Microsoft.PowerShell.Utility' = @('Invoke-RestMethod', 'New-Object', 'Write-Host')
    'Microsoft.PowerShell.Management' = @('Get-ChildItem', 'Get-Item', 'Get-ItemProperty', 'Join-Path', 'New-Item', 'Remove-Item', 'Test-Path')
}
foreach ($lockModule in @($UsedCmdlets.Keys)) {
    foreach ($lockName in $UsedCmdlets[$lockModule]) {
        $lockCmd = @(Microsoft.PowerShell.Core\Get-Command -Name $lockName -All -ErrorAction SilentlyContinue)
        if ($lockCmd.Count -ne 1 -or $lockCmd[0].CommandType -ne [Management.Automation.CommandTypes]::Cmdlet -or $lockCmd[0].ModuleName -cne $lockModule -or
            ($lockModule -cne 'Microsoft.PowerShell.Core' -and $lockCmd[0].Module.ModuleBase -ne $PSHOME)) {
            [Console]::WriteLine('STOP: ' + $lockName + ' is not the cmdlet of ' + $lockModule + ' in ' + $PSHOME + '. Nothing was signed. Pull the hardware token out. Do not hand this failure to the GM or another AI; find out yourself what happened (RELEASING.md, "If the signing screen shows a failure it cannot explain").')
            exit 1
        }
    }
}

$SignRoot = Join-Path $env:USERPROFILE 'cretula-sign'
$Namespace = 'cretula-release'
$Header = 'cretula release manifest v1'
$Pkcs11Tool = 'C:\Program Files\OpenSC Project\OpenSC\tools\pkcs11-tool.exe'
$Pkcs11Module = 'C:\Windows\System32\eTPKCS11.dll'
$SshKeygen = 'C:\Windows\System32\OpenSSH\ssh-keygen.exe'
$MaxManifestBytes = 4MB
$MaxConfBytes = 64KB
$ApiBase = 'https://api.github.com'
$Repo = 'cretula/cretula'
$StatusContext = 'cretula/release-list'
$ActionsBotLogin = 'github-actions[bot]'
$ActionsBotId = 41898282

# bin\release-key.conf: the release key of each token, written once at
# setup. ASCII, one key=value per line, blank lines and
# lines starting with # skipped. key1 is required, key2 optional:
#   key1.serial=<serial number as `pkcs11-tool -L` prints it>
#   key1.id=<object ID of the release key, lowercase hex, as `pkcs11-tool -O` prints it>
#   key1.pubkey=ssh-rsa <base64> [comment]   (4096-bit RSA, exponent 65537)
$ReleaseKeyConf = Join-Path $PSScriptRoot 'release-key.conf'
$ConfKeys = @('key1.serial', 'key1.id', 'key1.pubkey', 'key2.serial', 'key2.id', 'key2.pubkey')

$Ascii = [Text.Encoding]::ASCII
$Utf8 = New-Object Text.UTF8Encoding $false
$script:Cleanup = @()
$script:WorkDirs = @()

# ---------------------------------------------------------------- screen text

function Read-Messages([string]$path) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "messages file missing: $path" }
    $map = @{}
    foreach ($line in [IO.File]::ReadAllLines($path, $Utf8)) {
        if ($line -eq '' -or $line.StartsWith('#')) { continue }
        $eq = $line.IndexOf('=')
        if ($eq -lt 1) { throw "bad line in messages file: $line" }
        $map[$line.Substring(0, $eq)] = $line.Substring($eq + 1)
    }
    return $map
}

$Msg = Read-Messages (Join-Path $PSScriptRoot 'messages.zh-TW.txt')

function T([string]$key) {
    if (-not $Msg.ContainsKey($key)) { throw "messages file has no line for '$key'" }
    return $Msg[$key]
}

function Say([string]$key, [string]$extra = '') {
    Write-Host ((T $key) + $extra)
}

function Stop-Signing([int]$code, [string]$key, [string]$extra = '') {
    Write-Host ''
    Write-Host ((T $key) + $extra) -ForegroundColor Red
    exit $code
}

# ---------------------------------------------------------------- bytes

function Get-Hex([byte[]]$bytes) {
    $sb = New-Object Text.StringBuilder ($bytes.Length * 2)
    foreach ($b in $bytes) { [void]$sb.Append($b.ToString('x2')) }
    return $sb.ToString()
}

function Get-Sha256([byte[]]$bytes) {
    $h = [Security.Cryptography.SHA256]::Create()
    try { return , $h.ComputeHash($bytes) } finally { $h.Dispose() }
}

function Get-Sha512([byte[]]$bytes) {
    $h = [Security.Cryptography.SHA512]::Create()
    try { return , $h.ComputeHash($bytes) } finally { $h.Dispose() }
}

function Test-BytesEqual([byte[]]$a, [byte[]]$b) {
    if ($null -eq $a -or $null -eq $b -or $a.Length -ne $b.Length) { return $false }
    for ($i = 0; $i -lt $a.Length; $i++) { if ($a[$i] -ne $b[$i]) { return $false } }
    return $true
}

function Add-SshString([IO.MemoryStream]$s, [byte[]]$b) {
    $len = [BitConverter]::GetBytes([uint32]$b.Length)
    [Array]::Reverse($len)
    $s.Write($len, 0, 4)
    if ($b.Length -gt 0) { $s.Write($b, 0, $b.Length) }
}

# The SSH string at $pos (advanced past it), or $null when it runs past the end.
function Read-SshString([byte[]]$b, [ref]$pos) {
    $p = [long]$pos.Value
    if ($p + 4 -gt $b.Length) { return $null }
    $len = [long]$b[$p] * 16777216 + [long]$b[$p + 1] * 65536 + [long]$b[$p + 2] * 256 + [long]$b[$p + 3]
    if ($p + 4 + $len -gt $b.Length) { return $null }
    $out = New-Object byte[] $len
    if ($len -gt 0) { [Array]::Copy($b, $p + 4, $out, 0, $len) }
    $pos.Value = [int]($p + 4 + $len)
    return , $out
}

# The key blob of an OpenSSH public key line `<type> <base64> [comment]`, or
# $null when the type is not the blob's.
function Get-KeyBlob([string]$line) {
    $parts = $line.Trim().Split([char[]]@(' ', "`t"), [StringSplitOptions]::RemoveEmptyEntries)
    if ($parts.Count -lt 2) { return $null }
    try { $blob = [Convert]::FromBase64String($parts[1]) } catch { return $null }
    $pos = 0
    $ty = Read-SshString $blob ([ref]$pos)
    if ($null -eq $ty -or $Ascii.GetString($ty) -cne $parts[0]) { return $null }
    return , $blob
}

# The 512-byte modulus of an ssh-rsa blob with exponent 65537 and a 4096-bit
# modulus, or $null.
function Get-Rsa4096Modulus([byte[]]$blob) {
    $pos = 0
    $ty = Read-SshString $blob ([ref]$pos)
    $e = Read-SshString $blob ([ref]$pos)
    $n = Read-SshString $blob ([ref]$pos)
    if ($null -eq $ty -or $null -eq $e -or $null -eq $n -or $pos -ne $blob.Length) { return $null }
    if ($Ascii.GetString($ty) -cne 'ssh-rsa') { return $null }
    if (-not (Test-BytesEqual $e ([byte[]](1, 0, 1)))) { return $null }
    if ($n.Length -ne 513 -or $n[0] -ne 0 -or ($n[1] -band 0x80) -eq 0 -or ($n[512] -band 1) -eq 0) { return $null }
    $m = New-Object byte[] 512
    [Array]::Copy($n, 1, $m, 0, 512)
    return , $m
}

# SSHSIG signed data: "SSHSIG" || string ns || string "" || string "sha512"
# || string SHA512(message).
function Get-SignedData([byte[]]$message) {
    $s = New-Object IO.MemoryStream
    $magic = $Ascii.GetBytes('SSHSIG')
    $s.Write($magic, 0, $magic.Length)
    Add-SshString $s ($Ascii.GetBytes($Namespace))
    Add-SshString $s (New-Object byte[] 0)
    Add-SshString $s ($Ascii.GetBytes('sha512'))
    Add-SshString $s (Get-Sha512 $message)
    return , $s.ToArray()
}

# The armored SSHSIG with key blob $keyBlob and an rsa-sha2-512 signature, as
# ssh-keygen writes it (Base64 in lines of 70, LF).
function Get-RsaArmor([byte[]]$keyBlob, [byte[]]$sig) {
    $sb = New-Object IO.MemoryStream
    Add-SshString $sb ($Ascii.GetBytes('rsa-sha2-512'))
    Add-SshString $sb $sig
    $s = New-Object IO.MemoryStream
    $magic = $Ascii.GetBytes('SSHSIG')
    $s.Write($magic, 0, $magic.Length)
    $s.Write([byte[]](0, 0, 0, 1), 0, 4)
    Add-SshString $s $keyBlob
    Add-SshString $s ($Ascii.GetBytes($Namespace))
    Add-SshString $s (New-Object byte[] 0)
    Add-SshString $s ($Ascii.GetBytes('sha512'))
    Add-SshString $s $sb.ToArray()
    $b64 = [Convert]::ToBase64String($s.ToArray())
    $text = "-----BEGIN SSH SIGNATURE-----`n"
    for ($i = 0; $i -lt $b64.Length; $i += 70) {
        $text += $b64.Substring($i, [Math]::Min(70, $b64.Length - $i)) + "`n"
    }
    return $text + "-----END SSH SIGNATURE-----`n"
}

# The key blob framed in an armored SSHSIG, or $null.
function Get-FramedKey([byte[]]$armored) {
    $text = $Ascii.GetString($armored).Replace("`r", '')
    $lines = $text.Split([char]10)
    if ($lines.Count -lt 3 -or $lines[0] -cne '-----BEGIN SSH SIGNATURE-----') { return $null }
    $end = [Array]::IndexOf($lines, '-----END SSH SIGNATURE-----')
    if ($end -lt 2) { return $null }
    try { $blob = [Convert]::FromBase64String((($lines[1..($end - 1)]) -join '')) } catch { return $null }
    if ($blob.Length -lt 10 -or $Ascii.GetString($blob, 0, 6) -cne 'SSHSIG') { return $null }
    if ($blob[6] -ne 0 -or $blob[7] -ne 0 -or $blob[8] -ne 0 -or $blob[9] -ne 1) { return $null }
    $pos = 10
    $key = Read-SshString $blob ([ref]$pos)
    if ($null -eq $key) { return $null }
    return , $key
}

# ---------------------------------------------------------------- tools

function Assert-Tool([string]$path) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { Stop-Signing 1 'tool_missing' $path }
}

# Runs a tool with stdin from $stdinFile (or empty), stdout and stderr captured.
function Invoke-Tool([string]$exe, [string]$arguments, [string]$stdinFile) {
    $psi = New-Object Diagnostics.ProcessStartInfo
    $psi.FileName = $exe
    $psi.Arguments = $arguments
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $p = [Diagnostics.Process]::Start($psi)
    $out = $p.StandardOutput.ReadToEndAsync()
    $err = $p.StandardError.ReadToEndAsync()
    if ($stdinFile) {
        $bytes = [IO.File]::ReadAllBytes($stdinFile)
        $p.StandardInput.BaseStream.Write($bytes, 0, $bytes.Length)
    }
    $p.StandardInput.Close()
    $p.WaitForExit()
    return @{ Code = $p.ExitCode; Out = $out.Result; Err = $err.Result }
}

function Quote([string]$s) { return '"' + $s + '"' }

# Stops unless $path is an existing folder that is not a link or junction.
function Assert-PlainFolder([string]$path) {
    if (-not (Test-Path -LiteralPath $path -PathType Container)) { Stop-Signing 1 'folder_bad' $path }
    $item = Get-Item -LiteralPath $path -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { Stop-Signing 1 'folder_bad' $path }
}

# Writes a new file; fails if anything already has that name.
function Write-NewFile([string]$path, [byte[]]$bytes) {
    $fs = [IO.File]::Open($path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $fs.Write($bytes, 0, $bytes.Length) } finally { $fs.Dispose() }
}

# Writes a new file and opens it again read only, sharing it for reading
# only: while the returned stream is open, other programs can read the
# file but not write, rename or delete it. Returns $null when the file no
# longer holds $bytes once it is open (changed in between).
function Lock-NewFile([string]$path, [byte[]]$bytes) {
    Write-NewFile $path $bytes
    $fs = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    $buf = New-Object byte[] ($bytes.Length + 1)
    $total = 0
    while ($total -lt $buf.Length) {
        $got = $fs.Read($buf, $total, $buf.Length - $total)
        if ($got -le 0) { break }
        $total += $got
    }
    if ($total -ne $bytes.Length -or -not (Test-BytesEqual ([byte[]]$buf[0..($total - 1)]) $bytes)) {
        $fs.Dispose()
        return $null
    }
    return $fs
}

# Stops after the token may have signed, for a failure this script cannot
# explain. signed-data.bin is read again: if it no longer holds the bytes
# this script wrote, it was swapped and the token signed something else
# (data_changed); otherwise the screen shows $key. Either way the
# maintainer treats it as one signature over unknown content (RELEASING.md,
# "If the signing screen shows a failure it cannot explain").
function Stop-SignedUnknown([string]$path, [byte[]]$tbs, [int]$code, [string]$key, [string]$extra) {
    $now = $null
    try { $now = [IO.File]::ReadAllBytes($path) } catch { $now = $null }
    $want = Get-Hex (Get-Sha256 $tbs)
    $have = 'unreadable'
    if ($null -ne $now) { $have = Get-Hex (Get-Sha256 $now) }
    if ($have -cne $want) { Stop-Signing 3 'data_changed' (' signed-data.bin SHA-256 ' + $have + ', written ' + $want + '; ' + $extra) }
    Stop-Signing $code $key $extra
}

# ---------------------------------------------------------------- release keys

# The release keys in release-key.conf as @{ TokenSerial; ObjectId;
# PublicKey } (one or two), or a string saying why the file is refused. The
# file is data only: each line is split at its first `=`, the key must be
# one of $ConfKeys, and every value is checked; nothing in it is run.
function Read-ReleaseKeys([string]$path) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return 'release-key.conf is missing' }
    $item = Get-Item -LiteralPath $path -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { return 'release-key.conf is a link' }
    if ($item.Length -gt $MaxConfBytes) { return 'release-key.conf is too large' }
    $bytes = [IO.File]::ReadAllBytes($path)
    if ($bytes.Length -gt $MaxConfBytes) { return 'release-key.conf is too large' }
    for ($i = 0; $i -lt $bytes.Length; $i++) {
        $b = $bytes[$i]
        if (($b -lt 0x20 -or $b -gt 0x7e) -and $b -ne 0x0a -and $b -ne 0x0d) { return ('release-key.conf byte {0} is 0x{1:x2}, not ASCII text' -f $i, $b) }
    }
    $values = @{}
    $n = 0
    foreach ($raw in $Ascii.GetString($bytes).Split([char]10)) {
        $n++
        $line = $raw.TrimEnd([char]13)
        if ($line.Trim() -eq '' -or $line.TrimStart().StartsWith('#')) { continue }
        $m = [regex]::Match($line, '^([a-z0-9.]+)=(\S.*)$')
        if (-not $m.Success) { return "release-key.conf line ${n}: expected key=value" }
        $k = $m.Groups[1].Value
        $v = $m.Groups[2].Value.TrimEnd()
        if ($ConfKeys -cnotcontains $k) { return "release-key.conf line ${n}: unknown key $k" }
        if ($values.ContainsKey($k)) { return "release-key.conf line ${n}: $k given twice" }
        if ($v.Contains('FILL_IN')) { return "release-key.conf line ${n}: $k is not filled in" }
        $values[$k] = $v
    }
    $keys = @()
    foreach ($i in 1, 2) {
        $names = @("key$i.serial", "key$i.id", "key$i.pubkey")
        $present = @($names | Where-Object { $values.ContainsKey($_) })
        if ($i -eq 2 -and $present.Count -eq 0) { continue }
        if ($present.Count -ne 3) { return "release-key.conf: key$i needs serial, id and pubkey" }
        $serial = $values["key$i.serial"]
        $id = $values["key$i.id"]
        $pub = $values["key$i.pubkey"]
        if ($serial -cnotmatch '^[0-9A-Za-z._-]{1,64}$') { return "release-key.conf: key$i.serial is not a serial number" }
        if ($id -cnotmatch '^[0-9a-f]{1,64}$') { return "release-key.conf: key$i.id is not lowercase hex" }
        $blob = Get-KeyBlob $pub
        if ($null -eq $blob -or $null -eq (Get-Rsa4096Modulus $blob)) {
            return "release-key.conf: key$i.pubkey is not an ssh-rsa key of 4096 bits with exponent 65537"
        }
        $keys += @{ TokenSerial = $serial; ObjectId = $id; PublicKey = $pub }
    }
    if ($keys.Count -eq 2) {
        if ($keys[0].TokenSerial -ceq $keys[1].TokenSerial) { return 'release-key.conf: key1 and key2 have the same serial' }
        if (Test-BytesEqual (Get-KeyBlob $keys[0].PublicKey) (Get-KeyBlob $keys[1].PublicKey)) { return 'release-key.conf: key1 and key2 are the same key' }
    }
    return , $keys
}

# The token flags line of `pkcs11-tool -L` output.
function Get-TokenFlags([string]$listing) {
    $m = [regex]::Match($listing, '(?m)^\s*token flags\s*:\s*(.*)$')
    if ($m.Success) { return $m.Groups[1].Value }
    return ''
}

# ---------------------------------------------------------------- manifest

# Why a manifest file name is refused, or $null. Only printable ASCII other
# than space: no invisible or format character (Unicode Cf, Cc and the like)
# can make a name that looks like release-v<version>.txt but is another file.
function Test-ManifestName([string]$fileName) {
    foreach ($c in $fileName.ToCharArray()) {
        if ([int]$c -lt 0x21 -or [int]$c -gt 0x7e) { return ('file name has U+{0:X4}, not printable ASCII' -f [int]$c) }
    }
    return $null
}

# The fields of a manifest in the strict format, or a string saying why not.
function Test-Manifest([byte[]]$bytes, [string]$fileName) {
    if ($bytes.Length -eq 0) { return 'empty file' }
    if ($bytes.Length -gt $MaxManifestBytes) { return 'file too large' }
    for ($i = 0; $i -lt $bytes.Length; $i++) {
        $b = $bytes[$i]
        if (($b -lt 0x20 -or $b -gt 0x7e) -and $b -ne 0x0a) { return ('byte {0} is 0x{1:x2}, not printable ASCII or LF' -f $i, $b) }
    }
    if ($bytes[$bytes.Length - 1] -ne 0x0a) { return 'does not end with a newline' }
    $lines = $Ascii.GetString($bytes, 0, $bytes.Length - 1).Split([char]10)
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -eq '') { return ('line {0} is blank' -f ($i + 1)) }
    }
    if ($lines.Count -lt 4) { return 'ends early' }
    if ($lines[0] -cne $Header) { return "line 1 is not `"$Header`"" }
    $m = [regex]::Match($lines[1], '^version: ([0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?)$')
    if (-not $m.Success) { return 'line 2: expected "version: <version>"' }
    $version = $m.Groups[1].Value
    $bad = Test-ManifestName $fileName
    if ($null -ne $bad) { return $bad }
    if (-not [string]::Equals($fileName, "release-v$version.txt", [StringComparison]::Ordinal)) { return "file name is not release-v$version.txt" }
    $m = [regex]::Match($lines[2], '^commit: ([0-9a-f]{40})$')
    if (-not $m.Success) { return 'line 3: expected "commit: <40 lowercase hex>"' }
    $commit = $m.Groups[1].Value
    $m = [regex]::Match($lines[3], '^ci-run: ([1-9][0-9]*)$')
    if (-not $m.Success) { return 'line 4: expected "ci-run: <run id>"' }
    $ciRun = $m.Groups[1].Value
    $artifacts = New-Object Collections.Generic.List[string]
    $artifactHashes = New-Object Collections.Generic.List[string]
    $seen = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    $files = 0
    $last = $null
    for ($i = 4; $i -lt $lines.Count; $i++) {
        $n = $i + 1
        $line = $lines[$i]
        $a = [regex]::Match($line, '^artifact: ([0-9a-f]{64}) ([A-Za-z0-9][A-Za-z0-9._+-]*)$')
        $f = [regex]::Match($line, '^file: ([0-9a-f]{64}) ([A-Za-z0-9._+-][A-Za-z0-9._+/-]*)$')
        if ($a.Success) {
            if ($files -gt 0) { return "line ${n}: artifact line after file lines" }
            $name = $a.Groups[2].Value
            if (-not $seen.Add($name)) { return "line ${n}: artifact listed twice: $name" }
            if ($artifacts.Count -eq 0 -and $name -cne "cretula-$version.crate") { return "line ${n}: the first artifact is not cretula-$version.crate" }
            if ($artifacts.Count -eq 1 -and $name -cne 'sbom.md' -and $name -cne 'sbom.cdx.json') { return "line ${n}: the second artifact is not the SBOM" }
            $artifacts.Add($name)
            $artifactHashes.Add($a.Groups[1].Value)
        } elseif ($f.Success) {
            if ($artifacts.Count -lt 2) { return "line ${n}: file line before the .crate and SBOM artifact lines" }
            $path = $f.Groups[2].Value
            if ($path -cmatch '(^|/)\.\.?(/|$)' -or $path.Contains('//') -or $path.EndsWith('/')) { return "line ${n}: path with an empty, . or .. segment" }
            if ($null -ne $last -and [string]::CompareOrdinal($path, $last) -le 0) { return "line ${n}: file paths not sorted or listed twice: $path" }
            $last = $path
            $files++
        } else {
            return "line ${n}: unexpected line"
        }
    }
    if ($artifacts.Count -lt 2) { return 'no .crate and SBOM artifact lines' }
    if ($files -eq 0) { return 'no file lines' }
    $shown = @()
    for ($i = 0; $i -lt $artifacts.Count; $i++) { $shown += ($artifacts[$i] + '  ' + $artifactHashes[$i]) }
    return @{
        Version = $version; Commit = $commit; CiRun = $ciRun; Artifacts = $shown; Files = $files
        ListHash = (Get-Hex (Get-Sha256 $bytes))
    }
}

function Get-SampleManifest {
    $h = { param([string]$s) Get-Hex (Get-Sha256 ($Ascii.GetBytes($s))) }
    $text = "$Header`nversion: 0.0.0-rehearsal`ncommit: " + ('0' * 40) + "`nci-run: 1`n" +
        'artifact: ' + (& $h 'crate') + " cretula-0.0.0-rehearsal.crate`n" +
        'artifact: ' + (& $h 'sbom') + " sbom.md`n" +
        'file: ' + (& $h 'Cargo.toml') + " Cargo.toml`n" +
        'file: ' + (& $h 'README.md') + " README.md`n" +
        'file: ' + (& $h 'src/lib.rs') + " src/lib.rs`n"
    return , $Ascii.GetBytes($text)
}

# The one release-v*.txt in $dir: @{ Name; Bytes }, $null for none; stops for
# more than one or for a link.
function Get-InboxManifest([string]$dir) {
    $found = @(Get-ChildItem -LiteralPath $dir -Force | Where-Object { $_.Name -cmatch '^release-v.+\.txt$' })
    if ($found.Count -eq 0) { return $null }
    if ($found.Count -gt 1) { Stop-Signing 1 'manifest_many' }
    $item = $found[0]
    # Checked before the name is shown or used for a path.
    $bad = Test-ManifestName $item.Name
    if ($null -ne $bad) { Stop-Signing 2 'manifest_bad' $bad }
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { Stop-Signing 2 'manifest_bad' 'not a plain file' }
    # The size is checked before reading, and the read stops one byte past
    # the limit, so a huge file is refused without being loaded.
    if ($item.Length -gt $MaxManifestBytes) { Stop-Signing 2 'manifest_bad' 'file too large' }
    $buf = New-Object byte[] ($MaxManifestBytes + 1)
    $total = 0
    $fs = [IO.File]::Open($item.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try {
        while ($total -lt $buf.Length) {
            $got = $fs.Read($buf, $total, $buf.Length - $total)
            if ($got -le 0) { break }
            $total += $got
        }
    } finally { $fs.Dispose() }
    if ($total -gt $MaxManifestBytes) { Stop-Signing 2 'manifest_bad' 'file too large' }
    $bytes = New-Object byte[] $total
    [Array]::Copy($buf, $bytes, $total)
    return @{ Name = $item.Name; Bytes = $bytes }
}

# ---------------------------------------------------------------- checking

# $null when $sigPath is a signature over $messagePath by the key of
# $pinnedLine in namespace cretula-release (frame key, then ssh-keygen -Y
# verify); otherwise why not. On success the ssh-keygen line is in
# $script:GoodLine.
function Test-PinnedSignature([string]$messagePath, [string]$sigPath, [string]$pinnedLine, [string]$workDir) {
    $pinned = Get-KeyBlob $pinnedLine
    $framed = Get-FramedKey ([IO.File]::ReadAllBytes($sigPath))
    if ($null -eq $framed) { return 'signature armor or frame is invalid' }
    if (-not (Test-BytesEqual $framed $pinned)) { return 'signed with a key that is not the pinned release key' }
    $parts = $pinnedLine.Trim().Split([char[]]@(' ', "`t"), [StringSplitOptions]::RemoveEmptyEntries)
    $allowed = Join-Path $workDir 'allowed_signers'
    [IO.File]::WriteAllText($allowed, "release-key $($parts[0]) $($parts[1])`n", $Ascii)
    $r = Invoke-Tool $SshKeygen ('-Y verify -f ' + (Quote $allowed) + ' -I release-key -n ' + $Namespace + ' -s ' + (Quote $sigPath)) $messagePath
    $out = $r.Out.Trim()
    if ($r.Code -ne 0 -or -not $out.StartsWith('Good "' + $Namespace + '" signature')) {
        return ('ssh-keygen -Y verify: exit ' + $r.Code + ' ' + $out + ' ' + $r.Err.Trim())
    }
    $script:GoodLine = $out
    return $null
}

# ---------------------------------------------------------------- GitHub

# One anonymous GET to api.github.com: @{ Status = <HTTP status, 0 when
# there was no answer>; Body = <parsed JSON or $null>; Error = <text> }.
# Never throws.
function Invoke-GitHubGet([string]$path) {
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        $headers = @{ 'Accept' = 'application/vnd.github+json'; 'X-GitHub-Api-Version' = '2022-11-28' }
        $body = Invoke-RestMethod -Method Get -Uri ($ApiBase + $path) -Headers $headers -UserAgent 'cretula-signer' -TimeoutSec 30 -UseBasicParsing
        return @{ Status = 200; Body = $body; Error = '' }
    } catch [Net.WebException] {
        $code = 0
        if ($null -ne $_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode }
        return @{ Status = $code; Body = $null; Error = $_.Exception.Message }
    } catch {
        return @{ Status = 0; Body = $null; Error = $_.Exception.Message }
    }
}

# A property of a parsed JSON object, or $null (strict mode throws on a
# missing property).
function Get-Prop($obj, [string]$name) {
    if ($null -eq $obj -or $obj -isnot [Management.Automation.PSCustomObject]) { return $null }
    $p = $obj.PSObject.Properties[$name]
    if ($null -eq $p) { return $null }
    return $p.Value
}

# Text from GitHub, safe to print: printable ASCII only, at most 200 characters.
function Get-Printable($value) {
    $s = [regex]::Replace([string]$value, '[^\x20-\x7e]', '?')
    if ($s.Length -gt 200) { $s = $s.Substring(0, 200) + '...' }
    return $s
}

# Why a request that did not answer 200 gives no verdict.
function Get-GitHubWhy($r, [string]$what) {
    if ($r.Status -eq 0) { return "no answer from api.github.com ($what): " + (Get-Printable $r.Error) }
    if ($r.Status -eq 403 -or $r.Status -eq 429) { return "api.github.com refused the anonymous request ($what, HTTP $($r.Status); hourly limit?)" }
    return "api.github.com answered HTTP $($r.Status) ($what)"
}

function Test-ActionsBot($creator) {
    if ($null -eq $creator) { return $false }
    $id = Get-Prop $creator 'id'
    return ((Get-Prop $creator 'login') -ceq $ActionsBotLogin -and ($id -is [int] -or $id -is [long]) -and $id -eq $ActionsBotId -and
        (Get-Prop $creator 'type') -ceq 'Bot')
}

# The description release-candidate.yml writes for this list.
function Get-StatusDescription($info) {
    return "release-v$($info.Version).txt sha256=$($info.ListHash) ci-run=$($info.CiRun)"
}

# What GitHub says about the list: @{ Result; Code; Why; BehindBy;
# TargetUrl }. Result is 'ok' (the commit is on main and the candidate job
# recorded this list's hash on it), 'refused' (GitHub contradicts the list),
# 'missing' (no such status from GitHub Actions) or 'unavailable' (no
# verdict). Code says why, for the screen: for 'refused' one of
# not_in_repo, not_on_main, not_actions, not_success, other_list; for
# 'unavailable' limit, network or http. main is named heads/main, so a tag
# called main is never taken for the branch.
function Test-ListOnGitHub($info) {
    $res = @{ Result = 'unavailable'; Code = 'http'; Why = ''; BehindBy = 0; TargetUrl = '' }
    $commit = $info.Commit
    if ($commit -cnotmatch '^[0-9a-f]{40}$') { $res.Result = 'refused'; $res.Code = 'not_in_repo'; $res.Why = 'the list has no commit'; return $res }

    $c = Invoke-GitHubGet "/repos/$Repo/compare/heads/main...$commit"
    if ($c.Status -eq 404) { $res.Result = 'refused'; $res.Code = 'not_in_repo'; $res.Why = "commit $commit is not in $Repo"; return $res }
    if ($c.Status -ne 200) { $res.Code = Get-NoAnswerCode $c; $res.Why = Get-GitHubWhy $c 'compare'; return $res }
    $state = Get-Prop $c.Body 'status'
    $base = Get-Prop (Get-Prop $c.Body 'merge_base_commit') 'sha'
    $behind = Get-Prop $c.Body 'behind_by'
    if ($state -ceq 'identical' -or $state -ceq 'behind') {
        if ($base -cne $commit -or -not ($behind -is [int] -or $behind -is [long]) -or $behind -lt 0 -or
            ($state -ceq 'identical' -and $behind -ne 0) -or ($state -ceq 'behind' -and $behind -lt 1)) {
            $res.Why = 'the compare answer is not consistent'
            return $res
        }
        $res.BehindBy = [int]$behind
    } else {
        $res.Result = 'refused'
        $res.Code = 'not_on_main'
        $res.Why = "commit $commit is not on main (compare heads/main...commit: " + (Get-Printable $state) + ')'
        return $res
    }

    $s = Invoke-GitHubGet "/repos/$Repo/commits/$commit/statuses?per_page=100"
    if ($s.Status -ne 200) { $res.Code = Get-NoAnswerCode $s; $res.Why = Get-GitHubWhy $s 'statuses'; return $res }
    $ours = @(@($s.Body) | Where-Object { $null -ne $_ -and [string](Get-Prop $_ 'context') -ieq $StatusContext })
    foreach ($st in $ours) {
        if (-not (Test-ActionsBot (Get-Prop $st 'creator'))) {
            $res.Result = 'refused'
            $res.Code = 'not_actions'
            $res.Why = "a $StatusContext status on commit $commit was made by " + (Get-Printable (Get-Prop (Get-Prop $st 'creator') 'login')) + ', not by GitHub Actions'
            return $res
        }
    }
    if ($ours.Count -eq 0) { $res.Result = 'missing'; $res.Code = 'missing'; $res.Why = "GitHub has no $StatusContext status on commit $commit"; return $res }
    # Newest first.
    $latest = $ours[0]
    $want = Get-StatusDescription $info
    $res.TargetUrl = Get-Printable (Get-Prop $latest 'target_url')
    if ((Get-Prop $latest 'state') -cne 'success') {
        $res.Result = 'refused'
        $res.Code = 'not_success'
        $res.Why = "the $StatusContext status says " + (Get-Printable (Get-Prop $latest 'state')) + ', not success'
        return $res
    }
    if ((Get-Prop $latest 'description') -cne $want) {
        $res.Result = 'refused'
        $res.Code = 'other_list'
        $res.Why = 'the candidate job recorded "' + (Get-Printable (Get-Prop $latest 'description')) + '", this list is "' + $want + '"'
        return $res
    }
    $res.Result = 'ok'
    $res.Code = ''
    return $res
}

function Get-NoAnswerCode($r) {
    if ($r.Status -eq 0) { return 'network' }
    if ($r.Status -eq 403 -or $r.Status -eq 429) { return 'limit' }
    return 'http'
}

# ---------------------------------------------------------------- main

# Where SafeNet Authentication Client keeps its "single logon" setting,
# which lets other programs reuse a PIN entered once. Read only.
$SingleLogonKeys = @(
    'HKLM:\SOFTWARE\SafeNet\Authentication\SAC\General',
    'HKLM:\SOFTWARE\WOW6432Node\SafeNet\Authentication\SAC\General',
    'HKLM:\SOFTWARE\Policies\SafeNet\Authentication\SAC\General',
    'HKCU:\Software\SafeNet\Authentication\SAC\General',
    'HKCU:\Software\Policies\SafeNet\Authentication\SAC\General'
)

# The places where SingleLogon is set to anything but 0, as text; empty when
# it is not set anywhere (SAC's default is off).
function Get-SingleLogonOn {
    $on = @()
    foreach ($k in $SingleLogonKeys) {
        if (-not (Test-Path -LiteralPath $k)) { continue }
        $p = Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue
        if ($null -eq $p -or $null -eq $p.PSObject.Properties['SingleLogon']) { continue }
        $v = [string]$p.SingleLogon
        if ($v.Trim() -ne '0') { $on += ($k + '\SingleLogon=' + (Get-Printable $v)) }
    }
    return , $on
}

function Show-Manifest($info) {
    Write-Host ''
    Say 'show_version' $info.Version
    Say 'show_commit' $info.Commit
    Say 'show_cirun' $info.CiRun
    foreach ($a in $info.Artifacts) { Say 'show_artifact' $a }
    Say 'show_files' ([string]$info.Files)
    Write-Host ''
}

# The owner types the first 8 and last 8 characters of the list's SHA-256
# from the release-candidate run's summary on GitHub; this screen has not
# shown the hash yet. Spaces and case are ignored. Empty input cancels; a
# different value stops with exit 2. In a rehearsal the expected value is
# shown first, and ended input (no console) skips the question.
function Confirm-ListHash($info) {
    $want = $info.ListHash.Substring(0, 8) + $info.ListHash.Substring(56, 8)
    if ($Rehearsal) { Say 'rehearsal_list_hash' ($info.ListHash.Substring(0, 8) + ' ' + $info.ListHash.Substring(56, 8)) }
    Say 'ask_list_hash'
    $answer = [Console]::In.ReadLine()
    if ($null -eq $answer -and $Rehearsal) { return }
    if ($null -eq $answer -or $answer.Trim() -eq '') { Stop-Signing 1 'cancelled' }
    $typed = ($answer -replace '\s', '').ToLowerInvariant()
    if ($typed -cnotmatch '^[0-9a-f]{16}$') { Stop-Signing 1 'list_hash_bad_input' }
    if ($typed -cne $want) { Stop-Signing 2 'list_hash_mismatch' }
    Say 'list_hash_match' $info.ListHash
    Write-Host ''
}

# The list is checked against GitHub (Test-ListOnGitHub). It passes when
# GitHub confirms it, after a y when main has newer commits; it stops with
# exit 2 when GitHub contradicts it. When GitHub gives no verdict or has no
# status for the commit, y switches to the manual 8 + 8 check; anything
# else cancels.
function Confirm-OnGitHub($info) {
    Say 'github_checking'
    $r = Test-ListOnGitHub $info
    if ($r.Result -eq 'refused') {
        Write-Host ''
        Write-Host (T ('github_refused_' + $r.Code)) -ForegroundColor Red
        Stop-Signing 2 'github_refused' $r.Why
    }
    if ($r.Result -eq 'ok') {
        Say 'github_ok' $info.ListHash
        if ($r.TargetUrl) { Say 'github_run' $r.TargetUrl }
        if ($r.BehindBy -gt 0) {
            Write-Host ((T 'github_behind') + $r.BehindBy) -ForegroundColor Yellow
            Say 'ask_behind'
            $answer = [Console]::In.ReadLine()
            if ($null -eq $answer -or $answer.Trim() -cne 'y') { Stop-Signing 1 'cancelled' }
        }
        Write-Host ''
        return
    }
    if ($r.Code -eq 'limit') { Write-Host (T 'github_limit') -ForegroundColor Yellow }
    Write-Host ((T 'github_unavailable') + $r.Why) -ForegroundColor Yellow
    Say 'ask_manual'
    $answer = [Console]::In.ReadLine()
    if ($null -eq $answer -or $answer.Trim() -cne 'y') { Stop-Signing 1 'cancelled' }
    Write-Host ''
    Confirm-ListHash $info
    Confirm-Version
}

# Enter continues. In a rehearsal, ended input (no console) also continues.
function Confirm-Version {
    Say 'confirm'
    $answer = [Console]::In.ReadLine()
    if ($null -eq $answer -and $Rehearsal) { return }
    if ($null -eq $answer -or $answer.Trim() -ne '') { Stop-Signing 1 'cancelled' }
}

function New-WorkDir([string]$prefix) {
    $dir = Join-Path ([IO.Path]::GetTempPath()) ($prefix + [Guid]::NewGuid().ToString('N').Substring(0, 12))
    [void](New-Item -ItemType Directory -Path $dir)
    $script:WorkDirs += $dir
    return $dir
}

function Invoke-Rehearsal {
    Say 'title_rehearsal'
    Say 'intro_rehearsal'
    $singleLogon = Get-SingleLogonOn
    if ($singleLogon.Count -gt 0) { Say 'single_logon_on_rehearsal' (' ' + ($singleLogon -join '; ')) } else { Say 'single_logon_off_rehearsal' }
    Assert-Tool $SshKeygen
    if (Test-Path -LiteralPath $ReleaseKeyConf) {
        $keys = Read-ReleaseKeys $ReleaseKeyConf
        if ($keys -is [string]) { Say 'conf_bad_rehearsal' $keys } else { Say 'conf_ok' ([string]@($keys).Count) }
    } else {
        Say 'conf_absent_rehearsal'
    }
    $inbox = $RehearsalInbox
    if (-not $inbox) { $inbox = Join-Path $SignRoot 'inbox' }
    $manifest = $null
    $sample = $false
    if (Test-Path -LiteralPath $inbox -PathType Container) { $manifest = Get-InboxManifest $inbox }
    if ($null -eq $manifest) {
        Say 'rehearsal_sample'
        $sample = $true
        $manifest = @{ Name = 'release-v0.0.0-rehearsal.txt'; Bytes = (Get-SampleManifest) }
    } else {
        Say 'rehearsal_inbox' $manifest.Name
    }
    $info = Test-Manifest $manifest.Bytes $manifest.Name
    if ($info -is [string]) { Stop-Signing 2 'manifest_bad' $info }
    Show-Manifest $info
    if ($sample) {
        Say 'rehearsal_github_skip'
    } else {
        Say 'github_checking'
        $r = Test-ListOnGitHub $info
        Say ('rehearsal_github_' + $r.Result) (' ' + $r.Why)
    }
    Confirm-ListHash $info
    Confirm-Version

    $work = New-WorkDir 'cretula-rehearsal-'
    $pinnedKey = Join-Path $work 'pinned'
    $otherKey = Join-Path $work 'other'
    $script:Cleanup += @($pinnedKey, $otherKey)
    foreach ($k in @($pinnedKey, $otherKey)) {
        $r = Invoke-Tool $SshKeygen ('-q -t ed25519 -N "" -C cretula-rehearsal -f ' + (Quote $k)) $null
        if ($r.Code -ne 0) { Stop-Signing 1 'sign_failed' ('ssh-keygen: ' + $r.Err.Trim()) }
    }
    $pinnedLine = [IO.File]::ReadAllText("$pinnedKey.pub", $Ascii).Trim()
    $signer = $pinnedKey
    if ($RehearsalWrongSigner) {
        Say 'rehearsal_wrong_signer'
        $signer = $otherKey
    }
    $msgPath = Join-Path $work $manifest.Name
    [IO.File]::WriteAllBytes($msgPath, $manifest.Bytes)
    $r = Invoke-Tool $SshKeygen ('-Y sign -f ' + (Quote $signer) + ' -n ' + $Namespace + ' ' + (Quote $msgPath)) $null
    if ($r.Code -ne 0) { Stop-Signing 1 'sign_failed' ('ssh-keygen: ' + $r.Err.Trim()) }
    $sigPath = "$msgPath.sig"
    $why = Test-PinnedSignature $msgPath $sigPath $pinnedLine $work
    if ($null -ne $why) {
        Remove-Item -LiteralPath $sigPath -Force
        Stop-Signing 3 'wrong_key_rehearsal' $why
    }
    Remove-Item -LiteralPath "$otherKey.pub" -Force
    Write-Host ''
    Say 'verify_good' $script:GoodLine
    Say 'output_at' $work
    Say 'done_rehearsal'
}

function Invoke-Real {
    Say 'title_real'
    $singleLogon = Get-SingleLogonOn
    if ($singleLogon.Count -gt 0) { Stop-Signing 1 'single_logon_on' (' ' + ($singleLogon -join '; ')) }
    $ReleaseKeys = Read-ReleaseKeys $ReleaseKeyConf
    if ($ReleaseKeys -is [string]) { Stop-Signing 1 'conf_bad' $ReleaseKeys }
    $ReleaseKeys = @($ReleaseKeys)
    Assert-Tool $SshKeygen
    Assert-Tool $Pkcs11Tool
    Assert-Tool $Pkcs11Module
    # No token yet: it goes in only after the checks below (no login, no PIN).
    $early = Invoke-Tool $Pkcs11Tool ('--module ' + (Quote $Pkcs11Module) + ' -L') $null
    if ($early.Code -ne 0) { Stop-Signing 1 'sign_failed' ('pkcs11-tool -L: ' + $early.Err.Trim()) }
    if ([regex]::IsMatch($early.Out, '(?m)^\s*serial num\s*:\s*\S+\s*$')) { Stop-Signing 1 'token_early' }
    $inbox = Join-Path $SignRoot 'inbox'
    $outbox = Join-Path $SignRoot 'outbox'
    foreach ($dir in @($SignRoot, $PSScriptRoot, $inbox, $outbox)) { Assert-PlainFolder $dir }
    $manifest = Get-InboxManifest $inbox
    if ($null -eq $manifest) { Stop-Signing 1 'manifest_none' }
    $info = Test-Manifest $manifest.Bytes $manifest.Name
    if ($info -is [string]) { Stop-Signing 2 'manifest_bad' $info }
    $outManifest = Join-Path $outbox $manifest.Name
    $outSig = "$outManifest.sig"
    if ((Test-Path -LiteralPath $outManifest) -or (Test-Path -LiteralPath $outSig)) { Stop-Signing 1 'outbox_exists' }
    Say 'intro'
    Show-Manifest $info
    Confirm-OnGitHub $info
    # The token goes in only now, after the checks, and comes out right
    # after signing.
    Say 'insert_token'
    if ($null -eq [Console]::In.ReadLine()) { Stop-Signing 1 'cancelled' }

    # Which token is inserted: no login, no PIN.
    $list = Invoke-Tool $Pkcs11Tool ('--module ' + (Quote $Pkcs11Module) + ' -L') $null
    if ($list.Code -ne 0) { Stop-Signing 1 'sign_failed' ('pkcs11-tool -L: ' + $list.Err.Trim()) }
    $serials = @([regex]::Matches($list.Out, '(?m)^\s*serial num\s*:\s*(\S+)\s*$') | ForEach-Object { $_.Groups[1].Value })
    if ($serials.Count -eq 0) { Stop-Signing 1 'token_none' }
    if ($serials.Count -gt 1) { Stop-Signing 1 'token_many' }
    $key = @($ReleaseKeys | Where-Object { $_.TokenSerial -ceq $serials[0] })
    if ($key.Count -ne 1) { Stop-Signing 1 'token_unknown' }
    $key = $key[0]
    $keyBlob = Get-KeyBlob $key.PublicKey
    $modulus = Get-Rsa4096Modulus $keyBlob
    # A token that already counts failed PIN entries: one more could lock it.
    $flags = Get-TokenFlags $list.Out
    if ($flags -match 'user PIN (final try|locked)') { Stop-Signing 1 'pin_final_try' }
    if ($flags -match 'user PIN count low') { Say 'pin_count_low' }

    $work = New-WorkDir 'cretula-sign-'
    $tbs = Get-SignedData $manifest.Bytes
    $tbsPath = Join-Path $work 'signed-data.bin'
    $rawPath = Join-Path $work 'signature.bin'
    # signed-data.bin stays open here, read only, until the signature is
    # checked: other programs (pkcs11-tool) may read it, none may write,
    # rename or delete it.
    $tbsLock = Lock-NewFile $tbsPath $tbs
    if ($null -eq $tbsLock) { Stop-Signing 1 'data_changed_before' }
    try {
        # One PIN entry, one signature. pkcs11-tool gets the console as it
        # is: nothing is redirected, so its PIN prompt appears at once on
        # whichever stream it writes, and the PIN never passes through this
        # script.
        Say 'pin_prompt_note'
        $psi = New-Object Diagnostics.ProcessStartInfo
        $psi.FileName = $Pkcs11Tool
        $psi.Arguments = '--module ' + (Quote $Pkcs11Module) + ' --login --sign --mechanism SHA512-RSA-PKCS --id ' + $key.ObjectId +
            ' --input-file ' + (Quote $tbsPath) + ' --output-file ' + (Quote $rawPath)
        $psi.UseShellExecute = $false
        $p = [Diagnostics.Process]::Start($psi)
        $p.WaitForExit()
        if ($p.ExitCode -ne 0) {
            # No retry. The token flags (no login) say whether a PIN was wrong.
            $after = Invoke-Tool $Pkcs11Tool ('--module ' + (Quote $Pkcs11Module) + ' -L') $null
            if ((Get-TokenFlags $after.Out) -match 'user PIN (count low|final try|locked)') { Stop-Signing 1 'pin_error' }
            Stop-SignedUnknown $tbsPath $tbs 1 'sign_failed' ('pkcs11-tool exit ' + $p.ExitCode)
        }
        $sig = $null
        try { $sig = [IO.File]::ReadAllBytes($rawPath) } catch { Stop-SignedUnknown $tbsPath $tbs 1 'sign_failed' 'no signature file' }
        if ($sig.Length -ne 512) { Stop-SignedUnknown $tbsPath $tbs 1 'sign_failed' ('signature is ' + $sig.Length + ' bytes, expected 512') }

        # Made by the pinned release key, over these bytes? First the RSA
        # check itself.
        $rsa = New-Object Security.Cryptography.RSACryptoServiceProvider
        try {
            $params = New-Object Security.Cryptography.RSAParameters
            $params.Modulus = $modulus
            $params.Exponent = [byte[]](1, 0, 1)
            $rsa.ImportParameters($params)
            $ok = $rsa.VerifyData($tbs, 'SHA512', $sig)
        } finally { $rsa.Dispose() }
        if (-not $ok) { Stop-SignedUnknown $tbsPath $tbs 3 'wrong_key' 'RSA check against the pinned release key failed' }
    } finally { $tbsLock.Dispose() }

    $msgPath = Join-Path $work $manifest.Name
    $sigPath = "$msgPath.sig"
    [IO.File]::WriteAllBytes($msgPath, $manifest.Bytes)
    [IO.File]::WriteAllText($sigPath, (Get-RsaArmor $keyBlob $sig), $Ascii)
    $why = Test-PinnedSignature $msgPath $sigPath $key.PublicKey $work
    if ($null -ne $why) { Stop-SignedUnknown $tbsPath $tbs 3 'wrong_key' $why }

    Assert-PlainFolder $outbox
    $written = @()
    try {
        Write-NewFile $outManifest $manifest.Bytes
        $written += $outManifest
        Write-NewFile $outSig ([IO.File]::ReadAllBytes($sigPath))
        $written += $outSig
    } catch {
        foreach ($f in $written) { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue }
        Stop-Signing 1 'outbox_exists' (' ' + $_.Exception.Message)
    }
    Write-Host ''
    Say 'verify_good' $script:GoodLine
    Say 'output_at' $outSig
    Say 'done'
}

$script:GoodLine = ''
$script:Done = $false
try {
    if (-not $Rehearsal -and ($RehearsalInbox -or $RehearsalWrongSigner)) {
        Stop-Signing 1 'usage'
    }
    if ($Rehearsal) { Invoke-Rehearsal } else { Invoke-Real }
    $script:Done = $true
    exit 0
} finally {
    # Private keys always go; a work folder goes unless it is a finished
    # rehearsal (its public key, manifest and .sig are left to check).
    foreach ($f in $script:Cleanup) {
        if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue }
    }
    foreach ($d in $script:WorkDirs) {
        if (-not ($script:Done -and $Rehearsal) -and (Test-Path -LiteralPath $d)) {
            Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}
