<#
.SYNOPSIS
One-time setup in the maintainer's everyday Windows account: makes the
plain folders %USERPROFILE%\cretula-sign\ with bin, inbox and outbox, puts
the signer scripts from main of cretula/cretula into bin and makes the
desktop icon "Sign cretula release".

.DESCRIPTION
ASCII only. It is started by the one-line command in the comments of
.github/workflows/release-candidate.yml, run in Windows PowerShell in that
account (the AI assistant may run it). That command reads the commit main
points at, downloads this file from that commit to %TEMP%, and runs it with
-Commit <that commit> only if its SHA-256 is the one pinned for
ops/signer/install_signer.ps1 in SIGNER_SCRIPTS_SHA256 of the same commit.
So the setup, like the later updates, rests on main and on the pins that
only a change under .github/workflows/ can move. Programs in the same
account can change the installed files afterwards; the pins keep a change
on main that does not touch .github/workflows/ from reaching bin.

Anonymous GET requests to api.github.com only, with the same checks as the
update in run.ps1: the commit main points at (it must still be -Commit);
the git blob SHA-1 of ops/signer/run.ps1, sign_release.ps1 and
messages.zh-TW.txt in that commit (folder listing); SIGNER_SCRIPTS_SHA256
in .github/workflows/release-candidate.yml of that commit. Each file is
downloaded from that commit (contents API) and taken only if its git blob
SHA is the listing's and its SHA-256 the pinned one; any failure writes
nothing. Then the three files are written to bin (each through <name>.new
and one rename) and bin\reviewed.sha256 is written: the three files as
pinned, and every other line of the old reviewed.sha256 whose file is
still in bin (release-key.conf keeps the hash the owner recorded). A
release-key.conf in bin with no line yet gets one for its current content.
release-key.conf itself is never written here.

release-key.conf (the release keys of the tokens, public data) is put into
bin by hand; run the command again afterwards so that its hash is recorded
(RELEASING.md, "The signing scripts").

The functions shared with run.ps1 are copies of the ones there
(ops/signer/test_signer.ps1 checks that they are the same text).

Exit code: 0 installed, 1 not installed.
#>

[CmdletBinding()]
param([string]$Commit = '')

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$SignRoot = Join-Path $env:USERPROFILE 'cretula-sign'
$bin = Join-Path $SignRoot 'bin'
$listName = 'reviewed.sha256'
$confName = 'release-key.conf'
$messagesName = 'messages.zh-TW.txt'
$Managed = @('run.ps1', 'sign_release.ps1', $messagesName)
$Pinned = @($Managed) + @('install_signer.ps1')
$ApiBase = 'https://api.github.com'
$Repo = 'cretula/cretula'
$SignerPath = 'ops/signer'
$PinPath = '.github/workflows/release-candidate.yml'
$MaxFileBytes = 1MB
$Ascii = [Text.Encoding]::ASCII
$ShortcutName = 'Sign cretula release.lnk'

function Get-Hex([byte[]]$bytes) {
    $sb = New-Object Text.StringBuilder ($bytes.Length * 2)
    foreach ($b in $bytes) { [void]$sb.Append($b.ToString('x2')) }
    return $sb.ToString()
}

function Get-Sha256Hex([byte[]]$bytes) {
    $h = [Security.Cryptography.SHA256]::Create()
    try { return Get-Hex ($h.ComputeHash($bytes)) } finally { $h.Dispose() }
}

function Get-FileSha256([string]$path) {
    return Get-Sha256Hex ([IO.File]::ReadAllBytes($path))
}

# The SHA-1 git gives a file's content: SHA-1 of "blob <length>\0" + bytes.
function Get-GitBlobSha([byte[]]$bytes) {
    $head = $Ascii.GetBytes('blob ' + $bytes.Length + [char]0)
    $all = New-Object byte[] ($head.Length + $bytes.Length)
    [Array]::Copy($head, 0, $all, 0, $head.Length)
    [Array]::Copy($bytes, 0, $all, $head.Length, $bytes.Length)
    $h = [Security.Cryptography.SHA1]::Create()
    try { return Get-Hex ($h.ComputeHash($all)) } finally { $h.Dispose() }
}

# reviewed.sha256 as name -> lowercase hex, or $null when it is missing or
# malformed.
function Read-Reviewed([string]$path) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return $null }
    $map = @{}
    foreach ($line in [IO.File]::ReadAllLines($path)) {
        if ($line.Trim() -eq '') { continue }
        $m = [regex]::Match($line.Trim(), '^([0-9A-Fa-f]{64}) [ *]?([A-Za-z0-9._-]+)$')
        if (-not $m.Success -or $map.ContainsKey($m.Groups[2].Value)) { return $null }
        $map[$m.Groups[2].Value] = $m.Groups[1].Value.ToLowerInvariant()
    }
    return $map
}

# Writes $bytes to $path through <path>.new and one rename, so $path holds
# either the old or the new content, never a part.
function Write-FileSwap([string]$path, [byte[]]$bytes) {
    $tmp = $path + '.new'
    [IO.File]::WriteAllBytes($tmp, $bytes)
    if (Test-Path -LiteralPath $path -PathType Leaf) { [IO.File]::Replace($tmp, $path, [NullString]::Value) } else { [IO.File]::Move($tmp, $path) }
}

# reviewed.sha256 from name -> hex, sorted by name.
function Write-Reviewed([string]$dir, $map) {
    $lines = foreach ($n in (@($map.Keys) | Sort-Object)) { $map[$n] + '  ' + $n }
    Write-FileSwap (Join-Path $dir $listName) ($Ascii.GetBytes((@($lines) -join "`n") + "`n"))
}

# Deletes the <name>.new files an interrupted update can leave in $dir.
function Remove-SwapLeftovers([string]$dir) {
    foreach ($n in @($Managed) + @($listName)) {
        $p = Join-Path $dir ($n + '.new')
        if (Test-Path -LiteralPath $p -PathType Leaf) { Remove-Item -LiteralPath $p -Force }
    }
}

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

# Code says what kind of answer it is, for the screen: 'limit' (HTTP 403 or
# 429), 'network', 'http', or for a refusal 'no_signer', 'not_listed',
# 'not_pinned', 'bad_answer'.
function New-Outcome([string]$result, [string]$why, [string]$code = '') {
    return @{ Result = $result; Why = $why; Code = $code; Commit = ''; Bytes = $null; Blob = ''; Blobs = @{}; Pins = $null }
}

function New-NoAnswer($r, [string]$what) {
    $code = 'http'
    if ($r.Status -eq 0) { $code = 'network' }
    if ($r.Status -eq 403 -or $r.Status -eq 429) { $code = 'limit' }
    return (New-Outcome 'unavailable' (Get-GitHubWhy $r $what) $code)
}

# The bytes of $path in $commit from the contents API, checked against the
# git blob SHA in the same answer. Result 'ok' (Bytes, Blob), 'refused' or
# 'unavailable'.
function Read-GitHubFile([string]$commit, [string]$path) {
    $r = Invoke-GitHubGet "/repos/$Repo/contents/${path}?ref=$commit"
    if ($r.Status -eq 404) { return (New-Outcome 'refused' "main has no $path" 'no_signer') }
    if ($r.Status -ne 200) { return (New-NoAnswer $r $path) }
    $b = $r.Body
    $sha = Get-Prop $b 'sha'
    $size = Get-Prop $b 'size'
    $content = Get-Prop $b 'content'
    if ((Get-Prop $b 'type') -cne 'file' -or (Get-Prop $b 'encoding') -cne 'base64' -or -not ($sha -is [string]) -or $sha -cnotmatch '^[0-9a-f]{40}$' -or
        -not ($size -is [int] -or $size -is [long]) -or $size -lt 0 -or $size -gt $MaxFileBytes -or -not ($content -is [string])) {
        return (New-Outcome 'refused' "the answer for $path is not a file of at most $MaxFileBytes bytes" 'bad_answer')
    }
    try { $bytes = [Convert]::FromBase64String($content) } catch { return (New-Outcome 'refused' "the content of $path is not Base64" 'bad_answer') }
    if ($bytes.Length -ne $size) { return (New-Outcome 'refused' "$path has $($bytes.Length) bytes, GitHub says $size" 'bad_answer') }
    if ((Get-GitBlobSha $bytes) -cne $sha) { return (New-Outcome 'refused' "the content of $path does not have the blob SHA GitHub gave for it" 'not_listed') }
    $o = New-Outcome 'ok' ''
    $o.Bytes = $bytes
    $o.Blob = $sha
    return $o
}

# SIGNER_SCRIPTS_SHA256 from the workflow file: name -> SHA-256 for each
# file in $Pinned, or a string saying why not.
function Get-SignerPins([byte[]]$bytes) {
    $text = $Ascii.GetString($bytes)
    $pins = @{}
    foreach ($m in [regex]::Matches($text, '(?m)^[ \t]*([0-9a-f]{64})  ops/signer/([A-Za-z0-9._-]+)[ \t]*\r?$')) {
        $name = $m.Groups[2].Value
        if ($Pinned -cnotcontains $name) { return "$PinPath pins ops/signer/$name, which is not a signer script" }
        if ($pins.ContainsKey($name)) { return "$PinPath pins ops/signer/$name twice" }
        $pins[$name] = $m.Groups[1].Value
    }
    foreach ($n in $Pinned) {
        if (-not $pins.ContainsKey($n)) { return "$PinPath does not pin ops/signer/$n" }
    }
    return $pins
}

# What main holds: Result 'ok' with Commit, Blobs (name -> git blob SHA)
# and Pins (name -> SHA-256); otherwise 'refused' or 'unavailable' with Why.
# The branch is read by its full name (heads/main), so a tag called main
# is never taken for it.
function Get-MainSigner {
    $r = Invoke-GitHubGet "/repos/$Repo/branches/main"
    if ($r.Status -ne 200) { return (New-NoAnswer $r 'branch main') }
    $commit = Get-Prop (Get-Prop $r.Body 'commit') 'sha'
    if (-not ($commit -is [string]) -or $commit -cnotmatch '^[0-9a-f]{40}$') { return (New-Outcome 'unavailable' 'the answer for branch main names no commit' 'http') }
    $l = Invoke-GitHubGet "/repos/$Repo/contents/${SignerPath}?ref=$commit"
    if ($l.Status -eq 404) { return (New-Outcome 'refused' "main ($commit) has no $SignerPath" 'no_signer') }
    if ($l.Status -ne 200) { return (New-NoAnswer $l $SignerPath) }
    $entries = @(@($l.Body) | Where-Object { $null -ne $_ })
    $o = New-Outcome 'ok' ''
    $o.Commit = $commit
    foreach ($n in $Managed) {
        $e = @($entries | Where-Object { [string](Get-Prop $_ 'name') -ceq $n })
        if ($e.Count -ne 1 -or (Get-Prop $e[0] 'type') -cne 'file' -or [string](Get-Prop $e[0] 'sha') -cnotmatch '^[0-9a-f]{40}$') {
            return (New-Outcome 'refused' "main ($commit) has no file $SignerPath/$n" 'no_signer')
        }
        $o.Blobs[$n] = [string](Get-Prop $e[0] 'sha')
    }
    $w = Read-GitHubFile $commit $PinPath
    if ($w.Result -ne 'ok') { return $w }
    $pins = Get-SignerPins $w.Bytes
    if ($pins -is [string]) { return (New-Outcome 'refused' $pins 'not_pinned') }
    $o.Pins = $pins
    return $o
}

# Writes main's three scripts and reviewed.sha256 into $dir. Result
# 'installed' with Commit and ConfAdded, or 'refused' / 'unavailable' with
# Why (nothing written). $commit, when given, must still be main's.
function Install-Signer([string]$dir, [string]$commit) {
    $main = Get-MainSigner
    if ($main.Result -ne 'ok') { return $main }
    if ($commit -and $main.Commit -cne $commit) {
        return (New-Outcome 'refused' "main moved from $commit to $($main.Commit) after the command started; run the command again" 'moved')
    }
    $new = @{}
    foreach ($n in $Managed) {
        $f = Read-GitHubFile $main.Commit "$SignerPath/$n"
        if ($f.Result -ne 'ok') { return $f }
        if ($f.Blob -cne $main.Blobs[$n]) { return (New-Outcome 'refused' "$SignerPath/${n}: the downloaded file is not the one the folder listing names" 'not_listed') }
        if ((Get-Sha256Hex $f.Bytes) -cne $main.Pins[$n]) { return (New-Outcome 'refused' "$SignerPath/$n on main does not have the SHA-256 pinned in $PinPath" 'not_pinned') }
        $new[$n] = $f.Bytes
    }
    Remove-SwapLeftovers $dir
    $old = Read-Reviewed (Join-Path $dir $listName)
    if ($null -eq $old) { $old = @{} }
    foreach ($n in $Managed) { Write-FileSwap (Join-Path $dir $n) $new[$n] }
    $map = @{}
    foreach ($n in @($old.Keys)) {
        if ($Managed -cnotcontains $n -and (Test-Path -LiteralPath (Join-Path $dir $n) -PathType Leaf)) { $map[$n] = $old[$n] }
    }
    $confAdded = $false
    $conf = Join-Path $dir $confName
    if (-not $old.ContainsKey($confName) -and (Test-Path -LiteralPath $conf -PathType Leaf)) {
        $map[$confName] = Get-FileSha256 $conf
        $confAdded = $true
    }
    foreach ($n in $Managed) { $map[$n] = $main.Pins[$n] }
    Write-Reviewed $dir $map
    $o = New-Outcome 'installed' ''
    $o.Commit = $main.Commit
    $o['ConfAdded'] = $confAdded
    return $o
}

function New-SignerShortcut([string]$dir) {
    $desktop = [Environment]::GetFolderPath('Desktop')
    $shell = New-Object -ComObject WScript.Shell
    $link = $shell.CreateShortcut((Join-Path $desktop $ShortcutName))
    $link.TargetPath = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $link.Arguments = '-NoProfile -ExecutionPolicy Bypass -NoExit -File "' + (Join-Path $dir 'run.ps1') + '"'
    $link.WorkingDirectory = $dir
    $link.Save()
}

function Test-PlainFolder([string]$path) {
    if (-not (Test-Path -LiteralPath $path -PathType Container)) { return $false }
    $item = Get-Item -LiteralPath $path -Force
    return -not ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)
}

# Makes $root and its bin, inbox and outbox where they are missing. $null
# when all four are plain folders afterwards, otherwise the first that is
# not (a file, a link or a junction by that name is left alone).
function Initialize-SignFolders([string]$root) {
    foreach ($d in @($root, (Join-Path $root 'bin'), (Join-Path $root 'inbox'), (Join-Path $root 'outbox'))) {
        if (-not (Test-Path -LiteralPath $d)) { [void](New-Item -ItemType Directory -Path $d) }
        if (-not (Test-PlainFolder $d)) { return $d }
    }
    return $null
}

$code = 1
try {
    Write-Host ''
    Write-Host '  Installing the cretula signer scripts from GitHub main (read only, no sign-in) ...'
    Write-Host ''
    $badFolder = Initialize-SignFolders $SignRoot
    if ($null -ne $badFolder) {
        Write-Host ('  STOPPED: ' + $badFolder + ' is not a plain folder. Nothing was installed.') -ForegroundColor Red
    } else {
        $r = Install-Signer $bin $Commit
        if ($r.Result -ne 'installed') {
            Write-Host ('  STOPPED: nothing was installed. ' + $r.Why) -ForegroundColor Red
        } else {
            New-SignerShortcut $bin
            Write-Host ('  Installed from main ' + $r.Commit + '.') -ForegroundColor Green
            Write-Host '  Desktop icon: "Sign cretula release".' -ForegroundColor Green
            if ($r.ConfAdded) { Write-Host '  release-key.conf had no recorded hash; its current hash was recorded.' -ForegroundColor Yellow }
            if (-not (Test-Path -LiteralPath (Join-Path $bin $confName) -PathType Leaf)) {
                Write-Host ('  ' + $bin + ' has no release-key.conf yet: put it there and run this command again before the first real signing.') -ForegroundColor Yellow
            }
            Write-Host ('  Lists to sign go into ' + (Join-Path $SignRoot 'inbox') + ', signatures come out in ' + (Join-Path $SignRoot 'outbox') + '.')
            Write-Host ''
            Write-Host '  Done.'
            $code = 0
        }
    }
} catch {
    Write-Host ('  STOPPED: ' + $_.Exception.Message) -ForegroundColor Red
}
Write-Host ''
exit $code
