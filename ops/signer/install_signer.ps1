<#
.SYNOPSIS
One-time setup in the signing account: puts the signer scripts from main of
cretula/cretula into C:\cretula-sign\bin\ and makes the desktop icon
"Sign cretula release". Started by double-clicking install_signer.cmd.

.DESCRIPTION
ASCII only. Anonymous GET requests to api.github.com only, with the same
checks as the update in run.ps1: the commit main points at; the git blob
SHA-1 of ops/signer/run.ps1, sign_release.ps1 and messages.zh-TW.txt in that
commit (folder listing); SIGNER_SCRIPTS_SHA256 in
.github/workflows/release-candidate.yml of that commit. Each file is
downloaded from that commit (contents API) and taken only if its git blob
SHA is the listing's and its SHA-256 the pinned one; any failure writes
nothing. Then the three files are written to bin and bin\reviewed.sha256 is
written: the three files as they are now, and every other line of the old
reviewed.sha256 whose file is still in bin (release-key.conf keeps the hash
the owner recorded). A release-key.conf in bin with no line yet gets one for
its current content. release-key.conf itself is never written here.

This file reaches the signing account through C:\cretula-sign\inbox, which
the working account can write. Running it once means trusting that copy;
after that, run.ps1 takes the scripts from GitHub only.

The functions shared with run.ps1 are copies of the ones there
(ops/signer/test_signer.ps1 checks that they are the same text).

Exit code: 0 installed, 1 not installed.
#>

[CmdletBinding()]
param()

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$SignRoot = 'C:\cretula-sign'
$bin = Join-Path $SignRoot 'bin'
$listName = 'reviewed.sha256'
$confName = 'release-key.conf'
$Managed = @('run.ps1', 'sign_release.ps1', 'messages.zh-TW.txt')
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

function New-Outcome([string]$result, [string]$why) {
    return @{ Result = $result; Why = $why; Commit = ''; Bytes = $null; Blob = ''; Blobs = @{}; Pins = $null }
}

# The bytes of $path in $commit from the contents API, checked against the
# git blob SHA in the same answer. Result 'ok' (Bytes, Blob), 'refused' or
# 'unavailable'.
function Read-GitHubFile([string]$commit, [string]$path) {
    $r = Invoke-GitHubGet "/repos/$Repo/contents/${path}?ref=$commit"
    if ($r.Status -eq 404) { return (New-Outcome 'refused' "main has no $path") }
    if ($r.Status -ne 200) { return (New-Outcome 'unavailable' (Get-GitHubWhy $r $path)) }
    $b = $r.Body
    $sha = Get-Prop $b 'sha'
    $size = Get-Prop $b 'size'
    $content = Get-Prop $b 'content'
    if ((Get-Prop $b 'type') -cne 'file' -or (Get-Prop $b 'encoding') -cne 'base64' -or -not ($sha -is [string]) -or $sha -cnotmatch '^[0-9a-f]{40}$' -or
        -not ($size -is [int] -or $size -is [long]) -or $size -lt 0 -or $size -gt $MaxFileBytes -or -not ($content -is [string])) {
        return (New-Outcome 'refused' "the answer for $path is not a file of at most $MaxFileBytes bytes")
    }
    try { $bytes = [Convert]::FromBase64String($content) } catch { return (New-Outcome 'refused' "the content of $path is not Base64") }
    if ($bytes.Length -ne $size) { return (New-Outcome 'refused' "$path has $($bytes.Length) bytes, GitHub says $size") }
    if ((Get-GitBlobSha $bytes) -cne $sha) { return (New-Outcome 'refused' "the content of $path does not have the blob SHA GitHub gave for it") }
    $o = New-Outcome 'ok' ''
    $o.Bytes = $bytes
    $o.Blob = $sha
    return $o
}

# SIGNER_SCRIPTS_SHA256 from the workflow file: name -> SHA-256 for each of
# the three files, or a string saying why not.
function Get-SignerPins([byte[]]$bytes) {
    $text = $Ascii.GetString($bytes)
    $pins = @{}
    foreach ($m in [regex]::Matches($text, '(?m)^[ \t]*([0-9a-f]{64})  ops/signer/([A-Za-z0-9._-]+)[ \t]*\r?$')) {
        $name = $m.Groups[2].Value
        if ($Managed -cnotcontains $name) { return "$PinPath pins ops/signer/$name, which is not a signer script" }
        if ($pins.ContainsKey($name)) { return "$PinPath pins ops/signer/$name twice" }
        $pins[$name] = $m.Groups[1].Value
    }
    foreach ($n in $Managed) {
        if (-not $pins.ContainsKey($n)) { return "$PinPath does not pin ops/signer/$n" }
    }
    return $pins
}

# What main holds: Result 'ok' with Commit, Blobs (name -> git blob SHA)
# and Pins (name -> SHA-256); otherwise 'refused' or 'unavailable' with Why.
function Get-MainSigner {
    $r = Invoke-GitHubGet "/repos/$Repo/branches/main"
    if ($r.Status -ne 200) { return (New-Outcome 'unavailable' (Get-GitHubWhy $r 'branch main')) }
    $commit = Get-Prop (Get-Prop $r.Body 'commit') 'sha'
    if (-not ($commit -is [string]) -or $commit -cnotmatch '^[0-9a-f]{40}$') { return (New-Outcome 'unavailable' 'the answer for branch main names no commit') }
    $l = Invoke-GitHubGet "/repos/$Repo/contents/${SignerPath}?ref=$commit"
    if ($l.Status -eq 404) { return (New-Outcome 'refused' "main ($commit) has no $SignerPath") }
    if ($l.Status -ne 200) { return (New-Outcome 'unavailable' (Get-GitHubWhy $l $SignerPath)) }
    $entries = @(@($l.Body) | Where-Object { $null -ne $_ })
    $o = New-Outcome 'ok' ''
    $o.Commit = $commit
    foreach ($n in $Managed) {
        $e = @($entries | Where-Object { [string](Get-Prop $_ 'name') -ceq $n })
        if ($e.Count -ne 1 -or (Get-Prop $e[0] 'type') -cne 'file' -or [string](Get-Prop $e[0] 'sha') -cnotmatch '^[0-9a-f]{40}$') {
            return (New-Outcome 'refused' "main ($commit) has no file $SignerPath/$n")
        }
        $o.Blobs[$n] = [string](Get-Prop $e[0] 'sha')
    }
    $w = Read-GitHubFile $commit $PinPath
    if ($w.Result -ne 'ok') { return $w }
    $pins = Get-SignerPins $w.Bytes
    if ($pins -is [string]) { return (New-Outcome 'refused' $pins) }
    $o.Pins = $pins
    return $o
}

# Writes main's three scripts and reviewed.sha256 into $dir. Result
# 'installed' with Commit and ConfAdded, or 'refused' / 'unavailable' with
# Why (nothing written).
function Install-Signer([string]$dir) {
    $main = Get-MainSigner
    if ($main.Result -ne 'ok') { return $main }
    $new = @{}
    foreach ($n in $Managed) {
        $f = Read-GitHubFile $main.Commit "$SignerPath/$n"
        if ($f.Result -ne 'ok') { return $f }
        if ($f.Blob -cne $main.Blobs[$n]) { return (New-Outcome 'refused' "$SignerPath/${n}: the downloaded file is not the one the folder listing names") }
        if ((Get-Sha256Hex $f.Bytes) -cne $main.Pins[$n]) { return (New-Outcome 'refused' "$SignerPath/$n on main does not have the SHA-256 pinned in $PinPath") }
        $new[$n] = $f.Bytes
    }
    $old = Read-Reviewed (Join-Path $dir $listName)
    if ($null -eq $old) { $old = @{} }
    foreach ($n in $Managed) { [IO.File]::WriteAllBytes((Join-Path $dir $n), $new[$n]) }
    $lines = @()
    foreach ($n in (@($old.Keys) | Sort-Object)) {
        if ($Managed -cnotcontains $n -and (Test-Path -LiteralPath (Join-Path $dir $n) -PathType Leaf)) { $lines += ($old[$n] + '  ' + $n) }
    }
    $confAdded = $false
    $conf = Join-Path $dir $confName
    if (-not $old.ContainsKey($confName) -and (Test-Path -LiteralPath $conf -PathType Leaf)) {
        $lines += ((Get-FileSha256 $conf) + '  ' + $confName)
        $confAdded = $true
    }
    foreach ($n in $Managed) { $lines += ((Get-FileSha256 (Join-Path $dir $n)) + '  ' + $n) }
    [IO.File]::WriteAllText((Join-Path $dir $listName), (($lines -join "`n") + "`n"), $Ascii)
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

$code = 1
try {
    Write-Host ''
    Write-Host '  Installing the cretula signer scripts from GitHub main (read only, no sign-in) ...'
    Write-Host ''
    if (-not (Test-PlainFolder $SignRoot) -or -not (Test-PlainFolder $bin)) {
        Write-Host ('  STOPPED: ' + $bin + ' is missing or is not a plain folder. Nothing was installed.') -ForegroundColor Red
    } else {
        $r = Install-Signer $bin
        if ($r.Result -ne 'installed') {
            Write-Host ('  STOPPED: nothing was installed. ' + $r.Why) -ForegroundColor Red
        } else {
            New-SignerShortcut $bin
            Write-Host ('  Installed from main ' + $r.Commit + '.') -ForegroundColor Green
            Write-Host '  Desktop icon: "Sign cretula release".' -ForegroundColor Green
            if ($r.ConfAdded) { Write-Host '  release-key.conf had no recorded hash; its current hash was recorded.' -ForegroundColor Yellow }
            Write-Host ''
            Write-Host '  Done. Sign out of this account.'
            $code = 0
        }
    }
} catch {
    Write-Host ('  STOPPED: ' + $_.Exception.Message) -ForegroundColor Red
}
Write-Host ''
exit $code
