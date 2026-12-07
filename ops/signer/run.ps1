<#
.SYNOPSIS
Fixed launcher in %USERPROFILE%\cretula-sign\bin\: takes the signer
scripts from main of cretula/cretula when they changed there, checks every
file in bin against bin\reviewed.sha256, then runs sign_release.ps1.

.DESCRIPTION
ASCII only. The desktop icon "Sign cretula release" (made by
install_signer.ps1) starts it:

    powershell -NoProfile -ExecutionPolicy Bypass -File %USERPROFILE%\cretula-sign\bin\run.ps1 [-Rehearsal]

It runs in the maintainer's everyday account, where AI assistants run too.
The hash checks keep bin equal to what main pins; they do not stop a
program in the same account, which can change bin and this file, or make
every line on the screen look as it should.

0. Before anything else: no module loads on its own
   ($PSModuleAutoLoadingPreference = 'None'), PSModulePath is only
   $PSHOME\Modules, Microsoft.PowerShell.Utility and .Management are
   imported from there by full path, and each cmdlet this file uses must be
   the cmdlet of its module (Get-Command); otherwise it stops. A module in
   the account's Documents\WindowsPowerShell\Modules is then never loaded.
1. Removes what an interrupted update may have left in bin (<name>.new for
   the three scripts and reviewed.sha256), then reads bin\reviewed.sha256
   (one line per file: <64 hex> <file name>, sha256sum style). It must list
   run.ps1, sign_release.ps1, messages.zh-TW.txt and, for real signing,
   release-key.conf, the owner's file with the release keys.
2. Update, unless -NoUpdate. Anonymous GET requests to api.github.com only:
   the commit main points at; the git blob SHA-1 of ops/signer/run.ps1,
   sign_release.ps1 and messages.zh-TW.txt in that commit (folder listing);
   and SIGNER_SCRIPTS_SHA256 in .github/workflows/release-candidate.yml of
   that commit, which pins the SHA-256 of the same three files (and of
   install_signer.ps1, which this file does not use). A file whose git
   blob SHA in bin differs from main's is downloaded from the same commit
   (contents API) into memory, and taken only if its git blob SHA is the
   one the listing gave and its SHA-256 the pinned one. Then each changed
   file is written as <name>.new and swapped in (one rename per file),
   reviewed.sha256 is rewritten the same way (the three files as pinned;
   every other line, such as the one for release-key.conf, as it was), and
   run.ps1 starts again with -NoUpdate. When the files already are main's
   but reviewed.sha256 is not (an update that stopped half way), only
   reviewed.sha256 is rewritten.
   Without an answer from GitHub (no network, the hourly limit of
   anonymous requests, an HTTP error) the screen says why and asks whether
   to go on with the files in bin; Enter cancels. When GitHub answers but a
   check fails, nothing is written and the run stops, with what the failed
   check means.
   release-key.conf is never updated. Keep the switch -NoUpdate in later
   versions: the run.ps1 that did the update starts the new one with it.
   The pin is in a workflow file so that changing a signer script also
   takes a change under .github/workflows/, which a token without the
   Workflows permission cannot push. Whoever can change main, workflow
   files included, can still change these scripts.
3. Prints the SHA-256 of each file and stops if any differs from
   reviewed.sha256, a listed file is missing, or bin holds anything that is
   not listed. Only files whose hash matches are read: the screen texts
   come from messages.zh-TW.txt once its hash matches; until then the few
   lines shown are English.
4. Prints release-key.conf line by line (public keys as SHA256
   fingerprints). It is only displayed here, never run; sign_release.ps1
   parses it as data. A rehearsal does not need it.
5. Runs sign_release.ps1.

Exit code: that of sign_release.ps1, or 1 when a check fails or the owner
cancels.
#>

[CmdletBinding()]
param([switch]$Rehearsal, [switch]$NoUpdate)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# A program in this account can put a module whose functions have the
# names of the cmdlets used here into a folder of PSModulePath (the
# account's Documents\WindowsPowerShell\Modules comes first), and
# PowerShell would load it on the first use of such a name, -NoProfile or
# not. So no module loads on its own, PSModulePath is only $PSHOME\Modules,
# the two modules used are imported from there by full path, and every
# command used below must be the cmdlet of the module named for it. This
# stops modules left in a folder; a program in the same account can still
# change this process or the screen in other ways (RELEASING.md, step 4).
$PSModuleAutoLoadingPreference = 'None'
$env:PSModulePath = [IO.Path]::Combine($PSHOME, 'Modules')
foreach ($lockModule in @('Microsoft.PowerShell.Utility', 'Microsoft.PowerShell.Management')) {
    Microsoft.PowerShell.Core\Import-Module -Name ([IO.Path]::Combine($PSHOME, 'Modules', $lockModule, $lockModule + '.psd1'))
}
$UsedCmdlets = @{
    'Microsoft.PowerShell.Core' = @('ForEach-Object', 'Set-StrictMode', 'Where-Object')
    'Microsoft.PowerShell.Utility' = @('Invoke-RestMethod', 'New-Object', 'Sort-Object', 'Write-Host')
    'Microsoft.PowerShell.Management' = @('Get-ChildItem', 'Get-Item', 'Join-Path', 'Remove-Item', 'Test-Path')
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

$bin = $PSScriptRoot
$listName = 'reviewed.sha256'
$confName = 'release-key.conf'
$messagesName = 'messages.zh-TW.txt'
$Managed = @('run.ps1', 'sign_release.ps1', $messagesName)
$Pinned = @($Managed) + @('install_signer.ps1')
$required = @($Managed)
if (-not $Rehearsal) { $required += $confName }
$ApiBase = 'https://api.github.com'
$Repo = 'cretula/cretula'
$SignerPath = 'ops/signer'
$PinPath = '.github/workflows/release-candidate.yml'
$MaxFileBytes = 1MB
$Utf8 = New-Object Text.UTF8Encoding $false
$Ascii = [Text.Encoding]::ASCII
$Msg = $null

function T([string]$key, [string]$english) {
    if ($null -ne $Msg -and $Msg.ContainsKey($key)) { return $Msg[$key] }
    return $english
}

function Stop-Run([string]$key, [string]$english, [string]$extra = '') {
    Write-Host ''
    Write-Host ((T $key $english) + $extra) -ForegroundColor Red
    exit 1
}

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

# Brings the three scripts in $dir to main's. Result 'current', 'repaired'
# (only reviewed.sha256 rewritten), 'updated' (files and reviewed.sha256
# written), 'unavailable' or 'refused' (nothing written), with Commit, Why
# and Code.
function Update-Signer([string]$dir, $reviewed) {
    $main = Get-MainSigner
    if ($main.Result -ne 'ok') { return $main }
    $new = @{}
    foreach ($n in $Managed) {
        $path = Join-Path $dir $n
        $local = $null
        if (Test-Path -LiteralPath $path -PathType Leaf) { $local = [IO.File]::ReadAllBytes($path) }
        if ($null -ne $local -and (Get-GitBlobSha $local) -ceq $main.Blobs[$n]) {
            if ((Get-Sha256Hex $local) -cne $main.Pins[$n]) { return (New-Outcome 'refused' "$SignerPath/$n on main does not have the SHA-256 pinned in $PinPath" 'not_pinned') }
            continue
        }
        $f = Read-GitHubFile $main.Commit "$SignerPath/$n"
        if ($f.Result -ne 'ok') { return $f }
        if ($f.Blob -cne $main.Blobs[$n]) { return (New-Outcome 'refused' "$SignerPath/${n}: the downloaded file is not the one the folder listing names" 'not_listed') }
        if ((Get-Sha256Hex $f.Bytes) -cne $main.Pins[$n]) { return (New-Outcome 'refused' "$SignerPath/$n on main does not have the SHA-256 pinned in $PinPath" 'not_pinned') }
        $new[$n] = $f.Bytes
    }
    $o = New-Outcome 'current' ''
    $o.Commit = $main.Commit
    $map = @{}
    foreach ($n in @($reviewed.Keys)) { if ($Managed -cnotcontains $n) { $map[$n] = $reviewed[$n] } }
    foreach ($n in $Managed) { $map[$n] = $main.Pins[$n] }
    if ($new.Count -eq 0) {
        $stale = @($Managed | Where-Object { -not $reviewed.ContainsKey($_) -or $reviewed[$_] -cne $main.Pins[$_] })
        if ($stale.Count -eq 0) { return $o }
        Write-Reviewed $dir $map
        $o.Result = 'repaired'
        return $o
    }
    foreach ($n in $Managed) {
        if ($new.ContainsKey($n)) { Write-FileSwap (Join-Path $dir $n) $new[$n] }
    }
    Write-Reviewed $dir $map
    $o.Result = 'updated'
    return $o
}

# What the screen does with an update result: 'restart', 'go', or a stop.
# No answer from GitHub asks first; Enter cancels.
function Confirm-Update($u) {
    if ($u.Result -eq 'updated') {
        Write-Host ((T 'update_done' 'Signer scripts updated from GitHub main; starting again with them. main: ') + $u.Commit) -ForegroundColor Green
        return 'restart'
    }
    if ($u.Result -eq 'current') {
        Write-Host ((T 'update_current' 'Signer scripts are those on GitHub main. main: ') + $u.Commit)
        return 'go'
    }
    if ($u.Result -eq 'repaired') {
        Write-Host ((T 'update_repaired' 'An earlier update had stopped half way; the record of hashes is fixed. main: ') + $u.Commit) -ForegroundColor Yellow
        return 'go'
    }
    if ($u.Result -eq 'refused') {
        Write-Host ''
        Write-Host (T ('update_refused_' + $u.Code) 'The signer scripts on GitHub failed a check.') -ForegroundColor Red
        Stop-Run 'update_refused' 'STOP: nothing was updated or signed. Pull the hardware token out. Do not hand this failure to the GM or another AI; find out yourself what happened (RELEASING.md, "If the signing screen shows a failure it cannot explain"). ' $u.Why
    }
    if ($u.Code -eq 'limit') {
        Write-Host (T 'update_limit' 'GitHub refused more anonymous requests from this network for now (60 an hour, other programs on this network count too).') -ForegroundColor Yellow
    }
    Write-Host ((T 'update_offline' 'Could not ask GitHub whether the signer scripts are current: ') + $u.Why) -ForegroundColor Yellow
    Write-Host (T 'ask_update_offline' 'Type y and Enter to go on with the signer scripts already here; Enter alone cancels.')
    $answer = [Console]::In.ReadLine()
    if ($null -eq $answer -and $Rehearsal) { return 'go' }
    if ($null -eq $answer -or $answer.Trim() -cne 'y') { Stop-Run 'cancelled' 'Cancelled; nothing was signed.' }
    return 'go'
}

# ---------------------------------------------------------------- main

$item = Get-Item -LiteralPath $bin -Force
if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
    Stop-Run 'folder_bad' 'STOP: the program folder is a link, not a plain folder: ' $bin
}
Remove-SwapLeftovers $bin

$listPath = Join-Path $bin $listName
$reviewed = Read-Reviewed $listPath
if ($null -eq $reviewed) {
    Stop-Run 'hash_list_bad' 'STOP: reviewed.sha256 is missing or malformed.'
}
foreach ($name in $required) {
    if (-not $reviewed.ContainsKey($name)) {
        Stop-Run 'hash_list_bad' 'STOP: reviewed.sha256 is missing or malformed.'
    }
}

# The screen texts are used only once their own hash matches.
$messagesPath = Join-Path $bin $messagesName
if ((Test-Path -LiteralPath $messagesPath -PathType Leaf) -and (Get-FileSha256 $messagesPath) -ceq $reviewed[$messagesName]) {
    $Msg = @{}
    foreach ($line in [IO.File]::ReadAllLines($messagesPath, $Utf8)) {
        $eq = $line.IndexOf('=')
        if ($line -ne '' -and -not $line.StartsWith('#') -and $eq -gt 0) { $Msg[$line.Substring(0, $eq)] = $line.Substring($eq + 1) }
    }
}

if (-not $NoUpdate) {
    Write-Host (T 'update_checking' 'Checking main on GitHub for newer signer scripts (read only, no sign-in) ...')
    $next = Confirm-Update (Update-Signer $bin $reviewed)
    Write-Host ''
    if ($next -eq 'restart') {
        $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $bin 'run.ps1'), '-NoUpdate')
        if ($Rehearsal) { $argList += '-Rehearsal' }
        & (Join-Path $PSHOME 'powershell.exe') @argList
        exit $LASTEXITCODE
    }
    $reviewed = Read-Reviewed $listPath
    if ($null -eq $reviewed) { Stop-Run 'hash_list_bad' 'STOP: reviewed.sha256 is missing or malformed.' }
}

# Hash every listed file.
$actual = @{}
foreach ($name in $reviewed.Keys) {
    $path = Join-Path $bin $name
    if (Test-Path -LiteralPath $path -PathType Leaf) { $actual[$name] = Get-FileSha256 $path }
}

Write-Host (T 'hash_title' 'SHA-256 of each file:')
$bad = @()
foreach ($name in ($reviewed.Keys | Sort-Object)) {
    if ($actual.ContainsKey($name)) {
        $mark = 'MISMATCH'
        if ($actual[$name] -ceq $reviewed[$name]) { $mark = 'ok' }
        Write-Host ('  {0}  {1}  {2}' -f $actual[$name], $name, $mark)
        if ($mark -ne 'ok') { $bad += $name }
    } else {
        Write-Host ('  {0}  {1}  {2}' -f ('-' * 64), $name, 'MISSING')
        $bad += $name
    }
}
if ($bad.Count -gt 0) {
    Stop-Run 'hash_mismatch' 'STOP: a file differs from its recorded hash: ' ($bad -join ', ')
}
$extra = @(Get-ChildItem -LiteralPath $bin -Force | Where-Object { $_.Name -ne $listName -and -not $reviewed.ContainsKey($_.Name) } | ForEach-Object { $_.Name })
if ($extra.Count -gt 0) {
    Stop-Run 'hash_unlisted' 'STOP: bin holds files that are not in reviewed.sha256: ' ($extra -join ', ')
}
Write-Host (T 'hash_ok' 'All hashes match the recorded values.')
Write-Host ''

# release-key.conf, shown for the record. Only printed: its hash matched
# above, and sign_release.ps1 parses it as data.
if ($actual.ContainsKey($confName)) {
    Write-Host (T 'conf_title' 'release-key.conf (public keys as fingerprints):')
    foreach ($line in [IO.File]::ReadAllLines((Join-Path $bin $confName), [Text.Encoding]::ASCII)) {
        $shown = $line
        $m = [regex]::Match($line, '^(key[0-9]+\.pubkey)=\s*(\S+)\s+(\S+)')
        if ($m.Success) {
            try {
                $blob = [Convert]::FromBase64String($m.Groups[3].Value)
                $h = [Security.Cryptography.SHA256]::Create()
                try { $fp = [Convert]::ToBase64String($h.ComputeHash($blob)).TrimEnd('=') } finally { $h.Dispose() }
                $shown = '{0}={1} SHA256:{2}' -f $m.Groups[1].Value, $m.Groups[2].Value, $fp
            } catch {
                $shown = $m.Groups[1].Value + '=(not a public key)'
            }
        }
        Write-Host ('  ' + $shown)
    }
    Write-Host ((T 'conf_hash' 'SHA-256 of release-key.conf: ') + $actual[$confName])
    Write-Host ''
}

& (Join-Path $bin 'sign_release.ps1') -Rehearsal:$Rehearsal
exit $LASTEXITCODE
