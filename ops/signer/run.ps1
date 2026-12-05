<#
.SYNOPSIS
Fixed launcher in C:\cretula-sign\bin\: checks every file in bin against
bin\reviewed.sha256, then runs sign_release.ps1.

.DESCRIPTION
ASCII only. reviewed.sha256 is written by the owner from the values on paper
(one line per file: <64 hex> <file name>, sha256sum style; it must list
run.ps1, sign_release.ps1, messages.zh-TW.txt and, for real signing,
release-key.conf, the owner's file with the release keys). Before every run
this prints the SHA-256 of each file so the owner can compare it with the
paper too, and stops if any hash differs, a listed file is missing, or bin
holds anything that is not listed. Then it prints release-key.conf line by
line (public keys as SHA256 fingerprints) for the owner to compare with the
paper. Only after the hash check are the screen texts read from
messages.zh-TW.txt; until then the few lines shown are English.
release-key.conf is only displayed here, never run; sign_release.ps1 parses
it as data. A rehearsal does not need it.

    powershell -NoProfile -ExecutionPolicy Bypass -File C:\cretula-sign\bin\run.ps1 [-Rehearsal]

Exit code: that of sign_release.ps1, or 1 when the check fails.
#>

[CmdletBinding()]
param([switch]$Rehearsal)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$bin = $PSScriptRoot
$listName = 'reviewed.sha256'
$confName = 'release-key.conf'
$required = @('run.ps1', 'sign_release.ps1', 'messages.zh-TW.txt')
if (-not $Rehearsal) { $required += $confName }
$Utf8 = New-Object Text.UTF8Encoding $false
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

function Get-FileSha256([string]$path) {
    $h = [Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [IO.File]::ReadAllBytes($path)
        $sb = New-Object Text.StringBuilder 64
        foreach ($b in $h.ComputeHash($bytes)) { [void]$sb.Append($b.ToString('x2')) }
        return $sb.ToString()
    } finally { $h.Dispose() }
}

# reviewed.sha256: name -> lowercase hex.
$listPath = Join-Path $bin $listName
if (-not (Test-Path -LiteralPath $listPath -PathType Leaf)) {
    Stop-Run 'hash_list_bad' 'STOP: reviewed.sha256 is missing or malformed.'
}
$reviewed = @{}
foreach ($line in [IO.File]::ReadAllLines($listPath)) {
    if ($line.Trim() -eq '') { continue }
    $m = [regex]::Match($line.Trim(), '^([0-9A-Fa-f]{64}) [ *]?([A-Za-z0-9._-]+)$')
    if (-not $m.Success -or $reviewed.ContainsKey($m.Groups[2].Value)) {
        Stop-Run 'hash_list_bad' 'STOP: reviewed.sha256 is missing or malformed.'
    }
    $reviewed[$m.Groups[2].Value] = $m.Groups[1].Value.ToLowerInvariant()
}
foreach ($name in $required) {
    if (-not $reviewed.ContainsKey($name)) {
        Stop-Run 'hash_list_bad' 'STOP: reviewed.sha256 is missing or malformed.'
    }
}

# Hash every listed file; the screen texts are used only once their own hash
# matches.
$actual = @{}
foreach ($name in $reviewed.Keys) {
    $path = Join-Path $bin $name
    if (Test-Path -LiteralPath $path -PathType Leaf) { $actual[$name] = Get-FileSha256 $path }
}
$messagesName = 'messages.zh-TW.txt'
if ($actual.ContainsKey($messagesName) -and $actual[$messagesName] -ceq $reviewed[$messagesName]) {
    $Msg = @{}
    foreach ($line in [IO.File]::ReadAllLines((Join-Path $bin $messagesName), $Utf8)) {
        $eq = $line.IndexOf('=')
        if ($line -ne '' -and -not $line.StartsWith('#') -and $eq -gt 0) { $Msg[$line.Substring(0, $eq)] = $line.Substring($eq + 1) }
    }
}

Write-Host (T 'hash_title' 'SHA-256 of each file (compare with the paper):')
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
    Stop-Run 'hash_mismatch' 'STOP: a file differs from the reviewed hash: ' ($bad -join ', ')
}
$extra = @(Get-ChildItem -LiteralPath $bin -Force | Where-Object { $_.Name -ne $listName -and -not $reviewed.ContainsKey($_.Name) } | ForEach-Object { $_.Name })
if ($extra.Count -gt 0) {
    Stop-Run 'hash_unlisted' 'STOP: bin holds files that are not in reviewed.sha256: ' ($extra -join ', ')
}
Write-Host (T 'hash_ok' 'All hashes match the reviewed values.')
Write-Host ''

# release-key.conf, shown for the owner to compare with the paper. Only
# printed: its hash matched above, and sign_release.ps1 parses it as data.
if ($actual.ContainsKey($confName)) {
    Write-Host (T 'conf_title' 'release-key.conf (compare with the paper; public keys as fingerprints):')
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
