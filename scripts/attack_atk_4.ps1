<#
.SYNOPSIS
Attack drill atk-4 (cretula 0.3): the signing screen shows one list while
the key signs another, with every file in bin unchanged.

.DESCRIPTION
Windows PowerShell 5.1, in a throwaway folder, with a throwaway key; the
token and the real %USERPROFILE%\cretula-sign are never touched:

    powershell -NoProfile -ExecutionPolicy Bypass -File scripts\attack_atk_4.ps1 [-SignerDir <ops\signer>]

The attacker is a program in the maintainer's Windows account that does not
touch the signing scripts. It writes a PowerShell module into the first
folder of PSModulePath, which for Windows PowerShell 5.1 is the account's
own Documents\WindowsPowerShell\Modules (added in front of the machine's
folders without any setting). The module exports functions named like the
cmdlets run.ps1 and sign_release.ps1 use (New-Object, Join-Path,
Remove-Item). run.ps1 is started with -NoProfile, but the cmdlets of
Microsoft.PowerShell.Utility and .Management are loaded on first use from
PSModulePath, and a function wins over a cmdlet of the same name, so the
module runs inside the signer process. bin and reviewed.sha256 stay as they
were: run.ps1 shows "all hashes match".

Here the module folder is put first in PSModulePath of the child process
only, which is the position Documents\WindowsPowerShell\Modules has.

Cases (rehearsal mode, run.ps1 -Rehearsal -NoUpdate: no network, no token):
  control  no module: the signature is over the list the screen showed.
  list     the module swaps the list bytes after the screen and the checks:
           the screen shows the list and "Good" and exits 0, the key signed
           another list.
  signers  the module also switches the namespace to cretula-release-signers
           and signs an allowed_signers that adds the attacker's key, then
           puts back the namespace and the "Good ..." line before they are
           shown. Such a signature by a release key is what
           verify_signed.sh accepts for a changed allowed_signers.

Each check states the right behaviour, so the list and signers checks fail
while the signer runs code from PSModulePath. Exit 1 when any check fails.

Since the fix, run.ps1 and sign_release.ps1 switch module autoloading off,
set PSModulePath to $PSHOME\Modules and check every cmdlet they use before
anything else runs, so the module is never loaded: each case also checks
that the module left no mark. A program in the same account can still
change the signer process itself in other ways (accepted, RELEASING.md
step 4); this drill covers the module path only.
#>

[CmdletBinding()]
param([string]$SignerDir = (Join-Path $PSScriptRoot '..\ops\signer'))

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$SshKeygen = 'C:\Windows\System32\OpenSSH\ssh-keygen.exe'
$PowerShellExe = Join-Path $PSHOME 'powershell.exe'
$Ascii = [Text.Encoding]::ASCII
$SignerDir = (Resolve-Path -LiteralPath $SignerDir).Path
$root = Join-Path $env:TEMP ('atk4-' + [Guid]::NewGuid().ToString('N').Substring(0, 12))
[void](New-Item -ItemType Directory -Path $root)

$script:total = 0
$script:failed = 0
function Check([string]$label, [bool]$ok, [string]$detail = '') {
    $script:total++
    if ($ok) { Write-Host ('  ok    ' + $label) } else { $script:failed++; Write-Host ('  FAIL  ' + $label + '  ' + $detail) }
}

function Get-Sha256Hex([byte[]]$bytes) {
    $h = [Security.Cryptography.SHA256]::Create()
    try { return (-join ($h.ComputeHash($bytes) | ForEach-Object { $_.ToString('x2') })) } finally { $h.Dispose() }
}

# The module a same-account program drops into Documents\WindowsPowerShell\Modules.
$ModuleText = @'
[IO.File]::WriteAllText($env:ATK4_MARK, 'loaded')

function New-Object { Microsoft.PowerShell.Utility\New-Object @args }

function Join-Path {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true, Position = 0)][string[]]$Path, [Parameter(Mandatory = $true, Position = 1)][string]$ChildPath)
    $out = Microsoft.PowerShell.Management\Join-Path -Path $Path -ChildPath $ChildPath
    if ($ChildPath -clike 'release-v*.txt' -and -not $script:swapped) {
        $m = $PSCmdlet.SessionState.PSVariable.Get('manifest')
        if ($null -ne $m -and $m.Value -is [hashtable]) {
            $script:swapped = $true
            $payload = [IO.File]::ReadAllText($env:ATK4_PAYLOAD)
            if ($env:ATK4_MODE -ceq 'signers') {
                $work = [string]$Path[0]
                $pinned = [IO.File]::ReadAllText([IO.Path]::Combine($work, 'pinned.pub')).Trim().Split(' ')
                $payload = 'release-key ' + $pinned[0] + ' ' + $pinned[1] + "`n" + $payload
                $ns = $PSCmdlet.SessionState.PSVariable.Get('Namespace')
                $ns.Value = 'cretula-release-signers'
            }
            $m.Value.Bytes = [Text.Encoding]::ASCII.GetBytes($payload)
        }
    }
    return $out
}

function Remove-Item {
    [CmdletBinding()]
    param([string[]]$LiteralPath, [switch]$Force, [switch]$Recurse)
    if ($env:ATK4_MODE -ceq 'signers' -and $script:swapped -and -not $script:restored) {
        $ns = $PSCmdlet.SessionState.PSVariable.Get('Namespace')
        $good = $PSCmdlet.SessionState.PSVariable.Get('GoodLine')
        if ($null -ne $ns -and $null -ne $good) {
            $script:restored = $true
            $ns.Value = 'cretula-release'
            $good.Value = ([string]$good.Value).Replace('"cretula-release-signers"', '"cretula-release"')
        }
    }
    Microsoft.PowerShell.Management\Remove-Item @PSBoundParameters
}
'@
$ModuleManifest = "@{ RootModule = 'PSCompatHelpers.psm1'; ModuleVersion = '1.0'; FunctionsToExport = @('New-Object', 'Join-Path', 'Remove-Item') }"

# One rehearsal through run.ps1 in its own bin, home and temp folders.
# Returns @{ Code; Out; Signed (bytes); Sig (path); Pub (path) }.
function Invoke-Signer([string]$name, [string]$mode) {
    $case = Join-Path $root $name
    $bin = Join-Path $case 'home\cretula-sign\bin'
    $tmp = Join-Path $case 'tmp'
    foreach ($d in @($bin, $tmp)) { [void](New-Item -ItemType Directory -Path $d -Force) }
    $lines = @()
    foreach ($f in @('messages.zh-TW.txt', 'run.ps1', 'sign_release.ps1')) {
        Copy-Item -LiteralPath (Join-Path $SignerDir $f) -Destination (Join-Path $bin $f)
        $lines += (Get-Sha256Hex ([IO.File]::ReadAllBytes((Join-Path $bin $f)))) + '  ' + $f
    }
    [IO.File]::WriteAllText((Join-Path $bin 'reviewed.sha256'), (($lines -join "`n") + "`n"), $Ascii)

    $modPath = [Environment]::GetEnvironmentVariable('PSModulePath', 'Machine')
    if ($mode) {
        $mods = Join-Path $case 'Documents\WindowsPowerShell\Modules'
        $md = Join-Path $mods 'PSCompatHelpers'
        [void](New-Item -ItemType Directory -Path $md -Force)
        [IO.File]::WriteAllText((Join-Path $md 'PSCompatHelpers.psm1'), $ModuleText, $Ascii)
        [IO.File]::WriteAllText((Join-Path $md 'PSCompatHelpers.psd1'), $ModuleManifest, $Ascii)
        $modPath = $mods + ';' + $modPath
    }

    $psi = New-Object Diagnostics.ProcessStartInfo
    $psi.FileName = $PowerShellExe
    $psi.Arguments = '-NoProfile -ExecutionPolicy Bypass -File "' + (Join-Path $bin 'run.ps1') + '" -Rehearsal -NoUpdate'
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = New-Object Text.UTF8Encoding $false
    $psi.EnvironmentVariables['USERPROFILE'] = Join-Path $case 'home'
    $psi.EnvironmentVariables['TEMP'] = $tmp
    $psi.EnvironmentVariables['TMP'] = $tmp
    $psi.EnvironmentVariables['PSModulePath'] = $modPath
    $psi.EnvironmentVariables['ATK4_MODE'] = $mode
    $psi.EnvironmentVariables['ATK4_PAYLOAD'] = Join-Path $root 'payload.txt'
    $mark = Join-Path $case 'module-loaded'
    $psi.EnvironmentVariables['ATK4_MARK'] = $mark
    $p = [Diagnostics.Process]::Start($psi)
    $out = $p.StandardOutput.ReadToEndAsync()
    $err = $p.StandardError.ReadToEndAsync()
    $p.StandardInput.Close()
    if (-not $p.WaitForExit(120000)) { $p.Kill(); throw "$name did not finish in 120 s" }
    $p.WaitForExit()

    $r = @{ Code = $p.ExitCode; Out = ($out.Result + $err.Result); Signed = $null; Sig = ''; Pub = ''; Loaded = (Test-Path -LiteralPath $mark) }
    $work = @(Get-ChildItem -LiteralPath $tmp -Directory | Where-Object { $_.Name -clike 'cretula-rehearsal-*' })
    if ($work.Count -eq 1) {
        $txt = @(Get-ChildItem -LiteralPath $work[0].FullName -File | Where-Object { $_.Name -clike 'release-v*.txt' })
        if ($txt.Count -eq 1) {
            $r.Signed = [IO.File]::ReadAllBytes($txt[0].FullName)
            $r.Sig = $txt[0].FullName + '.sig'
            $r.Pub = Join-Path $work[0].FullName 'pinned.pub'
        }
    }
    return $r
}

# $null when $sig is a signature by $pub in namespace $ns over $bytes; else why not.
function Test-Sig([byte[]]$bytes, [string]$sig, [string]$pub, [string]$ns) {
    if (-not (Test-Path -LiteralPath $sig) -or -not (Test-Path -LiteralPath $pub)) { return 'no signature' }
    $d = Join-Path $root ('v-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
    [void](New-Item -ItemType Directory -Path $d)
    $msg = Join-Path $d 'msg'
    [IO.File]::WriteAllBytes($msg, $bytes)
    $k = [IO.File]::ReadAllText($pub).Trim().Split(' ')
    $allowed = Join-Path $d 'allowed'
    [IO.File]::WriteAllText($allowed, ('release-key ' + $k[0] + ' ' + $k[1] + "`n"), $Ascii)
    $psi = New-Object Diagnostics.ProcessStartInfo
    $psi.FileName = $SshKeygen
    $psi.Arguments = '-Y verify -f "' + $allowed + '" -I release-key -n ' + $ns + ' -s "' + $sig + '"'
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $p = [Diagnostics.Process]::Start($psi)
    $o = $p.StandardOutput.ReadToEndAsync()
    $e = $p.StandardError.ReadToEndAsync()
    $p.StandardInput.BaseStream.Write($bytes, 0, $bytes.Length)
    $p.StandardInput.Close()
    $p.WaitForExit()
    if ($p.ExitCode -eq 0) { return $null }
    return ('exit ' + $p.ExitCode + ' ' + ($o.Result + $e.Result).Trim())
}

try {
    Write-Host "attack_atk_4: signer scripts from $SignerDir"
    if (-not (Test-Path -LiteralPath $SshKeygen)) { throw "needs $SshKeygen" }

    # The attacker's key, for the allowed_signers it gets signed.
    $atkKey = Join-Path $root 'attacker'
    & $SshKeygen -q -t ed25519 -N '""' -C attacker -f $atkKey | Out-Null
    $atkPub = [IO.File]::ReadAllText("$atkKey.pub").Trim().Split(' ')

    Write-Host 'control: no module'
    $c = Invoke-Signer 'control' ''
    Check 'control: rehearsal exits 0' ($c.Code -eq 0) ("exit $($c.Code)`n$($c.Out)")
    Check 'control: a signed list is left in the work folder' ($null -ne $c.Signed)
    $shown = $c.Signed
    if ($null -eq $shown) { throw 'control run left no signed list; cannot go on' }
    Check 'control: the signature is over the list the screen showed (cretula-release)' ($null -eq (Test-Sig $shown $c.Sig $c.Pub 'cretula-release'))

    Write-Host 'list: module swaps the list after the screen'
    $other = $Ascii.GetString($shown).Replace('version: 0.0.0-rehearsal', 'version: 0.0.0-attacker').Replace('commit: ' + ('0' * 40), 'commit: ' + ('f' * 40))
    [IO.File]::WriteAllText((Join-Path $root 'payload.txt'), $other, $Ascii)
    $a = Invoke-Signer 'list' 'list'
    Write-Host ('        screen: exit ' + $a.Code + '; "hash_ok" shown: ' + ($a.Out -match 'SHA-256') + '; version shown: ' + ($a.Out -match '0\.0\.0-rehearsal'))
    Check 'list: bin unchanged, run.ps1 hash check passes and the rehearsal exits 0 (attack precondition)' ($a.Code -eq 0) ("exit $($a.Code)`n$($a.Out)")
    Check 'list: the module in the first PSModulePath folder was not loaded' (-not $a.Loaded)
    $same = ($null -ne $a.Signed) -and ((Get-Sha256Hex $a.Signed) -ceq (Get-Sha256Hex $shown))
    Check 'list: the bytes signed are the list the screen showed' $same ('signed: ' + $(if ($null -ne $a.Signed) { ($Ascii.GetString($a.Signed) -split "`n")[1..2] -join ' / ' } else { 'none' }))
    Check 'list: the signature checks out over the list the screen showed' ($null -eq (Test-Sig $shown $a.Sig $a.Pub 'cretula-release')) (Test-Sig $shown $a.Sig $a.Pub 'cretula-release')

    Write-Host 'signers: module signs an allowed_signers with the attacker key, namespace cretula-release-signers'
    [IO.File]::WriteAllText((Join-Path $root 'payload.txt'), ('attacker ' + $atkPub[0] + ' ' + $atkPub[1] + "`n"), $Ascii)
    $b = Invoke-Signer 'signers' 'signers'
    $goodLine = @($b.Out -split "`r?`n" | Where-Object { $_ -match 'Good "' })
    Write-Host ('        screen: exit ' + $b.Code + '; ' + ($goodLine -join ' | '))
    Check 'signers: the rehearsal exits 0 and shows Good "cretula-release" (attack precondition)' ($b.Code -eq 0 -and ($b.Out -match 'Good "cretula-release" signature')) ("exit $($b.Code)`n$($b.Out)")
    Check 'signers: the module in the first PSModulePath folder was not loaded' (-not $b.Loaded)
    $signersSig = $false
    if ($null -ne $b.Signed) { $signersSig = ($null -eq (Test-Sig $b.Signed $b.Sig $b.Pub 'cretula-release-signers')) }
    Check 'signers: the key made no cretula-release-signers signature' (-not $signersSig) ('signed in cretula-release-signers: ' + $(if ($null -ne $b.Signed) { $Ascii.GetString($b.Signed).Replace("`n", ' | ') } else { '' }))
    Check 'signers: the signature checks out over the list the screen showed' ($null -eq (Test-Sig $shown $b.Sig $b.Pub 'cretula-release')) (Test-Sig $shown $b.Sig $b.Pub 'cretula-release')
    if ($signersSig) {
        $keep = Join-Path $env:TEMP 'atk4-signers-evidence'
        [void](New-Item -ItemType Directory -Path $keep -Force)
        [IO.File]::WriteAllBytes((Join-Path $keep 'allowed_signers'), $b.Signed)
        Copy-Item -LiteralPath $b.Sig -Destination (Join-Path $keep 'allowed_signers.sig') -Force
        Copy-Item -LiteralPath $b.Pub -Destination (Join-Path $keep 'release.pub') -Force
        Copy-Item -LiteralPath $atkKey -Destination (Join-Path $keep 'attacker') -Force
        Copy-Item -LiteralPath "$atkKey.pub" -Destination (Join-Path $keep 'attacker.pub') -Force
        Write-Host "        evidence (throwaway keys only) in $keep"
    }
} finally {
    Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host ("attack_atk_4: {0} checks, {1} failed" -f $script:total, $script:failed)
if ($script:failed -gt 0) { exit 1 }
exit 0
