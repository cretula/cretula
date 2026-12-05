<#
.SYNOPSIS
Dry run of the signer scripts in Windows PowerShell 5.1: no token, no
C:\cretula-sign, no pkcs11-tool or ssh-keygen, nothing sent to GitHub.

.DESCRIPTION
ASCII only. Takes functions out of run.ps1, sign_release.ps1 and
install_signer.ps1 by their syntax tree and runs them with Invoke-GitHubGet
replaced by recorded answers, in a throwaway folder under %TEMP%:
  - the GitHub check of the list (sign_release.ps1): a matching status,
    a different description, a status not made by GitHub Actions, a commit
    not on main, no answer, a rate limit, no status; and what the screen
    does with each answer (typed input through [Console]::SetIn);
  - the update (run.ps1) and the one-time setup (install_signer.ps1):
    up to date, updated, a downloaded file whose git blob SHA differs from
    the listing or from its own answer, a SHA-256 that is not the pinned
    one, missing pins or files, no answer, a rate limit;
  - an update that stopped half way, what the screen does with each update
    result, the reason shown for each refusal, a tag called main;
  - the one-time setup command from release-candidate.yml, run with the
    web requests replaced: it starts only the pinned install_signer.ps1;
  - the other Windows sessions and SafeNet's single logon setting (read
    from the registry; test keys are made under HKCU and removed);
  - every screen text the scripts name exists in messages.zh-TW.txt, the
    scripts are ASCII, and the functions install_signer.ps1 and
    sign_release.ps1 copy from run.ps1 are the same text.
-Live also sends a few anonymous GET requests to api.github.com (no token)
to check the requests the scripts make and how they read the answers.

    powershell -NoProfile -ExecutionPolicy Bypass -File ops\signer\test_signer.ps1 [-Live]

Exit code: 0 when every case behaves as expected.
#>

[CmdletBinding()]
param([switch]$Live)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$here = $PSScriptRoot
$runPs1 = Join-Path $here 'run.ps1'
$signPs1 = Join-Path $here 'sign_release.ps1'
$installPs1 = Join-Path $here 'install_signer.ps1'
$messagesFile = Join-Path $here 'messages.zh-TW.txt'
$tmp = Join-Path $env:TEMP ('cretula-signer-test-' + [Guid]::NewGuid().ToString('N').Substring(0, 12))
[void](New-Item -ItemType Directory -Path $tmp)

$script:total = 0
$script:failed = 0

function Check([string]$label, [bool]$ok, [string]$detail = '') {
    $script:total++
    if ($ok) {
        Write-Host ('  ok    ' + $label)
    } else {
        $script:failed++
        Write-Host ('  FAIL  ' + $label + '  ' + $detail)
    }
}

# Functions and top-level variable assignments of a script, as text to
# dot-source at the top level of this file.
function Get-Defs([string]$file, [string[]]$functions, [string[]]$variables) {
    $tokens = $null
    $errors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($file, [ref]$tokens, [ref]$errors)
    if ($errors.Count -gt 0) { throw "parse errors in $file" }
    $out = New-Object Text.StringBuilder
    foreach ($st in $ast.EndBlock.Statements) {
        if ($st -is [Management.Automation.Language.AssignmentStatementAst] -and
            $st.Left -is [Management.Automation.Language.VariableExpressionAst] -and
            $variables -contains $st.Left.VariablePath.UserPath) {
            [void]$out.AppendLine($st.Extent.Text)
        }
    }
    $found = @{}
    foreach ($f in $ast.FindAll({ param($a) $a -is [Management.Automation.Language.FunctionDefinitionAst] }, $false)) {
        if ($functions -contains $f.Name) {
            [void]$out.AppendLine($f.Extent.Text)
            $found[$f.Name] = $true
        }
    }
    foreach ($n in $functions) { if (-not $found.ContainsKey($n)) { throw "$file has no function $n" } }
    return $out.ToString()
}

function Get-FunctionTexts([string]$file) {
    $tokens = $null
    $errors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($file, [ref]$tokens, [ref]$errors)
    $map = @{}
    foreach ($f in $ast.FindAll({ param($a) $a -is [Management.Automation.Language.FunctionDefinitionAst] }, $false)) { $map[$f.Name] = $f.Extent.Text }
    return $map
}

# Recorded answers: path -> @{ Status; Body; Error }.
$script:Routes = @{}
function Set-Route([string]$path, [int]$status, $body, [string]$err = '') {
    $script:Routes[$path] = @{ Status = $status; Body = $body; Error = $err }
}
# As Invoke-RestMethod gives it: JSON parsed by ConvertFrom-Json.
function J($value) { return (ConvertTo-Json -Depth 8 -InputObject $value | ConvertFrom-Json) }
function JArray($items) {
    $text = '[' + ((@($items) | ForEach-Object { ConvertTo-Json -Depth 8 -InputObject $_ }) -join ',') + ']'
    return ($text | ConvertFrom-Json)
}
$MockGet = {
    param([string]$path)
    if ($script:Routes.ContainsKey($path)) {
        $r = $script:Routes[$path]
        return @{ Status = $r.Status; Body = $r.Body; Error = $r.Error }
    }
    return @{ Status = 404; Body = $null; Error = 'no recorded answer' }
}

$utf8NoBom = New-Object Text.UTF8Encoding $false

# ======================================================== static checks

Write-Output 'static'
foreach ($f in @('run.ps1', 'sign_release.ps1', 'install_signer.ps1', 'test_signer.ps1')) {
    $b = [IO.File]::ReadAllBytes((Join-Path $here $f))
    $non = @($b | Where-Object { $_ -gt 0x7e -or ($_ -lt 0x20 -and $_ -ne 0x0a -and $_ -ne 0x0d -and $_ -ne 0x09) }).Count
    Check "$f is ASCII" ($non -eq 0) "$non other bytes"
}
$mb = [IO.File]::ReadAllBytes($messagesFile)
Check 'messages.zh-TW.txt has no BOM' (-not ($mb.Length -ge 3 -and $mb[0] -eq 0xef -and $mb[1] -eq 0xbb -and $mb[2] -eq 0xbf))
$msgKeys = @{}
foreach ($line in [IO.File]::ReadAllLines($messagesFile, $utf8NoBom)) {
    if ($line -eq '' -or $line.StartsWith('#')) { continue }
    $msgKeys[$line.Substring(0, $line.IndexOf('='))] = $true
}
$used = @()
$signText = [IO.File]::ReadAllText($signPs1)
$used += [regex]::Matches($signText, "(?:Say|T|Stop-Signing\s+\d)\s+'([a-z_]+)'") | ForEach-Object { $_.Groups[1].Value }
$used += @('ok', 'refused', 'missing', 'unavailable') | ForEach-Object { 'rehearsal_github_' + $_ }
$used += @('session_admin', 'session_unknown', 'session_admin_rehearsal', 'session_unknown_rehearsal')
$used += @('not_in_repo', 'not_on_main', 'not_actions', 'not_success', 'other_list') | ForEach-Object { 'github_refused_' + $_ }
$used += @('no_signer', 'not_listed', 'not_pinned', 'bad_answer') | ForEach-Object { 'update_refused_' + $_ }
$used += [regex]::Matches([IO.File]::ReadAllText($runPs1), "(?:T|Stop-Run)\s+'([a-z_]+)'") | ForEach-Object { $_.Groups[1].Value }
$missingKeys = @($used | Sort-Object -Unique | Where-Object { -not $msgKeys.ContainsKey($_) })
Check 'every screen text the scripts name is in messages.zh-TW.txt' ($missingKeys.Count -eq 0) ($missingKeys -join ', ')
$runF = Get-FunctionTexts $runPs1
$insF = Get-FunctionTexts $installPs1
$signF = Get-FunctionTexts $signPs1
$shared = @('Get-Hex', 'Get-Sha256Hex', 'Get-FileSha256', 'Get-GitBlobSha', 'Read-Reviewed', 'Write-FileSwap', 'Write-Reviewed',
    'Remove-SwapLeftovers', 'Invoke-GitHubGet', 'Get-Prop', 'Get-Printable', 'Get-GitHubWhy', 'New-Outcome', 'New-NoAnswer', 'Read-GitHubFile',
    'Get-SignerPins', 'Get-MainSigner')
$diff = @($shared | Where-Object { -not $insF.ContainsKey($_) -or $insF[$_] -cne $runF[$_] })
Check 'install_signer.ps1 copies its GitHub functions from run.ps1 unchanged' ($diff.Count -eq 0) ($diff -join ', ')
$diff = @(@('Get-Hex', 'Invoke-GitHubGet', 'Get-Prop', 'Get-Printable', 'Get-GitHubWhy') | Where-Object { $signF[$_] -cne $runF[$_] })
Check 'sign_release.ps1 has the same request functions as run.ps1' ($diff.Count -eq 0) ($diff -join ', ')

# ======================================================== A: the list against GitHub

Write-Output 'sign_release.ps1: the list against GitHub'
$fn = @('Read-Messages', 'T', 'Get-Hex', 'Get-Sha256', 'Test-ManifestName', 'Test-Manifest',
    'Invoke-GitHubGet', 'Get-Prop', 'Get-Printable', 'Get-GitHubWhy', 'Test-ActionsBot', 'Get-StatusDescription', 'Test-ListOnGitHub',
    'Confirm-OnGitHub', 'Confirm-ListHash', 'Confirm-Version', 'Get-NoAnswerCode')
$vars = @('Header', 'MaxManifestBytes', 'ApiBase', 'Repo', 'StatusContext', 'ActionsBotLogin', 'ActionsBotId', 'Ascii', 'Utf8')
. ([scriptblock]::Create((Get-Defs $signPs1 $fn $vars)))
$Msg = Read-Messages $messagesFile
$Rehearsal = $false
function Stop-Signing([int]$code, [string]$key, [string]$extra = '') { [void](T $key); throw "STOP $code $key" }
$script:Said = @()
function Say([string]$key, [string]$extra = '') { [void](T $key); $script:Said += $key }
function Invoke-GitHubGet([string]$path) { & $MockGet $path }

$commit = '2a64aceb32670b5a2b3094878c136f16d335d20a'
$listText = "cretula release manifest v1`nversion: 0.2.0`ncommit: $commit`nci-run: 47150000002`n" +
    'artifact: ' + ('1' * 64) + " cretula-0.2.0.crate`n" + 'artifact: ' + ('2' * 64) + " sbom.md`n" + 'file: ' + ('3' * 64) + " Cargo.toml`n"
$info = Test-Manifest ([Text.Encoding]::ASCII.GetBytes($listText)) 'release-v0.2.0.txt'
Check 'the test list is well formed' ($info -isnot [string]) ([string]$info)
$good = "release-v0.2.0.txt sha256=$($info.ListHash) ci-run=47150000002"
$rcFile = Join-Path $here '..\..\.github\workflows\release-candidate.yml'
$rcText = [IO.File]::ReadAllText($rcFile)
$m = [regex]::Match($rcText, 'desc="([^"]+)"')
$wfDesc = $m.Groups[1].Value.Replace('$VERSION', $info.Version).Replace('$LIST_SHA256', $info.ListHash).Replace('$CI_RUN', $info.CiRun)
Check 'the description is the one release-candidate.yml writes' ($m.Success -and $wfDesc -ceq (Get-StatusDescription $info) -and $wfDesc -ceq $good) $wfDesc
Check 'the status context is the one release-candidate.yml writes' ($rcText.Contains('\"context\":\"' + $StatusContext + '\"'))
$cmpPath = "/repos/cretula/cretula/compare/heads/main...$commit"
$stPath = "/repos/cretula/cretula/commits/$commit/statuses?per_page=100"
$bot = @{ login = 'github-actions[bot]'; id = 41898282; type = 'Bot' }
function Status($desc, $creator = $bot, $state = 'success', $context = 'cretula/release-list') {
    return @{ context = $context; state = $state; description = $desc; target_url = 'https://github.com/cretula/cretula/actions/runs/1'; creator = $creator }
}
function Compare-Answer([string]$st, [int]$behind, [string]$base = $commit) {
    return (J @{ status = $st; ahead_by = 0; behind_by = $behind; merge_base_commit = @{ sha = $base } })
}
function ListCase([string]$label, [string]$want, $cmp, $statuses, [int]$behindWant = -1, [string]$whyWant = '') {
    $script:Routes = @{}
    if ($cmp -is [int]) { Set-Route $cmpPath $cmp $null 'simulated' } else { Set-Route $cmpPath 200 $cmp }
    if ($statuses -is [int]) { Set-Route $stPath $statuses $null 'simulated' } else { Set-Route $stPath 200 (JArray $statuses) }
    $r = Test-ListOnGitHub $info
    $ok = $r.Result -eq $want
    if ($ok -and $behindWant -ge 0) { $ok = $r.BehindBy -eq $behindWant }
    if ($ok -and $whyWant) { $ok = $r.Why.Contains($whyWant) }
    Check $label $ok ("got $($r.Result) / $($r.BehindBy) / $($r.Why)")
}
ListCase 'status by GitHub Actions matches, commit is main' 'ok' (Compare-Answer 'identical' 0) @((Status $good)) 0
ListCase 'matches, main is 2 commits ahead' 'ok' (Compare-Answer 'behind' 2) @((Status $good)) 2
ListCase 'newest of two statuses matches' 'ok' (Compare-Answer 'identical' 0) @((Status $good), (Status ($good.Replace('47150000002', '47150000001'))))
ListCase 'context in other letter case is the same context' 'ok' (Compare-Answer 'identical' 0) @((Status $good $bot 'success' 'Cretula/Release-List'))
ListCase 'a status of another context only: no status' 'missing' (Compare-Answer 'identical' 0) @((Status 'ci passed' $bot 'success' 'ci'))
ListCase 'description has another SHA-256' 'refused' (Compare-Answer 'identical' 0) @((Status ($good.Replace($info.ListHash, ('a' * 64))))) -1 'the candidate job recorded'
ListCase 'description has another ci run' 'refused' (Compare-Answer 'identical' 0) @((Status ($good.Replace('47150000002', '47150000003'))))
ListCase 'description has another version' 'refused' (Compare-Answer 'identical' 0) @((Status ($good.Replace('0.2.0', '0.2.1'))))
ListCase 'newest status differs, an older one matches' 'refused' (Compare-Answer 'identical' 0) @((Status ($good.Replace('47150000002', '47150000009'))), (Status $good))
ListCase 'status made by a user, not GitHub Actions' 'refused' (Compare-Answer 'identical' 0) @((Status $good @{ login = 'h4lo-void'; id = 355868917; type = 'User' })) -1 'made by h4lo-void'
ListCase 'status named github-actions[bot] with another id' 'refused' (Compare-Answer 'identical' 0) @((Status $good @{ login = 'github-actions[bot]'; id = 1; type = 'Bot' }))
ListCase 'status named github-actions[bot] of type User' 'refused' (Compare-Answer 'identical' 0) @((Status $good @{ login = 'github-actions[bot]'; id = 41898282; type = 'User' }))
ListCase 'a matching status plus one by a user' 'refused' (Compare-Answer 'identical' 0) @((Status $good), (Status $good @{ login = 'h4lo-void'; id = 355868917; type = 'User' }))
ListCase 'status with no creator' 'refused' (Compare-Answer 'identical' 0) @((Status $good $null))
ListCase 'status says pending' 'refused' (Compare-Answer 'identical' 0) @((Status $good $bot 'pending'))
ListCase 'commit not on main (diverged)' 'refused' (Compare-Answer 'diverged' 3 ('9' * 40)) @((Status $good)) -1 'not on main'
ListCase 'commit ahead of main' 'refused' (Compare-Answer 'ahead' 0) @((Status $good)) -1 'not on main'
ListCase 'commit not in the repository (404)' 'refused' 404 @((Status $good)) -1 'is not in cretula/cretula'
ListCase 'compare answer says behind with another merge base' 'unavailable' (Compare-Answer 'behind' 1 ('9' * 40)) @((Status $good))
ListCase 'no answer from GitHub (network)' 'unavailable' 0 @((Status $good)) -1 'no answer from api.github.com'
ListCase 'rate limit on the statuses request (403)' 'unavailable' (Compare-Answer 'identical' 0) 403 -1 'HTTP 403'
ListCase 'rate limit (429)' 'unavailable' 429 403
ListCase 'server error (502)' 'unavailable' (Compare-Answer 'identical' 0) 502
ListCase 'no status on the commit' 'missing' (Compare-Answer 'identical' 0) @()

# The reason the screen gives.
function CodeCase([string]$label, [string]$want, $cmp, $statuses) {
    $script:Routes = @{}
    if ($cmp -is [int]) { Set-Route $cmpPath $cmp $null 'simulated' } else { Set-Route $cmpPath 200 $cmp }
    if ($statuses -is [int]) { Set-Route $stPath $statuses $null 'simulated' } else { Set-Route $stPath 200 (JArray $statuses) }
    $r = Test-ListOnGitHub $info
    Check $label ($r.Code -ceq $want) ("got $($r.Result) $($r.Code)")
}
CodeCase 'reason: not on main' 'not_on_main' (Compare-Answer 'diverged' 1 ('9' * 40)) @((Status $good))
CodeCase 'reason: not in the repository' 'not_in_repo' 404 @((Status $good))
CodeCase 'reason: a status not made by GitHub Actions' 'not_actions' (Compare-Answer 'identical' 0) @((Status $good @{ login = 'h4lo-void'; id = 355868917; type = 'User' }))
CodeCase 'reason: the status is not success' 'not_success' (Compare-Answer 'identical' 0) @((Status $good $bot 'failure'))
CodeCase 'reason: another list was recorded' 'other_list' (Compare-Answer 'identical' 0) @((Status ($good.Replace('0.2.0', '0.2.1'))))
CodeCase 'reason: the hourly limit of anonymous requests (403)' 'limit' (Compare-Answer 'identical' 0) 403
CodeCase 'reason: the hourly limit (429)' 'limit' 429 403
CodeCase 'reason: no network' 'network' 0 0

# A tag called main pointing at the commit must not count as the branch:
# only heads/main is asked.
$script:Routes = @{}
Set-Route "/repos/cretula/cretula/compare/main...$commit" 200 (Compare-Answer 'identical' 0)
Set-Route "/repos/cretula/cretula/compare/refs/tags/main...$commit" 200 (Compare-Answer 'identical' 0)
Set-Route $cmpPath 200 (Compare-Answer 'diverged' 1 ('9' * 40))
Set-Route $stPath 200 (JArray @((Status $good)))
$r = Test-ListOnGitHub $info
Check 'a tag called main on the commit is not taken for the branch main' ($r.Result -eq 'refused' -and $r.Code -eq 'not_on_main') ("got $($r.Result) $($r.Code)")

# What the screen does with each answer. Input is typed through [Console]::SetIn.
$realIn = [Console]::In
function ScreenCase([string]$label, [string]$want, $cmp, $statuses, [string]$typed) {
    $script:Routes = @{}
    if ($cmp -is [int]) { Set-Route $cmpPath $cmp $null 'simulated' } else { Set-Route $cmpPath 200 $cmp }
    if ($statuses -is [int]) { Set-Route $stPath $statuses $null 'simulated' } else { Set-Route $stPath 200 (JArray $statuses) }
    [Console]::SetIn((New-Object IO.StringReader $typed))
    $script:Said = @()
    try {
        Confirm-OnGitHub $info 6>$null
        $got = 'passed'
    } catch {
        $got = $_.Exception.Message
    } finally {
        [Console]::SetIn($realIn)
    }
    Check $label ($got -ceq $want) "got '$got', said $($script:Said -join ',')"
    return $script:Said
}
$eight = $info.ListHash.Substring(0, 8) + ' ' + $info.ListHash.Substring(56, 8)
$s = ScreenCase 'screen: GitHub confirms, no question asked' 'passed' (Compare-Answer 'identical' 0) @((Status $good)) ''
Check 'screen: no manual 8 + 8 question after GitHub confirmed' (-not ($s -contains 'ask_list_hash'))
[void](ScreenCase 'screen: main is ahead, y goes on' 'passed' (Compare-Answer 'behind' 1) @((Status $good)) "y`n")
[void](ScreenCase 'screen: main is ahead, Enter cancels' 'STOP 1 cancelled' (Compare-Answer 'behind' 1) @((Status $good)) "`n")
[void](ScreenCase 'screen: GitHub contradicts the list: stop, exit 2' 'STOP 2 github_refused' (Compare-Answer 'identical' 0) @((Status ($good.Replace('47150000002', '47150000003')))) "y`n")
[void](ScreenCase 'screen: not GitHub Actions: stop, exit 2' 'STOP 2 github_refused' (Compare-Answer 'identical' 0) @((Status $good @{ login = 'h4lo-void'; id = 355868917; type = 'User' })) "y`n")
[void](ScreenCase 'screen: not on main: stop, exit 2' 'STOP 2 github_refused' (Compare-Answer 'diverged' 1 ('9' * 40)) @((Status $good)) "y`n")
[void](ScreenCase 'screen: no network, Enter cancels' 'STOP 1 cancelled' 0 0 "`n")
[void](ScreenCase 'screen: no network, ended input cancels' 'STOP 1 cancelled' 0 0 '')
$s = ScreenCase 'screen: no network, y, manual 8 + 8 right, Enter' 'passed' 0 0 "y`n$eight`n`n"
Check 'screen: the manual check was asked' ($s -contains 'ask_list_hash' -and $s -contains 'confirm')
[void](ScreenCase 'screen: no network, y, manual 8 + 8 wrong' 'STOP 2 list_hash_mismatch' 0 0 "y`n00000000 00000000`n`n")
[void](ScreenCase 'screen: no status yet, y, manual right' 'passed' (Compare-Answer 'identical' 0) @() "y`n$eight`n`n")
[void](ScreenCase 'screen: rate limit, y, manual right, then n at the last question' 'STOP 1 cancelled' (Compare-Answer 'identical' 0) 403 "y`n$eight`nn`n")

# ======================================================== other Windows sessions

Write-Output 'sign_release.ps1: other Windows sessions'
$fn = @('Invoke-Tool', 'Get-OtherSessions', 'Get-SessionUsers', 'Get-AdminSids', 'Get-AccountSid', 'Test-OtherSessions', 'Show-StandardSessions')
. ([scriptblock]::Create((Get-Defs $signPs1 $fn @())))

# This machine, read only (quser and the Administrators group): the check
# runs and gives an answer; the names are not printed.
$here_s = Test-OtherSessions
Check ('this machine: the check answers (stop=' + $here_s.Stop + ' ' + $here_s.Key + ', standard sessions ' + @($here_s.Standard).Count + ')') ($here_s -is [hashtable])

$mySession = (Get-Process -Id $PID).SessionId
$realInvokeTool = ${function:Invoke-Tool}
# quser output recorded as a translated Windows prints it.
function Quser([string[]]$lines) { return @{ Code = 0; Out = (($lines -join "`r`n") + "`r`n"); Err = '' } }
$qHead = ' USERNAME              SESSIONNAME        ID  STATE   IDLE TIME  LOGON TIME'
$qHeadZh = [regex]::Unescape(' \u4f7f\u7528\u8005\u540d\u7a31            \u5de5\u4f5c\u968e\u6bb5\u540d\u7a31       \u8b58\u5225\u78bc  \u72c0\u614b')
$qSigner = ">signer                console            $mySession  Active      none   2026/12/5 10:00"
$qPc = ' pc                                        12  Disc           31  2026/12/5 02:49'
$qAdmin = ' pcadmin               rdp-tcp#3          14  Active          5  2026/12/5 09:00'
$script:QuserAnswer = $null
function Invoke-Tool([string]$exe, [string]$arguments, [string]$stdinFile) { return $script:QuserAnswer }
$sidOf = @{ signer = 'S-1-5-21-1-1-1-1003'; pc = 'S-1-5-21-1-1-1-1001'; pcadmin = 'S-1-5-21-1-1-1-1004'; Administrator = 'S-1-5-21-1-1-1-500' }
$script:AdminList = @('S-1-5-21-1-1-1-500', 'S-1-5-21-1-1-1-1004')
function Get-AdminSids { if ($null -eq $script:AdminList) { return $null }; return , @($script:AdminList) }
function Get-AccountSid([string]$name) { if ($sidOf.ContainsKey($name)) { return $sidOf[$name] }; return $null }
$script:OtherIds = @()
function Get-OtherSessions { return , @($script:OtherIds) }
function SessionCase([string]$label, $answer, [bool]$stop, [string]$key, [string[]]$standard, $admins = @('S-1-5-21-1-1-1-500', 'S-1-5-21-1-1-1-1004'), $otherIds = @()) {
    $script:QuserAnswer = $answer
    $script:AdminList = $admins
    $script:OtherIds = $otherIds
    $s = Test-OtherSessions
    $ok = ($s.Stop -eq $stop) -and ($s.Key -ceq $key) -and ((@($s.Standard) -join ',') -ceq ($standard -join ','))
    Check $label $ok ("got stop=$($s.Stop) key=$($s.Key) why=$($s.Why) standard=$(@($s.Standard) -join ',')")
}
SessionCase 'sessions: only the signing account' (Quser @($qHead, $qSigner)) $false '' @()
SessionCase 'sessions: pc (standard user) switched away, disconnected' (Quser @($qHead, $qPc, $qSigner)) $false '' @('pc')
SessionCase 'sessions: same, quser header in Chinese' (Quser @($qHeadZh, $qPc, $qSigner)) $false '' @('pc')
SessionCase 'sessions: pcadmin still signed in' (Quser @($qHead, $qAdmin, $qSigner)) $true 'session_admin' @()
SessionCase 'sessions: pc and pcadmin' (Quser @($qHead, $qPc, $qAdmin, $qSigner)) $true 'session_admin' @('pc')
SessionCase 'sessions: pc while pc is still an administrator' (Quser @($qHead, $qPc, $qSigner)) $true 'session_admin' @() @('S-1-5-21-1-1-1-1001')
SessionCase 'sessions: a user name that does not resolve' (Quser @($qHead, ' someone             console   15  Active  none  2026/12/5 09:00', $qSigner)) $true 'session_unknown' @()
SessionCase 'sessions: the Administrators group cannot be read' (Quser @($qHead, $qPc, $qSigner)) $true 'session_unknown' @() $null
SessionCase 'sessions: a quser line with no session id' (Quser @($qHead, ' pc   Disc', $qSigner)) $true 'session_unknown' @() @('S-1-5-21-1-1-1-500') @(12)
SessionCase 'sessions: quser fails, another session has programs' (@{ Code = 1; Out = ''; Err = 'error' }) $true 'session_unknown' @() @('S-1-5-21-1-1-1-500') @(12)
SessionCase 'sessions: quser fails, no other session' (@{ Code = 1; Out = ''; Err = 'error' }) $false '' @() @('S-1-5-21-1-1-1-500') @()
Set-Item -Path function:Invoke-Tool -Value $realInvokeTool

# The screen: Invoke-Real's first lines, with the session answer recorded.
function Run-SessionScreen($answer, $admins) {
    $script:QuserAnswer = $answer
    $script:AdminList = $admins
    function Invoke-Tool([string]$exe, [string]$arguments, [string]$stdinFile) { return $script:QuserAnswer }
    $sessions = Test-OtherSessions
    try {
        if ($sessions.Stop) { Stop-Signing 1 $sessions.Key (' ' + $sessions.Why) }
        $shown = (Show-StandardSessions $sessions 6>&1 | Out-String)
        return 'passed ' + $shown.Trim()
    } catch { return $_.Exception.Message }
}
$got = Run-SessionScreen (Quser @($qHead, $qPc, $qSigner)) @('S-1-5-21-1-1-1-1004')
Check 'screen: pc open: one line, pc + session_standard (still signed in, standard user, go on)' ($got -ceq ('passed pc' + (T 'session_standard')).Trim()) $got
$got = Run-SessionScreen (Quser @($qHead, $qAdmin, $qSigner)) @('S-1-5-21-1-1-1-1004')
Check 'screen: pcadmin open: stop before anything else' ($got -ceq 'STOP 1 session_admin') $got

# ======================================================== SafeNet single logon

Write-Output 'sign_release.ps1: SafeNet single logon (registry, read only; test keys under HKCU made and removed here)'
. ([scriptblock]::Create((Get-Defs $signPs1 @('Get-SingleLogonOn') @('SingleLogonKeys'))))
$realOn = Get-SingleLogonOn
Check ('this machine: single logon is not set anywhere (' + $realOn.Count + ' places)') ($realOn.Count -eq 0) ($realOn -join '; ')
$testRoot = 'HKCU:\Software\cretula-signer-test-' + [Guid]::NewGuid().ToString('N').Substring(0, 8)
try {
    foreach ($k in 'on', 'off', 'text', 'none') { [void](New-Item -Path "$testRoot\$k" -Force) }
    [void](New-ItemProperty -Path "$testRoot\on" -Name 'SingleLogon' -PropertyType DWord -Value 1)
    [void](New-ItemProperty -Path "$testRoot\off" -Name 'SingleLogon' -PropertyType DWord -Value 0)
    [void](New-ItemProperty -Path "$testRoot\text" -Name 'SingleLogon' -PropertyType String -Value '1')
    $SingleLogonKeys = @("$testRoot\on", "$testRoot\off", "$testRoot\none", "$testRoot\missing")
    $on = Get-SingleLogonOn
    Check 'single logon: a key set to 1 is reported, 0 or absent is not' ($on.Count -eq 1 -and $on[0] -ceq "$testRoot\on\SingleLogon=1") ($on -join '; ')
    $SingleLogonKeys = @("$testRoot\text")
    Check 'single logon: set as text "1" is reported too' ((Get-SingleLogonOn).Count -eq 1)
    $SingleLogonKeys = @("$testRoot\off", "$testRoot\none", "$testRoot\missing")
    Check 'single logon: off everywhere' ((Get-SingleLogonOn).Count -eq 0)
} finally {
    if (Test-Path -LiteralPath $testRoot) { Remove-Item -LiteralPath $testRoot -Recurse -Force }
}
Check 'single logon: the test keys are removed' (-not (Test-Path -LiteralPath $testRoot))

# ======================================================== B: update and setup

Write-Output 'run.ps1 and install_signer.ps1: scripts from main'
$fn = @('Get-Hex', 'Get-Sha256Hex', 'Get-FileSha256', 'Get-GitBlobSha', 'Read-Reviewed', 'Get-Prop',
    'Get-Printable', 'Get-GitHubWhy', 'New-Outcome', 'Read-GitHubFile', 'Get-SignerPins', 'Get-MainSigner', 'Update-Signer',
    'Write-FileSwap', 'Write-Reviewed', 'Remove-SwapLeftovers', 'New-NoAnswer', 'Confirm-Update', 'T')
$vars = @('listName', 'confName', 'messagesName', 'Managed', 'Pinned', 'ApiBase', 'Repo', 'SignerPath', 'PinPath', 'MaxFileBytes', 'Ascii')
. ([scriptblock]::Create((Get-Defs $runPs1 $fn $vars)))
. ([scriptblock]::Create((Get-Defs $installPs1 @('Install-Signer') @())))
function Invoke-GitHubGet([string]$path) { & $MockGet $path }

# Git's own blob SHA for a known content, as a check of Get-GitBlobSha:
# printf 'hello\n' | git hash-object --stdin
Check 'git blob SHA of "hello\n"' ((Get-GitBlobSha ([Text.Encoding]::ASCII.GetBytes("hello`n"))) -ceq 'ce013625030ba8dba906f756967f9e9ca394464a')
$pins = Get-SignerPins ([IO.File]::ReadAllBytes($rcFile))
$pinOk = $pins -isnot [string]
if ($pinOk) { foreach ($n in $Pinned) { $pinOk = $pinOk -and ($pins[$n] -ceq (Get-FileSha256 (Join-Path $here $n))) } }
Check 'SIGNER_SCRIPTS_SHA256 in release-candidate.yml pins these files' $pinOk ([string]$pins)

$mainCommit = 'c0ffee00000000000000000000000000000000aa'
$mainFiles = @{}
foreach ($n in $Pinned) { $mainFiles[$n] = [IO.File]::ReadAllBytes((Join-Path $here $n)) }
function B64Lines([byte[]]$bytes) {
    $b = [Convert]::ToBase64String($bytes)
    $parts = for ($i = 0; $i -lt $b.Length; $i += 60) { $b.Substring($i, [Math]::Min(60, $b.Length - $i)) }
    return (($parts -join "`n") + "`n")
}
function FileAnswer([byte[]]$bytes, [string]$sha = '') {
    if (-not $sha) { $sha = Get-GitBlobSha $bytes }
    return (J @{ type = 'file'; encoding = 'base64'; sha = $sha; size = $bytes.Length; content = (B64Lines $bytes) })
}
function PinsText($pins) {
    $t = "name: release-candidate`nenv:`n  SIGNER_SCRIPTS_SHA256: |`n"
    foreach ($n in $Pinned) { if ($pins.ContainsKey($n)) { $t += '    ' + $pins[$n] + '  ops/signer/' + $n + "`n" } }
    return [Text.Encoding]::ASCII.GetBytes($t)
}
# A main with the three files of this folder; $tweak changes one part.
function Set-Main([string]$tweak = '') {
    $script:Routes = @{}
    Set-Route '/repos/cretula/cretula/branches/main' 200 (J @{ name = 'main'; commit = @{ sha = $mainCommit } })
    $listing = @()
    foreach ($n in $Pinned) {
        if ($tweak -eq 'listing-no-messages' -and $n -eq 'messages.zh-TW.txt') { continue }
        $listing += @{ name = $n; type = 'file'; sha = (Get-GitBlobSha $mainFiles[$n]); size = $mainFiles[$n].Length }
    }
    $listing += @{ name = 'test_signer.ps1'; type = 'file'; sha = ('e' * 40); size = 1 }
    Set-Route "/repos/cretula/cretula/contents/ops/signer?ref=$mainCommit" 200 (JArray $listing)
    $pins = @{}
    foreach ($n in $Pinned) { $pins[$n] = Get-Sha256Hex $mainFiles[$n] }
    if ($tweak -eq 'pin-wrong') { $pins['sign_release.ps1'] = 'f' * 64 }
    if ($tweak -eq 'pin-missing') { $pins.Remove('run.ps1') }
    if ($tweak -eq 'pin-missing-installer') { $pins.Remove('install_signer.ps1') }
    Set-Route "/repos/cretula/cretula/contents/.github/workflows/release-candidate.yml?ref=$mainCommit" 200 (FileAnswer (PinsText $pins))
    foreach ($n in $Managed) {
        Set-Route "/repos/cretula/cretula/contents/ops/signer/${n}?ref=$mainCommit" 200 (FileAnswer $mainFiles[$n])
    }
    $sp = "/repos/cretula/cretula/contents/ops/signer/sign_release.ps1?ref=$mainCommit"
    $changed = [Text.Encoding]::ASCII.GetBytes([Text.Encoding]::ASCII.GetString($mainFiles['sign_release.ps1']) + "# changed`n")
    if ($tweak -eq 'file-other-blob') { Set-Route $sp 200 (FileAnswer $changed) }
    if ($tweak -eq 'file-content-not-its-blob') { Set-Route $sp 200 (FileAnswer $changed (Get-GitBlobSha $mainFiles['sign_release.ps1'])) }
    if ($tweak -eq 'branch-network') { Set-Route '/repos/cretula/cretula/branches/main' 0 $null 'The remote name could not be resolved' }
    if ($tweak -eq 'listing-403') { Set-Route "/repos/cretula/cretula/contents/ops/signer?ref=$mainCommit" 403 $null 'rate limit' }
    if ($tweak -eq 'file-network') { Set-Route $sp 0 $null 'timed out' }
    if ($tweak -eq 'no-signer') { Set-Route "/repos/cretula/cretula/contents/ops/signer?ref=$mainCommit" 404 $null 'Not Found' }
}

$confBytes = [Text.Encoding]::ASCII.GetBytes("# test conf, not a real key file`n")
# A bin as installed before: older scripts, release-key.conf, reviewed.sha256.
function New-Bin([string]$name, [switch]$Current, [switch]$NoReviewed, [switch]$Empty) {
    $d = Join-Path $tmp $name
    [void](New-Item -ItemType Directory -Path $d)
    if ($Empty) { return $d }
    foreach ($n in $Managed) {
        $b = $mainFiles[$n]
        if (-not $Current) { $b = [Text.Encoding]::ASCII.GetBytes("# an older version`r`n" + [Text.Encoding]::ASCII.GetString($b)) }
        [IO.File]::WriteAllBytes((Join-Path $d $n), $b)
    }
    [IO.File]::WriteAllBytes((Join-Path $d 'release-key.conf'), $confBytes)
    if (-not $NoReviewed) {
        $lines = foreach ($n in @('messages.zh-TW.txt', 'release-key.conf', 'run.ps1', 'sign_release.ps1')) { (Get-FileSha256 (Join-Path $d $n)) + '  ' + $n }
        [IO.File]::WriteAllText((Join-Path $d 'reviewed.sha256'), (($lines -join "`r`n") + "`r`n"), [Text.Encoding]::ASCII)
    }
    return $d
}
function Get-Snapshot([string]$d) {
    return ((Get-ChildItem -LiteralPath $d -Force | Sort-Object Name | ForEach-Object { $_.Name + '=' + (Get-FileSha256 $_.FullName) }) -join ';')
}
function UpdateCase([string]$label, [string]$tweak, [string]$want, [string]$whyWant = '', [switch]$Current) {
    $d = New-Bin ('u-' + [Guid]::NewGuid().ToString('N').Substring(0, 8)) -Current:$Current
    $before = Get-Snapshot $d
    Set-Main $tweak
    $r = Update-Signer $d (Read-Reviewed (Join-Path $d 'reviewed.sha256'))
    $ok = $r.Result -eq $want -and (-not $whyWant -or $r.Why.Contains($whyWant))
    if ($want -ne 'updated') { $ok = $ok -and ((Get-Snapshot $d) -ceq $before) }
    Check $label $ok ("got $($r.Result): $($r.Why)")
    return $d
}

$d = UpdateCase 'update: older scripts in bin are replaced by main''s' '' 'updated'
$rev = Read-Reviewed (Join-Path $d 'reviewed.sha256')
$same = $true
foreach ($n in $Managed) { $same = $same -and ((Get-FileSha256 (Join-Path $d $n)) -ceq (Get-Sha256Hex $mainFiles[$n])) -and ($rev[$n] -ceq (Get-Sha256Hex $mainFiles[$n])) }
Check 'update: bin and reviewed.sha256 now hold main''s files' $same
Check 'update: the release-key.conf line is kept as it was' ($rev['release-key.conf'] -ceq (Get-Sha256Hex $confBytes) -and $rev.Count -eq 4)
Check 'update: release-key.conf is not touched' ((Get-FileSha256 (Join-Path $d 'release-key.conf')) -ceq (Get-Sha256Hex $confBytes))
Set-Main ''
$r = Update-Signer $d $rev
Check 'update: a second run finds bin up to date' ($r.Result -eq 'current' -and $r.Commit -eq $mainCommit) "got $($r.Result): $($r.Why)"
[void](UpdateCase 'update: bin already holds main''s files' '' 'current' -Current)
[void](UpdateCase 'update: the downloaded file is not the one the listing names' 'file-other-blob' 'refused' 'not the one the folder listing names')
[void](UpdateCase 'update: the downloaded content does not have its own blob SHA' 'file-content-not-its-blob' 'refused' 'does not have the blob SHA')
[void](UpdateCase 'update: main''s file is not the pinned one' 'pin-wrong' 'refused' 'SHA-256 pinned')
[void](UpdateCase 'update: bin equals main, but main''s pin differs' 'pin-wrong' 'refused' 'SHA-256 pinned' -Current)
[void](UpdateCase 'update: the workflow file pins only two files' 'pin-missing' 'refused' 'does not pin ops/signer/run.ps1')
[void](UpdateCase 'update: main has no messages file' 'listing-no-messages' 'refused' 'has no file ops/signer/messages.zh-TW.txt')
[void](UpdateCase 'update: main has no ops/signer' 'no-signer' 'refused' 'has no ops/signer')
[void](UpdateCase 'update: no network: bin is used as it is' 'branch-network' 'unavailable' 'no answer from api.github.com')
[void](UpdateCase 'update: rate limit: bin is used as it is' 'listing-403' 'unavailable' 'HTTP 403')
[void](UpdateCase 'update: network lost during a download: nothing written' 'file-network' 'unavailable' 'no answer')
[void](UpdateCase 'update: the workflow file does not pin install_signer.ps1' 'pin-missing-installer' 'refused' 'does not pin ops/signer/install_signer.ps1')
$r = $null
foreach ($pair in @(@('listing-403', 'limit'), @('branch-network', 'network'), @('pin-wrong', 'not_pinned'), @('file-other-blob', 'not_listed'), @('no-signer', 'no_signer'))) {
    $d = New-Bin ('c-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
    Set-Main $pair[0]
    $r = Update-Signer $d (Read-Reviewed (Join-Path $d 'reviewed.sha256'))
    Check ('update: ' + $pair[0] + ' is shown as ' + $pair[1]) ($r.Code -ceq $pair[1]) ("got $($r.Result) $($r.Code)")
}

# An update that stopped half way: the scripts are main's already, but
# reviewed.sha256 still has the old lines; and a <name>.new left behind.
$d = New-Bin ('h-' + [Guid]::NewGuid().ToString('N').Substring(0, 8)) -Current
$p = Join-Path $d 'reviewed.sha256'
[IO.File]::WriteAllLines($p, @([IO.File]::ReadAllLines($p) | ForEach-Object { if ($_ -match 'sign_release') { ('5' * 64) + '  sign_release.ps1' } else { $_ } }))
[IO.File]::WriteAllText((Join-Path $d 'run.ps1.new'), 'half written')
[IO.File]::WriteAllText((Join-Path $d 'reviewed.sha256.new'), 'half written')
Remove-SwapLeftovers $d
Check 'half way: the .new files are removed at start' (-not (Test-Path (Join-Path $d 'run.ps1.new')) -and -not (Test-Path (Join-Path $d 'reviewed.sha256.new')))
Set-Main ''
$r = Update-Signer $d (Read-Reviewed $p)
$rev = Read-Reviewed $p
Check 'half way: the next start repairs reviewed.sha256' ($r.Result -eq 'repaired' -and $rev['sign_release.ps1'] -ceq (Get-Sha256Hex $mainFiles['sign_release.ps1']) -and $rev['release-key.conf'] -ceq (Get-Sha256Hex $confBytes)) "got $($r.Result)"
$r = Update-Signer $d $rev
Check 'half way: after the repair bin is up to date' ($r.Result -eq 'current') "got $($r.Result)"
Check 'half way: no .new file is left after an update' (@(Get-ChildItem -LiteralPath $d -Filter '*.new').Count -eq 0)

# What the screen does with an update result. Input through [Console]::SetIn.
function Stop-Run([string]$key, [string]$english, [string]$extra = '') { [void](T $key $english); throw "STOP $key" }
function UpdateScreen([string]$label, [string]$want, $u, [string]$typed) {
    [Console]::SetIn((New-Object IO.StringReader $typed))
    try { $got = Confirm-Update $u 6>$null } catch { $got = $_.Exception.Message } finally { [Console]::SetIn($realIn) }
    Check $label ($got -ceq $want) "got '$got'"
}
$limit = New-Outcome 'unavailable' 'api.github.com refused the anonymous request (branch main, HTTP 403; hourly limit?)' 'limit'
UpdateScreen 'update screen: hourly limit, Enter cancels' 'STOP cancelled' $limit "`n"
UpdateScreen 'update screen: hourly limit, ended input cancels' 'STOP cancelled' $limit ''
UpdateScreen 'update screen: hourly limit, y goes on with bin' 'go' $limit "y`n"
UpdateScreen 'update screen: no network, y goes on' 'go' (New-Outcome 'unavailable' 'no answer' 'network') "y`n"
UpdateScreen 'update screen: refused, stops with the reason' 'STOP update_refused' (New-Outcome 'refused' 'x' 'not_pinned') "y`n"
UpdateScreen 'update screen: updated, starts again' 'restart' (New-Outcome 'updated' '') ''
UpdateScreen 'update screen: repaired, goes on' 'go' (New-Outcome 'repaired' '') ''
UpdateScreen 'update screen: current, goes on' 'go' (New-Outcome 'current' '') ''

function InstallCase([string]$label, [string]$tweak, [string]$want, [scriptblock]$prepare, [string]$commitArg = '') {
    $d = New-Bin ('i-' + [Guid]::NewGuid().ToString('N').Substring(0, 8)) -Empty
    & $prepare $d
    $before = Get-Snapshot $d
    Set-Main $tweak
    $r = Install-Signer $d $commitArg
    $ok = $r.Result -eq $want
    if ($want -ne 'installed') { $ok = $ok -and ((Get-Snapshot $d) -ceq $before) }
    Check $label $ok ("got $($r.Result): $($r.Why)")
    return @{ Dir = $d; Out = $r }
}
$i = InstallCase 'setup: empty bin' '' 'installed' { param($d) }
$rev = Read-Reviewed (Join-Path $i.Dir 'reviewed.sha256')
Check 'setup: reviewed.sha256 lists the three files' ($rev.Count -eq 3 -and $rev['run.ps1'] -ceq (Get-Sha256Hex $mainFiles['run.ps1']))
$i = InstallCase 'setup: old bin with release-key.conf and its recorded hash' '' 'installed' {
    param($d)
    [IO.File]::WriteAllBytes((Join-Path $d 'release-key.conf'), $confBytes)
    [IO.File]::WriteAllBytes((Join-Path $d 'run.ps1'), [Text.Encoding]::ASCII.GetBytes("old`n"))
    [IO.File]::WriteAllText((Join-Path $d 'reviewed.sha256'), (('9' * 64) + '  release-key.conf' + "`r`n" + ('8' * 64) + '  run.ps1' + "`r`n" + ('7' * 64) + '  gone.ps1' + "`r`n"), [Text.Encoding]::ASCII)
}
$rev = Read-Reviewed (Join-Path $i.Dir 'reviewed.sha256')
Check 'setup: the recorded release-key.conf hash is kept, not recomputed' ($rev['release-key.conf'] -ceq ('9' * 64) -and -not $i.Out.ConfAdded)
Check 'setup: a line for a file no longer in bin is dropped' (-not $rev.ContainsKey('gone.ps1') -and $rev.Count -eq 4)
$i = InstallCase 'setup: release-key.conf with no recorded hash' '' 'installed' { param($d) [IO.File]::WriteAllBytes((Join-Path $d 'release-key.conf'), $confBytes) }
$rev = Read-Reviewed (Join-Path $i.Dir 'reviewed.sha256')
Check 'setup: its current hash is recorded and the screen says so' ($rev['release-key.conf'] -ceq (Get-Sha256Hex $confBytes) -and $i.Out.ConfAdded)
[void](InstallCase 'setup: a file whose blob SHA differs: nothing written' 'file-other-blob' 'refused' { param($d) [IO.File]::WriteAllBytes((Join-Path $d 'release-key.conf'), $confBytes) })
[void](InstallCase 'setup: a file that is not the pinned one: nothing written' 'pin-wrong' 'refused' { param($d) })
[void](InstallCase 'setup: no network: nothing written' 'branch-network' 'unavailable' { param($d) })
[void](InstallCase 'setup: the command''s commit is main''s: installed' '' 'installed' { param($d) } $mainCommit)
[void](InstallCase 'setup: main moved after the command read it: nothing written' '' 'refused' { param($d) } ('1' * 40))

# The one-time setup command, as release-candidate.yml shows it, run with
# the web requests and the second PowerShell replaced: it starts
# install_signer.ps1 only when its SHA-256 is the pinned one.
$cmdLine = @($rcText.Split([char]10) | Where-Object { $_.StartsWith('  #   [Net.ServicePointManager]') })
Check 'the setup command is one comment line in release-candidate.yml' ($cmdLine.Count -eq 1)
$setupCmd = $cmdLine[0].TrimEnd([char]13).Substring(6)
Check 'RELEASING.md quotes the setup command word for word' ([IO.File]::ReadAllText((Join-Path $here '..\..\RELEASING.md')).Contains($setupCmd))
$installerBytes = [IO.File]::ReadAllBytes($installPs1)
function Invoke-SetupCommand([byte[]]$served, [string]$pinFor) {
    $script:Started = $null
    $script:Served = $served
    $pinsNow = @{}
    foreach ($n in $Pinned) { $pinsNow[$n] = Get-Sha256Hex $mainFiles[$n] }
    $pinsNow['install_signer.ps1'] = $pinFor
    $script:Workflow = [Text.Encoding]::ASCII.GetString((PinsText $pinsNow))
    $setupTemp = Join-Path $tmp ('s-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
    [void](New-Item -ItemType Directory -Path $setupTemp)
    $oldTemp = $env:TEMP
    $env:TEMP = $setupTemp
    try {
        & {
            function Invoke-RestMethod { param([switch]$UseBasicParsing, [Parameter(Position = 0)][string]$Uri)
                if ($Uri -cne 'https://api.github.com/repos/cretula/cretula/branches/main') { throw "unexpected $Uri" }
                return [pscustomobject]@{ commit = [pscustomobject]@{ sha = $mainCommit } } }
            function Invoke-WebRequest { param([switch]$UseBasicParsing, [Parameter(Position = 0)][string]$Uri, [string]$OutFile)
                $base = "https://raw.githubusercontent.com/cretula/cretula/$mainCommit"
                if ($Uri -ceq "$base/ops/signer/install_signer.ps1" -and $OutFile) { [IO.File]::WriteAllBytes($OutFile, $script:Served); return }
                if ($Uri -ceq "$base/.github/workflows/release-candidate.yml" -and -not $OutFile) { return [pscustomobject]@{ Content = $script:Workflow } }
                throw "unexpected $Uri" }
            function powershell { $script:Started = ($args -join ' ') }
            Invoke-Expression $setupCmd
        } 6>$null
    } finally { $env:TEMP = $oldTemp }
    return $script:Started
}
$got = Invoke-SetupCommand $installerBytes (Get-Sha256Hex $installerBytes)
Check 'setup command: the pinned installer is started with -File and -Commit <main>' ($null -ne $got -and $got.StartsWith('-NoProfile -ExecutionPolicy Bypass -File ') -and $got.EndsWith("\install_signer.ps1 -Commit $mainCommit")) "got '$got'"
$tampered = [Text.Encoding]::ASCII.GetBytes([Text.Encoding]::ASCII.GetString($installerBytes) + "# changed`n")
$got = Invoke-SetupCommand $tampered (Get-Sha256Hex $installerBytes)
Check 'setup command: an installer that is not the pinned one is not started' ($null -eq $got) "got '$got'"
$got = Invoke-SetupCommand $installerBytes ('0' * 64)
Check 'setup command: a pin for another installer starts nothing' ($null -eq $got) "got '$got'"

# ======================================================== run.ps1 as a whole, no update

Write-Output 'run.ps1 started with -NoUpdate, sign_release.ps1 replaced by a stub'
function New-RunBin([string]$name) {
    $d = Join-Path $tmp $name
    [void](New-Item -ItemType Directory -Path $d)
    Copy-Item -LiteralPath $runPs1, $messagesFile -Destination $d
    [IO.File]::WriteAllText((Join-Path $d 'sign_release.ps1'), "param([switch]`$Rehearsal)`nWrite-Output ('stub ran, rehearsal=' + `$Rehearsal)`nexit 7`n", [Text.Encoding]::ASCII)
    [IO.File]::WriteAllBytes((Join-Path $d 'release-key.conf'), $confBytes)
    $lines = foreach ($n in @('messages.zh-TW.txt', 'release-key.conf', 'run.ps1', 'sign_release.ps1')) { (Get-FileSha256 (Join-Path $d $n)) + '  ' + $n }
    [IO.File]::WriteAllText((Join-Path $d 'reviewed.sha256'), (($lines -join "`n") + "`n"), [Text.Encoding]::ASCII)
    return $d
}
function RunCase([string]$label, [int]$wantCode, [string]$wantText, [scriptblock]$prepare, [string[]]$extraArgs) {
    $d = New-RunBin ('r-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
    & $prepare $d
    $out = & (Join-Path $PSHOME 'powershell.exe') -NoProfile -ExecutionPolicy Bypass -File (Join-Path $d 'run.ps1') -NoUpdate @extraArgs 2>&1 6>&1 | Out-String
    $code = $LASTEXITCODE
    Check $label ($code -eq $wantCode -and $out.Contains($wantText)) "exit $code"
}
RunCase 'run: every hash matches, sign_release.ps1 runs (rehearsal)' 7 'stub ran, rehearsal=True' { param($d) } @('-Rehearsal')
RunCase 'run: every hash matches, sign_release.ps1 runs (real)' 7 'stub ran, rehearsal=False' { param($d) } @()
RunCase 'run: a changed sign_release.ps1 stops it' 1 'sign_release.ps1' { param($d) Add-Content -LiteralPath (Join-Path $d 'sign_release.ps1') -Value '# changed' } @()
RunCase 'run: a changed release-key.conf stops it' 1 'release-key.conf' { param($d) Add-Content -LiteralPath (Join-Path $d 'release-key.conf') -Value '# changed' } @()
RunCase 'run: a file not in reviewed.sha256 stops it' 1 'extra.ps1' { param($d) [IO.File]::WriteAllText((Join-Path $d 'extra.ps1'), '#') } @()
RunCase 'run: no reviewed.sha256 stops it' 1 'reviewed.sha256' { param($d) Remove-Item -LiteralPath (Join-Path $d 'reviewed.sha256') } @()
RunCase 'run: a .new file an interrupted update left is removed, then it runs' 7 'stub ran' { param($d) [IO.File]::WriteAllText((Join-Path $d 'sign_release.ps1.new'), 'half') } @()
RunCase 'run: real signing needs release-key.conf in reviewed.sha256' 1 'reviewed.sha256' {
    param($d)
    $p = Join-Path $d 'reviewed.sha256'
    [IO.File]::WriteAllLines($p, @([IO.File]::ReadAllLines($p) | Where-Object { $_ -notmatch 'release-key.conf' }))
    Remove-Item -LiteralPath (Join-Path $d 'release-key.conf')
} @()

# ======================================================== live, read only

if ($Live) {
    Write-Output 'live: anonymous GET requests to api.github.com'
    . ([scriptblock]::Create((Get-Defs $runPs1 @('Invoke-GitHubGet') @())))
    $b = Invoke-GitHubGet '/repos/cretula/cretula/branches/main'
    $head = Get-Prop (Get-Prop $b.Body 'commit') 'sha'
    Check 'live: branch main names a commit' ($b.Status -eq 200 -and [string]$head -cmatch '^[0-9a-f]{40}$') "HTTP $($b.Status) $($b.Error)"
    if ($b.Status -eq 200) {
        $f = Read-GitHubFile $head 'Cargo.toml'
        Check 'live: a file from the contents API has the blob SHA GitHub gives' ($f.Result -eq 'ok') "$($f.Result): $($f.Why)"
        $m = Get-MainSigner
        $signerOnMain = $m.Result -eq 'ok'
        Check 'live: Get-MainSigner reads main (ok once ops/signer is merged, refused before)' (($m.Result -eq 'ok') -or ($m.Result -eq 'refused' -and $m.Why.Contains('has no ops/signer'))) "$($m.Result): $($m.Why)"
        $liveInfo = @{ Version = '0.0.0'; Commit = [string]$head; CiRun = '1'; ListHash = ('0' * 64) }
        $r = Test-ListOnGitHub $liveInfo
        Check 'live: a made-up list on main''s head is not confirmed (missing, or refused by a real status)' ($r.Result -eq 'missing' -or $r.Result -eq 'refused') "$($r.Result): $($r.Why)"
        $r = Test-ListOnGitHub @{ Version = '0.0.0'; Commit = ('0123456789' * 4); CiRun = '1'; ListHash = ('0' * 64) }
        Check 'live: a commit that is not in the repository is refused' ($r.Result -eq 'refused') "$($r.Result): $($r.Why)"
    }
}

Remove-Item -LiteralPath $tmp -Recurse -Force
if ($script:failed -eq 0) { Write-Output ("signer $($script:total)/$($script:total) ok"); exit 0 }
Write-Output ("signer $($script:total - $script:failed)/$($script:total) FAILED")
exit 1
