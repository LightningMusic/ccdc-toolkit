#Requires -Version 5.1
<#
.SYNOPSIS
    Test harness for modules\Invoke-CcdcAutopilot.ps1. Runs the REAL
    script from a scratch copy, with the modules it calls replaced by
    trivial stand-ins that just record their own name and arguments.

    Autopilot's own value is the sequencing/gating logic around those
    calls, not re-exercising each sub-module's own (separately tested)
    hardening logic -- and several of those real modules would otherwise
    try to touch real Windows Firewall rules, install a real Sysmon
    driver, etc. if actually run. Only the de-admin sweep and the
    continuous-watcher step call shared functions directly rather than
    an external script, so those get real global-function fakes instead
    (Get-ADUser, Get-LocalGroupMember, Remove-*GroupMember, Start-Process).

.PARAMETER Elevated
    What the faked Test-CcdcElevated returns. $false exercises
    autopilot's own hard stop.

.PARAMETER AdMemberships
    "Name=Group" pairs, e.g. 'alice=Domain Admins'. One entry per
    (account, group) pair; an account in two groups gets two entries.

.PARAMETER StepThrows
    The firewall-baseline stub throws instead of recording itself, to
    prove one step failing doesn't stop the rest of the run.
#>
param(
    [Parameter(Mandatory)][string]$RepoRoot,
    [Parameter(Mandatory)][string]$WorkDir,
    # Comma-joined, not a real array: -File does not greedily bind multiple
    # trailing tokens to an array parameter the way splatting inside a
    # PowerShell process does, so a caller spawning THIS harness as a child
    # process has to pass one delimited string instead.
    [string]$InputsCsv = '',
    [switch]$NotElevated,
    [switch]$AllowDisableDnsRecursion,
    [switch]$IncludeRiskyExploitFixes,
    [string]$AdMembershipsCsv = '',
    [string]$LocalAdminsCsv = '',
    [string]$SplunkIndexerAddress,
    [switch]$StepThrows
)
$Inputs = @($InputsCsv -split ',' | Where-Object { $_ })
$AdMemberships = @($AdMembershipsCsv -split ',' | Where-Object { $_ })
$LocalAdmins = @($LocalAdminsCsv -split ',' | Where-Object { $_ })

$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null
$recorderPath = Join-Path $WorkDir 'recorder.log'
Set-Content -Path $recorderPath -Value '' -Encoding UTF8
$env:CCDC_AUTOPILOT_TEST_RECORDER = $recorderPath

$modulesDir = Join-Path $WorkDir 'modules'
New-Item -ItemType Directory -Path $modulesDir -Force | Out-Null
foreach ($f in 'Common.psm1', 'CcdcLogic.ps1', 'Invoke-CcdcAutopilot.ps1') {
    Copy-Item -Path (Join-Path $RepoRoot "modules\$f") -Destination (Join-Path $modulesDir $f) -Force
}
# Invoke-CcdcAutopilot.ps1 does `Import-Module Common.psm1 -Force`, which
# re-exports Common.psm1's OWN functions into the session -- a pre-existing
# `function global:Test-CcdcElevated {...}` defined before that import gets
# overwritten by the real one the moment Import-Module runs. Appending an
# override to the END of the scratch copy instead works, because within one
# module file the LAST definition of a given function name wins, after its
# own Export-ModuleMember line has already named it for export.
$elevatedLiteral = if ($NotElevated) { '$false' } else { '$true' }
Add-Content -Path (Join-Path $modulesDir 'Common.psm1') -Value "`nfunction Test-CcdcElevated { $elevatedLiteral }`nfunction Test-CcdcDomainController { `$false }"

$stubText = '$a = ($args -join [char]32); Add-Content -Path $env:CCDC_AUTOPILOT_TEST_RECORDER -Value ("$($MyInvocation.MyCommand.Name)|$a")'
$throwingStubText = 'throw "fake firewall failure (StepThrows)"'
foreach ($name in 'Invoke-FirewallBaseline.ps1', 'Get-EnvironmentInventory.ps1', 'Install-Sysmon.ps1', 'Install-SplunkForwarder.ps1', 'Invoke-ExploitAudit.ps1', 'Invoke-ADHardening.ps1', 'Invoke-DnsHardening.ps1', 'Invoke-IISHardening.ps1', 'Invoke-ConfigBaseline.ps1') {
    $text = if ($StepThrows -and $name -eq 'Invoke-FirewallBaseline.ps1') { $throwingStubText } else { $stubText }
    Set-Content -Path (Join-Path $modulesDir $name) -Value $text -Encoding UTF8
}

New-Item -ItemType Directory -Path (Join-Path $WorkDir 'config') -Force | Out-Null
if ($SplunkIndexerAddress) {
    Set-Content -Path (Join-Path $WorkDir 'config\answers.local.psd1') -Value "@{ SplunkIndexerAddress = '$SplunkIndexerAddress' }" -Encoding UTF8
}

$global:AutopilotInputQueue = New-Object System.Collections.Generic.List[string]
foreach ($i in @($Inputs)) { $global:AutopilotInputQueue.Add([string]$i) }
function global:Read-Host {
    param([Parameter(Position = 0)]$Prompt, [switch]$AsSecureString)
    if ($global:AutopilotInputQueue.Count -eq 0) { return '' }
    $v = $global:AutopilotInputQueue[0]; $global:AutopilotInputQueue.RemoveAt(0)
    return $v
}

$global:AutopilotStartProcessCalls = New-Object System.Collections.Generic.List[string]
function global:Start-Process {
    param($FilePath, $ArgumentList)
    $global:AutopilotStartProcessCalls.Add("$FilePath|$($ArgumentList -join ' ')")
}

$global:AutopilotFakeAdUsers = New-Object System.Collections.Generic.List[string]
$global:AutopilotFakeAdMemberOf = @{}
foreach ($pair in @($AdMemberships)) {
    $parts = $pair -split '=', 2
    if ($parts.Count -lt 2) { continue }
    $name = $parts[0]; $group = $parts[1]
    if (-not $global:AutopilotFakeAdUsers.Contains($name)) { $global:AutopilotFakeAdUsers.Add($name) }
    if (-not $global:AutopilotFakeAdMemberOf.ContainsKey($name)) { $global:AutopilotFakeAdMemberOf[$name] = New-Object System.Collections.Generic.List[string] }
    $global:AutopilotFakeAdMemberOf[$name].Add($group)
}
function global:Get-ADUser {
    param($Filter, $Properties, $ErrorAction)
    foreach ($n in $global:AutopilotFakeAdUsers) {
        $groups = @($global:AutopilotFakeAdMemberOf[$n])
        [pscustomobject]@{ SamAccountName = $n; MemberOf = @($groups | ForEach-Object { "CN=$_,OU=Groups,DC=lab,DC=local" }) }
    }
}
function global:Get-ADGroupMember {
    param($Identity, $ErrorAction)
    foreach ($n in $global:AutopilotFakeAdUsers) {
        if (@($global:AutopilotFakeAdMemberOf[$n]) -contains $Identity) { [pscustomobject]@{ SamAccountName = $n } }
    }
}
$global:AutopilotLocalAdminNames = @($LocalAdmins)
function global:Get-LocalGroupMember {
    param($Group, $ErrorAction)
    foreach ($n in $global:AutopilotLocalAdminNames) { [pscustomobject]@{ Name = "LOCALHOST\$n" } }
}
$global:AutopilotRemoveCalls = New-Object System.Collections.Generic.List[string]
function global:Remove-ADGroupMember {
    param($Identity, $Members, $Confirm, $ErrorAction)
    $global:AutopilotRemoveCalls.Add("AD|$Identity|$Members")
}
function global:Remove-LocalGroupMember {
    param($Group, $Member, $Confirm, $ErrorAction)
    $global:AutopilotRemoveCalls.Add("Local|$Group|$Member")
}

$script = Join-Path $modulesDir 'Invoke-CcdcAutopilot.ps1'
$autopilotArgs = @{ ModulesPath = $modulesDir }
if ($AllowDisableDnsRecursion) { $autopilotArgs['AllowDisableDnsRecursion'] = $true }
if ($IncludeRiskyExploitFixes) { $autopilotArgs['IncludeRiskyExploitFixes'] = $true }
try {
    & $script @autopilotArgs
} catch {
    Add-Content -Path $recorderPath -Value "HARNESS-THREW|$($_.Exception.Message)"
}

$backupFiles = @(Get-ChildItem -Path (Join-Path $WorkDir 'logs\backups') -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Name)" })
# Get-Content's returned strings carry hidden PSPath/PSDrive/PSProvider
# NoteProperties; ConvertTo-Json serializes those too unless each line is
# explicitly coerced back to a plain string first.
$result = [pscustomobject]@{
    Recorded     = @(Get-Content -LiteralPath $recorderPath -ErrorAction SilentlyContinue | ForEach-Object { "$_" } | Where-Object { $_ })
    StartProcess = @($global:AutopilotStartProcessCalls | ForEach-Object { "$_" })
    RemoveCalls  = @($global:AutopilotRemoveCalls | ForEach-Object { "$_" })
    BackupFiles  = $backupFiles
}
'@@RESULT@@' + ($result | ConvertTo-Json -Compress -Depth 6)
