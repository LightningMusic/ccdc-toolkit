#Requires -Version 5.1
<#
.SYNOPSIS
    Runs the safe, ordered steps of docs\RUNBOOK.md for you, in order:
    firewall baseline, discovery, Sysmon, Splunk (if configured), a
    de-admin sweep, the known-exploit audit, AD/DNS/IIS hardening, a
    config baseline, then starts the two continuous watchers in their own
    windows. Built so competition-day pressure -- forgetting a step,
    getting the order wrong, not remembering which menu number is next --
    isn't a reason real hardening doesn't happen.

.DESCRIPTION
    This is a SEQUENCER, not a new execution engine: every step below
    calls the SAME module the numbered menu already calls, in THIS
    session, not a child process. Every existing safety gate in this
    toolkit -- the credential-hardening ProtectedAccounts "type NONE"
    gate, AD hardening's two Read-Host prompts, DNS's -DisableRecursion
    warning, the firewall module's own self-reverting safety net -- fires
    exactly as it would from the menu. Autopilot does not try to
    eliminate or suppress any of them: nothing in this toolkit is built
    to run fully unattended, and quietly working around that in just this
    one script would trade a forgotten-step risk for a worse, silent one.

    What autopilot DOES automate: the order, the de-admin sweep's gather-
    and-filter step (one "type YES" before anything is actually removed,
    and it never touches the account you're currently running as), and
    opening the two continuous watchers (threat hunt, logon watch) each
    in their own window at the end, so remembering to start monitoring
    isn't also on you.

    What it deliberately leaves out, every time: resetting the password
    on the account you're actually using (it's the identity this session
    is running as -- do that yourself), full credential rotation (matches
    the team's own de-admin-sweep-first decision), and DNS's
    -DisableRecursion unless you explicitly ask for it.

    One step failing (a module throws) does not stop the rest from
    running -- see Invoke-CcdcAutopilotStep below.

.PARAMETER AllowDisableDnsRecursion
    Also passes -DisableRecursion to the DNS hardening step. Off by
    default -- see docs\RUNBOOK.md and Invoke-DnsHardening.ps1's own
    warning before turning this on; whether it's safe depends on whether
    anything in your topology needs this server to resolve external
    names.

.PARAMETER IncludeRiskyExploitFixes
    Also passes -IncludeRiskyFixes to the known-exploit audit step's
    -Fix pass, if you confirm it. Off by default -- read each flagged
    finding's own Risk line before turning this on.

.PARAMETER ModulesPath
    Where to find the modules this script calls. Defaults to this
    script's own folder; a test harness overrides it to point at a
    folder of fake stand-in scripts instead of the real ones.

.EXAMPLE
    .\modules\Invoke-CcdcAutopilot.ps1
    Runs every step in RUNBOOK order, asking at the handful of points
    that already need a human decision today.

.EXAMPLE
    .\modules\Invoke-CcdcAutopilot.ps1 -AllowDisableDnsRecursion
    Same, but the DNS step also disables recursion -- only pass this once
    you've confirmed nothing in your topology needs it.
#>
[CmdletBinding()]
param(
    [switch]$AllowDisableDnsRecursion,
    [switch]$IncludeRiskyExploitFixes,
    [string]$ModulesPath
)

Import-Module (Join-Path $PSScriptRoot 'Common.psm1') -Force
$session = Start-CcdcSession -RootPath (Split-Path -Parent $PSScriptRoot)
if (-not $ModulesPath) { $ModulesPath = $PSScriptRoot }

Write-CcdcLog -Level INFO -Message "Autopilot starting -- runs the RUNBOOK's safe, ordered steps for you. Each step keeps its OWN prompts and confirmations; this is a sequencer, not a way around them."
Assert-CcdcElevated -Because 'almost every step below needs admin rights to do anything real'
Show-CcdcTargetContext -RootPath $session.RootPath | Out-Null
$env:CCDC_TARGET_SHOWN = '1'

if ((Test-CcdcElevated) -eq $false) {
    Write-CcdcLog -Level ERROR -Message "This session is not elevated. Autopilot is about to run 10+ admin-requiring steps back to back -- failing once, now, beats ten separate partial failures later. Re-run this as Administrator."
    $env:CCDC_TARGET_SHOWN = $null
    Show-CcdcSummary
    Stop-CcdcSession
    return
}

Write-Host ""
Write-Host "About to run, IN ORDER, on this box: firewall baseline, discovery, Sysmon, Splunk (if configured), a de-admin sweep, the known-exploit audit, AD/DNS/IIS hardening, a config baseline, then start the two continuous watchers." -ForegroundColor Cyan
Write-Host "Ctrl+C at any time. Each step keeps its own prompts/confirmations -- this does not skip past any of them." -ForegroundColor Cyan
Write-Host "RUNBOOK step 7 -- reset the password on the ONE account you're actually using -- is NOT automated here, since it's the identity this session is running as. Do that yourself, now or right after this run." -ForegroundColor Yellow
Write-Host "Type YES to begin: " -NoNewline -ForegroundColor Yellow
if ((Read-CcdcInput) -ne 'YES') {
    Write-CcdcLog -Level WARN -Message "Cancelled. Nothing was run."
    $env:CCDC_TARGET_SHOWN = $null
    Show-CcdcSummary
    Stop-CcdcSession
    return
}

function Invoke-CcdcAutopilotStep {
    <#
    .SYNOPSIS
        Runs one step, logging a clear banner either side, and catching
        any throw so one step's failure can't take down the rest of the
        run -- same philosophy as the main menu's own Invoke-MenuAction,
        minus its blocking trailing Read-Host, which must never be reused
        here.
    #>
    param([string]$Name, [scriptblock]$Action)
    Write-CcdcLog -Level INFO -Message "=== $Name ==="
    try {
        & $Action
    } catch {
        Write-CcdcLog -Level ERROR -Message "$Name threw: $($_.Exception.Message) -- continuing with the next step."
    }
}

$ranSteps = New-Object System.Collections.Generic.List[string]
$skippedSteps = New-Object System.Collections.Generic.List[string]

Invoke-CcdcAutopilotStep -Name 'Firewall baseline' -Action {
    & (Join-Path $ModulesPath 'Invoke-FirewallBaseline.ps1')
    $ranSteps.Add('Firewall baseline')
}

Invoke-CcdcAutopilotStep -Name 'Discovery' -Action {
    & (Join-Path $ModulesPath 'Get-EnvironmentInventory.ps1')
    $ranSteps.Add('Discovery')
}

Invoke-CcdcAutopilotStep -Name 'Sysmon' -Action {
    & (Join-Path $ModulesPath 'Install-Sysmon.ps1')
    $ranSteps.Add('Sysmon')
}

Invoke-CcdcAutopilotStep -Name 'Splunk forwarder' -Action {
    $answers = Import-CcdcAnswers -RootPath $session.RootPath
    if ($answers.ContainsKey('SplunkIndexerAddress') -and $answers['SplunkIndexerAddress']) {
        & (Join-Path $ModulesPath 'Install-SplunkForwarder.ps1')
        $ranSteps.Add('Splunk forwarder')
    } else {
        Write-CcdcLog -Level INFO -Message "Skipped -- no SplunkIndexerAddress in config\answers.local.psd1 yet (it's a mandatory value with no safe default). Set it there, or run this step by hand (menu [7])."
        $skippedSteps.Add('Splunk forwarder (no SplunkIndexerAddress set)')
    }
}

Invoke-CcdcAutopilotStep -Name 'De-admin sweep' -Action {
    $me = ([System.Security.Principal.WindowsIdentity]::GetCurrent().Name -split '\\')[-1]
    $report = @(Get-CcdcPrivilegedAccountReport)
    if ($report.Count -eq 0) {
        Write-CcdcLog -Level OK -Message "No privileged-group members found to review."
        return
    }
    Write-Host ""
    Write-Host "Found $($report.Count) privileged-group membership(s):" -ForegroundColor Cyan
    foreach ($r in $report) {
        $tag = if ($r.Name -eq $me) { '  (you -- never auto-removed)' } else { '' }
        Write-Host "  $($r.Scope): $($r.Name) -- $($r.Group)$tag"
    }
    $toRemove = @($report | Where-Object { $_.Name -ne $me })
    if ($toRemove.Count -eq 0) {
        Write-CcdcLog -Level OK -Message "Only your own account showed up here -- nothing to remove."
        return
    }
    Write-Host "Remove the $($toRemove.Count) membership(s) above OTHER than your own account now? Type YES to proceed, anything else skips: " -NoNewline -ForegroundColor Yellow
    if ((Read-CcdcInput) -ne 'YES') {
        Write-CcdcLog -Level WARN -Message "Declined -- nobody was removed."
        $skippedSteps.Add('De-admin sweep (declined)')
        return
    }
    foreach ($r in $toRemove) {
        try {
            if ($r.Scope -eq 'AD') {
                Backup-CcdcState -Name "autopilot-ADGroup-$($r.Group)" -Data (Get-ADGroupMember -Identity $r.Group -ErrorAction Stop | ForEach-Object { $_.SamAccountName }) | Out-Null
                Remove-ADGroupMember -Identity $r.Group -Members $r.Name -Confirm:$false -ErrorAction Stop
            } else {
                Backup-CcdcState -Name "autopilot-LocalGroup-$($r.Group)" -Data (Get-LocalGroupMember -Group $r.Group -ErrorAction Stop | ForEach-Object { "$($_.Name)" }) | Out-Null
                Remove-LocalGroupMember -Group $r.Group -Member $r.Name -Confirm:$false -ErrorAction Stop
            }
            Write-CcdcLog -Level OK -Message "Removed $($r.Name) from $($r.Group)."
        } catch {
            Write-CcdcLog -Level ERROR -Message "Couldn't remove $($r.Name) from $($r.Group): $($_.Exception.Message)"
        }
    }
    $ranSteps.Add('De-admin sweep')
}

Invoke-CcdcAutopilotStep -Name 'Known-exploit audit' -Action {
    & (Join-Path $ModulesPath 'Invoke-ExploitAudit.ps1')
    $ranSteps.Add('Known-exploit audit (read-only)')
    Write-Host "Apply the SAFE fixes now? Type YES to proceed, anything else skips: " -NoNewline -ForegroundColor Yellow
    if ((Read-CcdcInput) -eq 'YES') {
        if ($IncludeRiskyExploitFixes) {
            & (Join-Path $ModulesPath 'Invoke-ExploitAudit.ps1') -Fix -IncludeRiskyFixes
            $ranSteps.Add('Known-exploit audit (-Fix -IncludeRiskyFixes)')
        } else {
            & (Join-Path $ModulesPath 'Invoke-ExploitAudit.ps1') -Fix
            $ranSteps.Add('Known-exploit audit (-Fix)')
        }
    } else {
        $skippedSteps.Add('Known-exploit audit fixes (declined)')
    }
}

Invoke-CcdcAutopilotStep -Name 'AD hardening' -Action {
    & (Join-Path $ModulesPath 'Invoke-ADHardening.ps1')
    $ranSteps.Add('AD hardening')
}

Invoke-CcdcAutopilotStep -Name 'DNS hardening' -Action {
    if ($AllowDisableDnsRecursion) {
        & (Join-Path $ModulesPath 'Invoke-DnsHardening.ps1') -SecureZoneTransfers -SecureDynamicUpdates -HardenCache -DisableRecursion
        $ranSteps.Add('DNS hardening (including -DisableRecursion)')
    } else {
        & (Join-Path $ModulesPath 'Invoke-DnsHardening.ps1') -SecureZoneTransfers -SecureDynamicUpdates -HardenCache
        $ranSteps.Add('DNS hardening (safe three)')
    }
}

Invoke-CcdcAutopilotStep -Name 'IIS/FTP hardening' -Action {
    & (Join-Path $ModulesPath 'Invoke-IISHardening.ps1')
    $ranSteps.Add('IIS/FTP hardening')
}

Invoke-CcdcAutopilotStep -Name 'Config baseline' -Action {
    & (Join-Path $ModulesPath 'Invoke-ConfigBaseline.ps1') -Action Capture
    $ranSteps.Add('Config baseline captured')
}

Invoke-CcdcAutopilotStep -Name 'Continuous watchers' -Action {
    $exe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $threatHuntPath = Join-Path $ModulesPath 'Invoke-ThreatHunt.ps1'
    $logonWatchPath = Join-Path $ModulesPath 'Invoke-LogonWatch.ps1'
    Start-Process -FilePath $exe -ArgumentList (Get-CcdcModuleLaunchArgs -ScriptPath $threatHuntPath -ExtraArgs @('-Continuous')) | Out-Null
    Start-Process -FilePath $exe -ArgumentList (Get-CcdcModuleLaunchArgs -ScriptPath $logonWatchPath -ExtraArgs @('-Continuous')) | Out-Null
    $ranSteps.Add('Continuous watchers started (2 new windows: threat hunt, logon watch)')
}

Write-Host ""
Write-Host "==================== AUTOPILOT SUMMARY ====================" -ForegroundColor White
Write-Host "Ran:" -ForegroundColor Green
foreach ($s in $ranSteps) { Write-Host "  $s" }
if ($skippedSteps.Count -gt 0) {
    Write-Host "Skipped/declined:" -ForegroundColor Yellow
    foreach ($s in $skippedSteps) { Write-Host "  $s" }
}
Write-Host "Still manual, every time:" -ForegroundColor Yellow
Write-Host "  - Reset the password on the ONE account you're actually using (RUNBOOK step 7)"
Write-Host "  - Full credential rotation (Invoke-CredentialHardening.ps1) -- not run by default"
if (-not $AllowDisableDnsRecursion) { Write-Host "  - DNS recursion was left untouched -- see Invoke-DnsHardening.ps1's own warning before deciding" }
Write-Host "=============================================================" -ForegroundColor White

$env:CCDC_TARGET_SHOWN = $null
Show-CcdcSummary
Stop-CcdcSession
