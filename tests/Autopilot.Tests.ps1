#Requires -Version 5.1
# Tests for modules\Invoke-CcdcAutopilot.ps1. Runs the REAL script in a child
# Windows PowerShell 5.1 process, with the modules it calls replaced by
# trivial recording stand-ins (see tests\helpers\AutopilotHarness.ps1) --
# autopilot's own job is sequencing/gating, not re-exercising each module's
# separately-tested hardening logic. Windows only.
#
#   Invoke-Pester .\tests\Autopilot.Tests.ps1

$script:RepoRoot = Split-Path -Parent $PSScriptRoot
$script:Harness = Join-Path $PSScriptRoot 'helpers\AutopilotHarness.ps1'
$script:Engine = $null
$ps51 = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
if ($env:OS -eq 'Windows_NT' -and (Test-Path $ps51)) { $script:Engine = $ps51 }

function script:Invoke-AutopilotHarness {
    param(
        [string[]]$Inputs = @(),
        [switch]$NotElevated,
        [switch]$AllowDisableDnsRecursion,
        [switch]$IncludeRiskyExploitFixes,
        [string[]]$AdMemberships = @(),
        [string[]]$LocalAdmins = @(),
        [string]$SplunkIndexerAddress,
        [switch]$StepThrows
    )
    $work = Join-Path ([System.IO.Path]::GetTempPath()) ("autopilottest-" + [guid]::NewGuid())
    $harnessArgs = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $script:Harness,
                      '-RepoRoot', $script:RepoRoot, '-WorkDir', $work)
    if ($NotElevated) { $harnessArgs += '-NotElevated' }
    if ($Inputs.Count -gt 0) { $harnessArgs += '-InputsCsv'; $harnessArgs += ($Inputs -join ',') }
    if ($AllowDisableDnsRecursion) { $harnessArgs += '-AllowDisableDnsRecursion' }
    if ($IncludeRiskyExploitFixes) { $harnessArgs += '-IncludeRiskyExploitFixes' }
    if ($AdMemberships.Count -gt 0) { $harnessArgs += '-AdMembershipsCsv'; $harnessArgs += ($AdMemberships -join ',') }
    if ($LocalAdmins.Count -gt 0) { $harnessArgs += '-LocalAdminsCsv'; $harnessArgs += ($LocalAdmins -join ',') }
    if ($SplunkIndexerAddress) { $harnessArgs += '-SplunkIndexerAddress'; $harnessArgs += $SplunkIndexerAddress }
    if ($StepThrows) { $harnessArgs += '-StepThrows' }
    $lines = @(& $script:Engine @harnessArgs 2>&1 | ForEach-Object { "$_" })
    Remove-Item -Path $work -Recurse -Force -ErrorAction SilentlyContinue
    $resultLine = $lines | Where-Object { $_ -like '@@RESULT@@*' } | Select-Object -Last 1
    $result = $null
    if ($resultLine) { $result = $resultLine.Substring(10) | ConvertFrom-Json }
    [pscustomobject]@{
        Completed    = [bool]$result
        Log          = @($lines | Where-Object { $_ -notlike '@@RESULT@@*' })
        Recorded     = @($result.Recorded)
        StartProcess = @($result.StartProcess)
        RemoveCalls  = @($result.RemoveCalls)
        BackupFiles  = @($result.BackupFiles)
    }
}

Describe 'Invoke-CcdcAutopilot: happy path' {
    It 'calls every step module, in RUNBOOK order, and starts both continuous watchers' {
        if (-not $script:Engine) { return }
        $run = Invoke-AutopilotHarness -Inputs @('YES', 'YES', 'YES', 'YES')
        $run.Completed | Should Be $true
        $names = @($run.Recorded | ForEach-Object { ($_ -split '\|')[0] })
        $expectedOrder = 'Invoke-FirewallBaseline.ps1', 'Get-EnvironmentInventory.ps1', 'Install-Sysmon.ps1', 'Invoke-ExploitAudit.ps1', 'Invoke-ADHardening.ps1', 'Invoke-DnsHardening.ps1', 'Invoke-IISHardening.ps1', 'Invoke-ConfigBaseline.ps1'
        $positions = @($expectedOrder | ForEach-Object { [array]::IndexOf($names, $_) })
        ($positions -contains -1) | Should Be $false
        for ($i = 1; $i -lt $positions.Count; $i++) { ($positions[$i] -gt $positions[$i - 1]) | Should Be $true }
        (@($run.StartProcess | Where-Object { $_ -match 'Invoke-ThreatHunt\.ps1.*-Continuous' }).Count) | Should Be 1
        (@($run.StartProcess | Where-Object { $_ -match 'Invoke-LogonWatch\.ps1.*-Continuous' }).Count) | Should Be 1
    }
    It 'one step throwing does not stop the rest from running' {
        if (-not $script:Engine) { return }
        $run = Invoke-AutopilotHarness -Inputs @('YES', 'YES', 'YES', 'YES') -StepThrows
        $run.Completed | Should Be $true
        $names = @($run.Recorded | ForEach-Object { ($_ -split '\|')[0] })
        ($names -contains 'Invoke-ADHardening.ps1') | Should Be $true
        ($names -contains 'Invoke-ConfigBaseline.ps1') | Should Be $true
    }
}

Describe 'Invoke-CcdcAutopilot: elevation hard stop' {
    It 'refuses to run anything when not elevated' {
        if (-not $script:Engine) { return }
        $run = Invoke-AutopilotHarness -NotElevated
        $run.Completed | Should Be $true
        $run.Recorded.Count | Should Be 0
        $run.StartProcess.Count | Should Be 0
    }
}

Describe 'Invoke-CcdcAutopilot: cancelling the opening prompt' {
    It 'runs nothing when the opening "type YES" is declined' {
        if (-not $script:Engine) { return }
        $run = Invoke-AutopilotHarness -Inputs @('nope')
        $run.Completed | Should Be $true
        $run.Recorded.Count | Should Be 0
    }
}

Describe 'Invoke-CcdcAutopilot: Splunk step' {
    It 'is skipped, with a clear reason, when SplunkIndexerAddress is not set' {
        if (-not $script:Engine) { return }
        $run = Invoke-AutopilotHarness -Inputs @('YES', 'YES', 'YES', 'YES')
        $names = @($run.Recorded | ForEach-Object { ($_ -split '\|')[0] })
        ($names -contains 'Install-SplunkForwarder.ps1') | Should Be $false
        (@($run.Log | Where-Object { $_ -match 'Splunk' -and $_ -match 'Skipped' }).Count -gt 0) | Should Be $true
    }
    It 'runs when SplunkIndexerAddress IS set' {
        if (-not $script:Engine) { return }
        $run = Invoke-AutopilotHarness -Inputs @('YES', 'YES', 'YES', 'YES') -SplunkIndexerAddress '10.10.10.5'
        $names = @($run.Recorded | ForEach-Object { ($_ -split '\|')[0] })
        ($names -contains 'Install-SplunkForwarder.ps1') | Should Be $true
    }
}

Describe 'Invoke-CcdcAutopilot: DNS recursion opt-in' {
    It 'never passes -DisableRecursion unless -AllowDisableDnsRecursion was given' {
        if (-not $script:Engine) { return }
        $run = Invoke-AutopilotHarness -Inputs @('YES', 'YES', 'YES', 'YES')
        ($run.Recorded -match 'Invoke-DnsHardening\.ps1.*-DisableRecursion') | Should Be $null
    }
    It 'passes -DisableRecursion when -AllowDisableDnsRecursion was given' {
        if (-not $script:Engine) { return }
        $run = Invoke-AutopilotHarness -Inputs @('YES', 'YES', 'YES', 'YES') -AllowDisableDnsRecursion
        (@($run.Recorded | Where-Object { $_ -match 'Invoke-DnsHardening\.ps1.*-DisableRecursion' }).Count -gt 0) | Should Be $true
    }
}

Describe 'Invoke-CcdcAutopilot: known-exploit audit fixes' {
    It 'only runs -Fix after a "type YES"; declining leaves it at the read-only call' {
        if (-not $script:Engine) { return }
        # No AD/local-admin fakes configured, so the de-admin sweep finds
        # nothing and consumes no prompt of its own -- only 2 prompts fire:
        # the opening gate, then the exploit-audit fix gate.
        $run = Invoke-AutopilotHarness -Inputs @('YES', 'no')
        $exploitCalls = @($run.Recorded | Where-Object { $_ -like 'Invoke-ExploitAudit.ps1|*' })
        $exploitCalls.Count | Should Be 1
        $exploitCalls[0] | Should Not Match '-Fix'
    }
    It 'runs -Fix (not -IncludeRiskyFixes) by default after a "type YES"' {
        if (-not $script:Engine) { return }
        $run = Invoke-AutopilotHarness -Inputs @('YES', 'YES', 'YES', 'YES')
        $exploitCalls = @($run.Recorded | Where-Object { $_ -like 'Invoke-ExploitAudit.ps1|*' })
        $exploitCalls.Count | Should Be 2
        $exploitCalls[1] | Should Match '-Fix'
        $exploitCalls[1] | Should Not Match '-IncludeRiskyFixes'
    }
    It 'runs -Fix -IncludeRiskyFixes when -IncludeRiskyExploitFixes was given' {
        if (-not $script:Engine) { return }
        $run = Invoke-AutopilotHarness -Inputs @('YES', 'YES', 'YES', 'YES') -IncludeRiskyExploitFixes
        $exploitCalls = @($run.Recorded | Where-Object { $_ -like 'Invoke-ExploitAudit.ps1|*' })
        $exploitCalls[1] | Should Match '-IncludeRiskyFixes'
    }
}

Describe 'Invoke-CcdcAutopilot: de-admin sweep' {
    $script:Me = ([System.Security.Principal.WindowsIdentity]::GetCurrent().Name -split '\\')[-1]

    It 'declining removes nobody' {
        if (-not $script:Engine) { return }
        $run = Invoke-AutopilotHarness -Inputs @('YES', 'no', 'YES', 'YES', 'YES') -AdMemberships @('badguy=Domain Admins')
        $run.RemoveCalls.Count | Should Be 0
    }
    It 'accepting removes everyone EXCEPT the account currently running it' {
        if (-not $script:Engine) { return }
        $run = Invoke-AutopilotHarness -Inputs @('YES', 'YES', 'YES', 'YES', 'YES') -AdMemberships @("badguy=Domain Admins", "$($script:Me)=Domain Admins")
        (@($run.RemoveCalls | Where-Object { $_ -match 'badguy' }).Count -gt 0) | Should Be $true
        (@($run.RemoveCalls | Where-Object { $_ -match [regex]::Escape($script:Me) }).Count) | Should Be 0
    }
    It 'backs up the group membership before removing anyone' {
        if (-not $script:Engine) { return }
        $run = Invoke-AutopilotHarness -Inputs @('YES', 'YES', 'YES', 'YES', 'YES') -AdMemberships @('badguy=Domain Admins')
        ($run.RemoveCalls -contains 'AD|Domain Admins|badguy') | Should Be $true
        (@($run.BackupFiles | Where-Object { $_ -match 'autopilot-ADGroup-Domain_Admins' }).Count -gt 0) | Should Be $true
    }
}
