#Requires -Version 5.1
<#
.SYNOPSIS
    "Who's on this box right now, and who just tried to get on it" --
    read-only, plain-English logon activity, by name, not just a count.

.DESCRIPTION
    Red team's own actions are already logged and scored by the
    competition's own scoring engine; the points come back for the blue
    team correctly FINDING and reporting what happened, which means
    knowing exactly who logged on (or failed to), when, from where, and
    why a failure happened -- not just "there were 3 failed logons since
    last check," which is all Invoke-ThreatHunt.ps1's own logon summary
    gives you. This module is that detail view, and is meant to sit
    alongside the threat hunter, not replace it.

    Two things, every pass:
      Who's on right now    `quser` (the only built-in source for this --
                             there is no structured cmdlet for it), parsed
                             into a plain list: username, session, state
                             (Active/Disc), idle time, logon time, and
                             whether it's the session you're running this
                             in. Always the current, real-time answer --
                             never diffed against a baseline, because
                             "who's here right now" is a fact, not an
                             event to catch once.
      Recent logon events   Every 4624 (success) and 4625 (failure) since
                            the last check (or -LookbackMinutes on the
                            very first pass), each on its own line: who,
                            succeeded or failed, the logon type by name
                            (Interactive, Network, RemoteInteractive/RDP,
                            ...), where it came from (source IP if there
                            is one, else the workstation name), and for a
                            failure, the reason decoded from the NTSTATUS
                            code Windows actually logged (bad password,
                            account disabled, account locked out, ...) --
                            straight from Microsoft's own 4625 schema
                            docs, not guessed.

    By default, successful Network/Service/Batch logons (type 3/4/5 -- the
    constant background machine-to-machine authentication a domain-joined
    box produces just existing) are counted but not listed individually,
    since they'd bury the Interactive/RDP/unlock activity an actual
    person caused -- pass -IncludeNetworkLogons to see every one of them.
    Failures are ALWAYS listed in full regardless of type, since a failed
    logon is worth seeing no matter what caused it to attempt one.

    Every check degrades independently and gracefully: no Get-WinEvent on
    this engine, logon auditing not enabled, quser missing or nobody
    logged on -- each says so in plain English and the rest still runs.

.PARAMETER LookbackMinutes
    On the very first pass (nothing checked yet this run), how far back to
    look for logon events. Default 60. Ignored on every pass after the
    first in -Continuous mode, which uses "since the last pass" instead.

.PARAMETER Continuous
    Keep running passes in a loop instead of one and exit, waiting
    -IntervalMinutes between each. Ctrl+C to stop. Meant for its own
    dedicated window, same as Invoke-ThreatHunt.ps1 -Continuous -- call
    this script directly for continuous mode, not through the main menu.

.PARAMETER IntervalMinutes
    How long to wait between passes in -Continuous mode. Default 2 --
    shorter than the threat hunter's 10, since logon activity is exactly
    the kind of thing worth near-real-time awareness of.

.PARAMETER IncludeNetworkLogons
    Also list successful Network/Service/Batch/NewCredentials logons
    (type 3/4/5/9) individually instead of just counting them. Off by
    default because on a domain-joined box these are frequent background
    noise from completely routine activity (file share access, scheduled
    tasks, service accounts); failures are never hidden by this switch.

.PARAMETER CheckForgedTickets
    DC only. Scans 4769 (Kerberos service ticket) events in the same
    window for Status 0x1F (KRB_AP_ERR_BAD_INTEGRITY) -- the classic tell
    that a presented ticket was decrypted with a different key than the
    one it was built with, which is exactly what happens when a Golden or
    Silver Ticket is forged. This is an after-incident check, meant to be
    run deliberately (with a wide -LookbackMinutes) when that specific
    kind of incident is suspected, not left on as a routine always-on
    check -- 0x1F can rarely occur from unrelated noise too, so a hit here
    is a reason to investigate, not an automatic confirmation.

.EXAMPLE
    .\Invoke-LogonWatch.ps1
    One pass: who's on right now, plus every logon event from the last
    hour (first run) or since the last pass.

.EXAMPLE
    .\Invoke-LogonWatch.ps1 -Continuous -IntervalMinutes 2 -IncludeNetworkLogons
    Runs in a loop in its own window, showing every logon of any type.

.EXAMPLE
    .\Invoke-LogonWatch.ps1 -LookbackMinutes 10080 -CheckForgedTickets
    A Golden/Silver Ticket incident is suspected: look back a full week on
    the DC for the forged-ticket tell, not just the default hour.
#>
[CmdletBinding()]
param(
    [int]$LookbackMinutes = 60,
    [switch]$Continuous,
    [int]$IntervalMinutes = 2,
    [switch]$IncludeNetworkLogons,
    [switch]$CheckForgedTickets
)

Import-Module (Join-Path $PSScriptRoot 'Common.psm1') -Force
$session = Start-CcdcSession -RootPath (Split-Path -Parent $PSScriptRoot)

Write-CcdcLog -Level INFO -Message "Logon watch starting -- read-only. Who's on this box right now, plus recent logon successes/failures by name, not just a count."
Assert-CcdcElevated -Because "reading the Security event log needs admin rights (or Event Log Readers membership)"

# ---------------------------------------------------------------------------
# The pure logic (logon-type names, NTSTATUS failure-reason decoding, event
# XML parsing, quser text parsing) lives in modules\CcdcLogic.ps1 and is
# covered by tests\Logic.Tests.ps1. What's below only logs/queries the box.
# ---------------------------------------------------------------------------

function Show-CcdcActiveSessions {
    $outcome = Invoke-CcdcSafe -Target 'this host' -Action 'list who is currently logged on (quser)' -ScriptBlock {
        if (-not (Get-Command -Name quser.exe -ErrorAction SilentlyContinue)) {
            throw 'quser.exe not found on this box.'
        }
        $raw = & quser.exe 2>$null
        if ($LASTEXITCODE -ne 0 -or -not $raw) { return @() }
        return @(ConvertFrom-CcdcQuserText -Lines $raw)
    }
    if (-not $outcome.Success) { return }
    $sessionsNow = @($outcome.Value)
    if ($sessionsNow.Count -eq 0) {
        Write-CcdcLog -Level INFO -Message "Nobody is logged on interactively right now (no console/RDP session)."
        return
    }
    Write-CcdcLog -Level INFO -Message "$($sessionsNow.Count) interactive session(s) right now:"
    foreach ($s in $sessionsNow) {
        $marker = if ($s.IsCurrentSession) { ' (this session)' } else { '' }
        $sessionLabel = if ($s.SessionName) { $s.SessionName } else { '(none -- disconnected)' }
        Write-CcdcLog -Level INFO -Message "  $($s.Username) -- $($s.State), session $sessionLabel, logged on $($s.LogonTime), idle $($s.IdleTime)$marker"
    }
}

function Show-CcdcLogonEvents {
    param([datetime]$SinceUtc)
    if (-not (Get-Command -Name Get-WinEvent -ErrorAction SilentlyContinue)) {
        Write-CcdcLog -Level INFO -Message "Get-WinEvent not available -- skipping logon-event listing."
        return
    }
    $outcome = Invoke-CcdcSafe -Target 'Security log' -Action 'list logon events (4624/4625) since last check' -ScriptBlock {
        $localSince = $SinceUtc.ToLocalTime()
        $raw = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4624, 4625; StartTime = $localSince } -ErrorAction SilentlyContinue)
        @($raw | Sort-Object TimeCreated | ForEach-Object {
            ConvertFrom-CcdcLogonEventXml -Xml $_.ToXml() -TimeCreated $_.TimeCreated
        })
    }
    if (-not $outcome.Success) { return }
    $events = @($outcome.Value)
    if ($events.Count -eq 0) {
        Write-CcdcLog -Level INFO -Message "No logon events (4624/4625) since the last check."
        return
    }
    $shown = 0
    foreach ($e in $events) {
        $isNoisyBackground = ($e.Result -eq 'Success') -and (-not (Test-CcdcInteractiveLogonType -LogonType $e.LogonType))
        if ($isNoisyBackground -and -not $IncludeNetworkLogons) { continue }
        $shown++
        $who = if ($e.TargetDomainName) { "$($e.TargetDomainName)\$($e.TargetUserName)" } else { $e.TargetUserName }
        $from = 'this machine'
        if ($e.IpAddress -and $e.IpAddress -notin '-', '127.0.0.1', '::1') {
            $from = $e.IpAddress
        } elseif ($e.WorkstationName -and $e.WorkstationName -ne '-') {
            $from = $e.WorkstationName
        }
        if ($e.Result -eq 'Success') {
            Write-CcdcLog -Level INFO -Message "[OK]   $($e.TimeCreated) $who logged on -- $($e.LogonTypeName), from $from"
        } else {
            Write-CcdcLog -Level WARN -Message "[FAIL] $($e.TimeCreated) $who failed to log on -- $($e.LogonTypeName), from $from -- $($e.FailureReason)"
        }
    }
    if (-not $IncludeNetworkLogons) {
        $hidden = $events.Count - $shown
        if ($hidden -gt 0) {
            Write-CcdcLog -Level INFO -Message "($hidden routine Network/Service/Batch logon(s) not listed individually -- pass -IncludeNetworkLogons to see every one.)"
        }
    }
}

function Show-CcdcForgedTicketCheck {
    param([datetime]$SinceUtc)
    if (-not (Test-CcdcDomainController)) {
        Write-CcdcLog -Level INFO -Message "Not a domain controller -- 4769 (Kerberos service ticket) events only ever generate on a DC, so there is nothing to check here."
        return
    }
    if (-not (Get-Command -Name Get-WinEvent -ErrorAction SilentlyContinue)) {
        Write-CcdcLog -Level INFO -Message "Get-WinEvent not available -- skipping the forged-ticket check."
        return
    }
    $outcome = Invoke-CcdcSafe -Target 'Security log' -Action 'check 4769 events for the forged-ticket tell (Status 0x1F)' -ScriptBlock {
        $localSince = $SinceUtc.ToLocalTime()
        $raw = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4769; StartTime = $localSince } -ErrorAction SilentlyContinue)
        @($raw | Sort-Object TimeCreated | ForEach-Object {
            ConvertFrom-CcdcKerberosServiceTicketEventXml -Xml $_.ToXml() -TimeCreated $_.TimeCreated
        })
    }
    if (-not $outcome.Success) { return }
    $tickets = @($outcome.Value | Where-Object { Test-CcdcForgedTicketStatus -Status $_.Status })
    if ($tickets.Count -eq 0) {
        Write-CcdcLog -Level INFO -Message "No 4769 events with the forged-ticket status (0x1F) in this window."
        return
    }
    Write-CcdcLog -Level ERROR -Message "$($tickets.Count) Kerberos service ticket request(s) failed integrity check (0x1F, KRB_AP_ERR_BAD_INTEGRITY) -- the classic Golden/Silver Ticket tell. Confirm the krbtgt (and the named service account's) password age -- see KRBTGT_PASSWORD_AGE in the known-exploit audit -- and consider resetting it."
    foreach ($t in $tickets) {
        $from = if ($t.IpAddress -and $t.IpAddress -notin '-', '127.0.0.1', '::1') { $t.IpAddress } else { 'this machine' }
        Write-CcdcLog -Level ERROR -Message "  $($t.TimeCreated) $($t.Account) -> $($t.ServiceName), from $from"
    }
}

try {
    if ($Continuous) {
        Write-CcdcLog -Level INFO -Message "Continuous mode: one pass every $IntervalMinutes minute(s). Ctrl+C to stop."
        $sinceUtc = (Get-Date).ToUniversalTime().AddMinutes(-$LookbackMinutes)
        while ($true) {
            Show-CcdcActiveSessions
            $passStartUtc = (Get-Date).ToUniversalTime()
            Show-CcdcLogonEvents -SinceUtc $sinceUtc
            if ($CheckForgedTickets) { Show-CcdcForgedTicketCheck -SinceUtc $sinceUtc }
            $sinceUtc = $passStartUtc
            Show-CcdcSummary
            Start-Sleep -Seconds ($IntervalMinutes * 60)
        }
    } else {
        Show-CcdcActiveSessions
        $sinceUtc = (Get-Date).ToUniversalTime().AddMinutes(-$LookbackMinutes)
        Show-CcdcLogonEvents -SinceUtc $sinceUtc
        if ($CheckForgedTickets) { Show-CcdcForgedTicketCheck -SinceUtc $sinceUtc }
        Show-CcdcSummary
    }
} finally {
    Stop-CcdcSession
}
