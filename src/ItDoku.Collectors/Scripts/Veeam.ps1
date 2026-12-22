# ITDoku: read Veeam Backup & Replication (read-only, only Get-VBR* commands).
# Runs on the VBR server in Windows PowerShell 5.1 (remoting endpoint Microsoft.PowerShell).
# Output: one JSON object in the model of VeeamModel.cs. Each part is guarded separately:
# if one fails, it is null in the result and a warning in the report.
$ErrorActionPreference = 'Stop'

function ConvertTo-IsoTime($Value) {
    if ($null -eq $Value) { return $null }
    try {
        # Text comes in the format of the server (e.g. 28.11.2026 21:00:00); [datetime]'...' only reads the invariant format.
        if ($Value -is [string]) { $d = [datetime]::Parse($Value, (Get-Culture)) } else { $d = [datetime]$Value }
        # Veeam reports "never" as 1900-01-01 or DateTime.MinValue.
        if ($d.Year -lt 1971) { return $null }
        return $d.ToUniversalTime().ToString('o')
    } catch {
        return $null
    }
}

# Convert numbers and texts explicitly: if a version returns an object instead of a value, its whole object tree
# must not be transferred. A missing value stays empty (not 0, not "").
function ConvertTo-Number($Value) {
    if ($null -eq $Value) { return $null }
    try { return [long]$Value } catch { return $null }
}

function ConvertTo-Bool($Value) {
    if ($null -eq $Value) { return $null }
    return [bool]$Value
}

function ConvertTo-Text($Value) {
    if ($null -eq $Value) { return $null }
    return [string]$Value
}

if (-not (Get-Command Get-VBRJob -ErrorAction SilentlyContinue)) {
    try {
        Import-Module Veeam.Backup.PowerShell -DisableNameChecking -WarningAction SilentlyContinue
    } catch {
        [pscustomobject]@{ error = 'Veeam PowerShell module not found (Veeam B&R v11 or v12 on this server?): ' + $_.Exception.Message } | ConvertTo-Json -Compress
        return
    }
}

$server = [ordered]@{ name = $env:COMPUTERNAME; version = $null; database = $null }
try {
    $reg = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Veeam\Veeam Backup and Replication' -Name CorePath
    if ($reg.CorePath) {
        $dll = Join-Path $reg.CorePath 'Veeam.Backup.Core.dll'
        if (Test-Path $dll) { $server.version = (Get-Item $dll).VersionInfo.ProductVersion }
    }
} catch {
    Write-Warning ('Version: ' + $_.Exception.Message)
}

$license = $null
try {
    $l = Get-VBRInstalledLicense
    $license = [ordered]@{
        status            = [string]$l.Status
        type              = [string]$l.Type
        edition           = [string]$l.Edition
        expires           = (ConvertTo-IsoTime $l.ExpirationDate)
        supportExpires    = (ConvertTo-IsoTime $l.SupportExpirationDate)
        licensedTo        = [string]$l.LicensedTo
        instancesLicensed = (ConvertTo-Number $l.InstanceLicenseSummary.LicensedInstancesNumber)
        instancesUsed     = (ConvertTo-Number $l.InstanceLicenseSummary.UsedInstancesNumber)
    }
} catch {
    Write-Warning ('License: ' + $_.Exception.Message)
}

$jobs = $null
try {
    $jobs = @(Get-VBRJob -WarningAction SilentlyContinue | ForEach-Object {
        $j = $_
        $lastRun = $null
        try { $lastRun = ConvertTo-IsoTime $j.FindLastSession().EndTime } catch { }
        $repository = $null
        try { $repository = $j.GetTargetRepository().Name } catch { }
        $schedule = $null
        try {
            $o = $j.ScheduleOptions
            if ($j.Options.JobOptions.RunManually) { $schedule = @{ kind = 'manual' } }
            elseif ($o.OptionsContinuous.Enabled) { $schedule = @{ kind = 'continuous' } }
            elseif ($o.OptionsDaily.Enabled) { $schedule = @{ kind = 'daily'; time = $o.OptionsDaily.TimeLocal.ToString('HH:mm') } }
            elseif ($o.OptionsMonthly.Enabled) { $schedule = @{ kind = 'monthly'; time = $o.OptionsMonthly.TimeLocal.ToString('HH:mm') } }
            elseif ($o.OptionsPeriodically.Enabled) { $schedule = @{ kind = 'periodically'; frequency = (ConvertTo-Number $o.OptionsPeriodically.FullPeriod); unit = 'minutes' } }
            elseif ($j.PreviousJobIdInScheduleChain -and [string]$j.PreviousJobIdInScheduleChain -ne [guid]::Empty.ToString()) { $schedule = @{ kind = 'after' } }
            else { $schedule = @{ kind = 'manual' } }
        } catch { }
        $lastResult = $null
        try { $lastResult = ConvertTo-Text $j.GetLastResult() } catch { }
        $retention = $null
        try {
            $so = $j.Options.BackupStorageOptions
            if ([string]$so.RetentionType -eq 'Days') { $retention = @{ type = 'days'; quantity = (ConvertTo-Number $so.RetainDaysToKeep) } }
            else { $retention = @{ type = 'points'; quantity = (ConvertTo-Number $so.RetainCycles) } }
        } catch { }
        [ordered]@{
            name        = [string]$j.Name
            type        = [string]$j.JobType
            description = [string]$j.Description
            enabled     = (ConvertTo-Bool $j.IsScheduleEnabled)
            schedule    = $schedule
            retention   = $retention
            lastResult  = $lastResult
            lastRun     = $lastRun
            nextRun     = (ConvertTo-IsoTime $j.ScheduleOptions.NextRun)
            repository  = (ConvertTo-Text $repository)
        }
    })
} catch {
    Write-Warning ('Jobs: ' + $_.Exception.Message)
}

$repositories = $null
try {
    $all = @(Get-VBRBackupRepository -WarningAction SilentlyContinue) + @(Get-VBRBackupRepository -ScaleOut -WarningAction SilentlyContinue)
    $repositories = @($all | Where-Object { $_ } | ForEach-Object {
        $r = $_
        $capacity = $null
        $free = $null
        try {
            $c = $r.GetContainer()
            $capacity = (ConvertTo-Number $c.CachedTotalSpace.InBytes)
            $free = (ConvertTo-Number $c.CachedFreeSpace.InBytes)
        } catch { }
        # Where immutability is stored depends on type and version: all properties with "Immutab" in their name,
        # except capabilities ("...Supported", "Can..."): they do not say that it is turned on.
        $immutable = $false
        $days = $null
        foreach ($p in $r.PSObject.Properties) {
            if ($p.Name -match 'Immutab' -and $p.Name -notmatch 'Support|Capab|^Can') {
                try {
                    if ($p.Value -is [bool]) { $immutable = $immutable -or $p.Value }
                    elseif ($p.Value -is [int] -and $p.Value -gt 0) { $days = (ConvertTo-Number $p.Value) }
                } catch { }
            }
        }
        if ($days) { $immutable = $true }
        $hostName = $null
        try { $hostName = $r.GetHost().Name } catch { }
        [ordered]@{
            name          = [string]$r.Name
            type          = [string]$r.Type
            path          = [string]$r.FriendlyPath
            host          = (ConvertTo-Text $hostName)
            capacityBytes = $capacity
            freeBytes     = $free
            immutable     = $immutable
            immutableDays = $days
        }
    })
} catch {
    Write-Warning ('Repositories: ' + $_.Exception.Message)
}

$proxies = $null
try {
    $all = @(Get-VBRViProxy -WarningAction SilentlyContinue) + @(Get-VBRHvProxy -WarningAction SilentlyContinue)
    $proxies = @($all | Where-Object { $_ } | ForEach-Object {
        [ordered]@{ name = [string]$_.Name; type = [string]$_.Type; maxTasks = (ConvertTo-Number $_.MaxTasksCount); transportMode = [string]$_.Options.TransportMode }
    })
} catch {
    Write-Warning ('Proxies: ' + $_.Exception.Message)
}

$managedServers = $null
try {
    $managedServers = @(Get-VBRServer -WarningAction SilentlyContinue | ForEach-Object {
        $status = $null
        if ($null -ne $_.IsUnavailable) { $status = $(if ($_.IsUnavailable) { 'Unavailable' } else { 'Available' }) }
        [ordered]@{ name = [string]$_.Name; type = [string]$_.Type; description = [string]$_.Description; status = $status }
    })
} catch {
    Write-Warning ('Managed servers: ' + $_.Exception.Message)
}

$configBackup = $null
try {
    $cb = Get-VBRConfigurationBackupJob -WarningAction SilentlyContinue
    $encrypted = $null
    if ($null -ne $cb.EncryptionOptions) { $encrypted = [bool]$cb.EncryptionOptions.Enabled }
    $target = $null
    try { $target = $cb.Repository.Name } catch { }
    $configBackup = [ordered]@{
        enabled       = (ConvertTo-Bool $cb.Enabled)
        repository    = (ConvertTo-Text $target)
        restorePoints = (ConvertTo-Number $cb.RestorePointsToKeep)
        # According to the Veeam reference, VBRConfigurationBackupJob does not give the time of the last successful backup;
        # it is only known through the REST API (lastSuccessfulBackup there). Deliberately empty instead of guessed.
        lastSuccess   = $null
        lastResult    = (ConvertTo-Text $cb.LastResult)
        encrypted     = $encrypted
    }
} catch {
    Write-Warning ('Configuration backup: ' + $_.Exception.Message)
}

[ordered]@{
    server         = $server
    license        = $license
    jobs           = $jobs
    repositories   = $repositories
    proxies        = $proxies
    managedServers = $managedServers
    configBackup   = $configBackup
} | ConvertTo-Json -Depth 6 -Compress
