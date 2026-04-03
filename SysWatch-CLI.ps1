<#
.SYNOPSIS
    SysWatch-CLI: A security automation tool for monitoring user sessions and detecting anomalous activities.
.DESCRIPTION
    This tool collects Windows Security events (Logon/Logoff IDs 4624, 4634), performs statistical and behavioral analysis,
    and exports reports in JSON, CSV, or console output to support daily security routines.
.PARAMETER DaysToCheck
    Number of past days to analyze. Default is 1 (last 24 hours).
.PARAMETER CheckAnomalies
    Switch to enable anomaly detection (outside working hours, suspicious RDP logons).
.PARAMETER OutputFormat
    Format of the report: Console (table), JSON, or CSV.
.PARAMETER ExportPath
    Base path for exported files (directory + filename prefix). Default: ".\SysWatch_Report".
.EXAMPLE
    .\SysWatch-CLI.ps1 -DaysToCheck 7 -CheckAnomalies -OutputFormat CSV -ExportPath "C:\Reports\WeeklyAudit"
.NOTES
    Author: Security Engineer
    Requires: PowerShell 5.1+, Administrator rights (to read Security logs).
#>

param (
    [int]$DaysToCheck = 1,
    [switch]$CheckAnomalies,
    [ValidateSet("Console", "JSON", "CSV")]
    [string]$OutputFormat = "Console",
    [string]$ExportPath = ".\SysWatch_Report"
)

# ========== 1. Data Collection Module ==========
function Get-SessionEvents {
    param ([int]$Days)
    $startTime = (Get-Date).AddDays(-$Days)
    Write-Host "[*] Fetching system logs from $startTime ..." -ForegroundColor Cyan

    $events = Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4624,4634; StartTime=$startTime} -ErrorAction SilentlyContinue

    $parsedEvents = foreach ($evt in $events) {
        $userId = $null
        $logonType = "N/A"
        if ($evt.Id -eq 4624) {
            $userId = $evt.Properties[5].Value
            $logonType = $evt.Properties[8].Value
        } elseif ($evt.Id -eq 4634) {
            $userId = $evt.Properties[5].Value
        }

        [PSCustomObject]@{
            TimeCreated = $evt.TimeCreated
            EventID     = $evt.Id
            Action      = if ($evt.Id -eq 4624) { "Logon" } else { "Logoff" }
            User        = $userId
            LogonType   = $logonType
        }
    }

    $filtered = $parsedEvents | Where-Object { $_.User -notmatch "SYSTEM|LOCAL SERVICE|NETWORK SERVICE|UMFD" }
    return $filtered
}

# ========== 2. Anomaly Detection Module ==========
function Analyze-Behavior {
    param ($SessionData)
    Write-Host "[*] Analyzing behavioral patterns and detecting anomalies..." -ForegroundColor Cyan

    $analyzed = foreach ($session in $SessionData) {
        $isAnomaly = $false
        $anomalyReason = ""

        if ($session.EventID -eq 4624) {
            $hour = $session.TimeCreated.Hour
            if ($hour -lt 8 -or $hour -gt 18) {
                $isAnomaly = $true
                $anomalyReason = "Logon outside working hours ($hour:00)"
            }
            if ($session.LogonType -eq 10) {
                $isAnomaly = $true
                $anomalyReason += if ($anomalyReason) { " | RDP logon detected" } else { "RDP logon detected" }
            }
        }

        $session | Add-Member -MemberType NoteProperty -Name IsAnomaly -Value $isAnomaly -Force
        $session | Add-Member -MemberType NoteProperty -Name AnomalyReason -Value $anomalyReason -Force
        $session
    }
    return $analyzed
}

# ========== 3. Reporting & Export Module ==========
function Export-Results {
    param ($Data, $Format, $Path)
    
    $directory = Split-Path $Path -Parent
    if ($directory -and -not (Test-Path $directory)) {
        New-Item -ItemType Directory -Path $directory -Force | Out-Null
    }

    $timestamp = (Get-Date).ToString("yyyyMMdd_HHmmss")
    $fullBase = "${Path}_${timestamp}"

    switch ($Format) {
        "JSON" {
            $Data | ConvertTo-Json -Depth 3 | Out-File "$fullBase.json" -Encoding UTF8
            Write-Host "[+] JSON report saved to: $fullBase.json" -ForegroundColor Green
        }
        "CSV" {
            $Data | Export-Csv -Path "$fullBase.csv" -NoTypeInformation -Encoding UTF8
            Write-Host "[+] CSV report saved to: $fullBase.csv" -ForegroundColor Green
        }
        "Console" {
            Write-Host "`n[+] Console output (session events):" -ForegroundColor Yellow
            $Data | Format-Table TimeCreated, Action, User, LogonType, IsAnomaly, AnomalyReason -AutoSize
        }
    }
}

# ========== Main Execution ==========
Clear-Host
Write-Host "========================================" -ForegroundColor Yellow
Write-Host "       SysWatch-CLI | Security Audit     " -ForegroundColor Yellow
Write-Host "========================================" -ForegroundColor Yellow

$rawData = Get-SessionEvents -Days $DaysToCheck

if ($rawData.Count -eq 0) {
    Write-Host "[-] No session events found for the specified period." -ForegroundColor Red
    exit
}

if ($CheckAnomalies) {
    $processedData = Analyze-Behavior -SessionData $rawData
} else {
    $processedData = $rawData | ForEach-Object {
        $_ | Add-Member -MemberType NoteProperty -Name IsAnomaly -Value $false -Force
        $_ | Add-Member -MemberType NoteProperty -Name AnomalyReason -Value "" -Force
        $_
    }
}

Export-Results -Data $processedData -Format $OutputFormat -Path $ExportPath

Write-Host "[OK] SysWatch-CLI finished." -ForegroundColor Green