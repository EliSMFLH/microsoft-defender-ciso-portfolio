<#
.SYNOPSIS
    Microsoft Defender for Endpoint Health Check Script

.DESCRIPTION
    Audits MDE onboarding coverage, sensor health, and security configuration
    across all managed devices. Generates a report for SOC and CISO review.

.PREREQUISITES
    - PowerShell 7.x+
    - Microsoft.Graph PowerShell SDK
    - App registration with the following API permissions:
        - Machine.Read.All (Defender for Endpoint)
        - DeviceManagementManagedDevices.Read.All (Intune)

.NOTES
    Author: Security Operations
    Version: 1.0
    Schedule: Weekly (recommended via Azure Automation or Task Scheduler)
#>

#Requires -Version 7.0
#Requires -Modules Microsoft.Graph.Authentication

param(
    [string]$TenantId = $env:AZURE_TENANT_ID,
    [string]$ClientId = $env:AZURE_CLIENT_ID,
    [string]$ClientSecret = $env:AZURE_CLIENT_SECRET,
    [string]$OutputPath = "./reports",
    [switch]$ExportCsv
)

# ============================================================================
# Authentication
# ============================================================================

function Connect-DefenderAPI {
    param(
        [string]$TenantId,
        [string]$ClientId,
        [string]$ClientSecret
    )

    $body = @{
        grant_type    = "client_credentials"
        client_id     = $ClientId
        client_secret = $ClientSecret
        scope         = "https://api.securitycenter.microsoft.com/.default"
    }

    $tokenResponse = Invoke-RestMethod -Method Post `
        -Uri "https://login.microsoftonline.com/$TenantId/oauth2/v2.0/token" `
        -ContentType "application/x-www-form-urlencoded" `
        -Body $body

    return $tokenResponse.access_token
}

# ============================================================================
# Data Collection Functions
# ============================================================================

function Get-MdeDevices {
    param([string]$Token)

    $headers = @{
        Authorization = "Bearer $Token"
        "Content-Type" = "application/json"
    }

    $devices = @()
    $uri = "https://api.securitycenter.microsoft.com/api/machines"

    do {
        $response = Invoke-RestMethod -Method Get -Uri $uri -Headers $headers
        $devices += $response.value
        $uri = $response.'@odata.nextLink'
    } while ($uri)

    return $devices
}

function Get-MdeDeviceVulnerabilities {
    param(
        [string]$Token,
        [string]$DeviceId
    )

    $headers = @{
        Authorization = "Bearer $Token"
        "Content-Type" = "application/json"
    }

    $uri = "https://api.securitycenter.microsoft.com/api/machines/$DeviceId/vulnerabilities"
    $response = Invoke-RestMethod -Method Get -Uri $uri -Headers $headers

    return $response.value
}

# ============================================================================
# Health Check Analysis
# ============================================================================

function Invoke-HealthCheck {
    param([array]$Devices)

    $report = [PSCustomObject]@{
        Timestamp           = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        TotalDevices        = $Devices.Count
        OnboardedActive     = 0
        OnboardedInactive   = 0
        SensorHealthy       = 0
        SensorUnhealthy     = 0
        WindowsDevices      = 0
        MacOSDevices        = 0
        LinuxDevices        = 0
        HighExposure        = 0
        MediumExposure      = 0
        LowExposure         = 0
        StaleDevices        = 0
        Issues              = @()
    }

    foreach ($device in $Devices) {
        # Onboarding status
        if ($device.onboardingStatus -eq "Onboarded") {
            if ($device.healthStatus -eq "Active") {
                $report.OnboardedActive++
            } else {
                $report.OnboardedInactive++
            }
        }

        # Sensor health
        if ($device.healthStatus -eq "Active") {
            $report.SensorHealthy++
        } else {
            $report.SensorUnhealthy++
            $report.Issues += [PSCustomObject]@{
                DeviceName = $device.computerDnsName
                Issue      = "Sensor unhealthy: $($device.healthStatus)"
                Severity   = "High"
            }
        }

        # OS breakdown
        switch -Wildcard ($device.osPlatform) {
            "Windows*" { $report.WindowsDevices++ }
            "macOS*"   { $report.MacOSDevices++ }
            "Linux*"   { $report.LinuxDevices++ }
        }

        # Exposure level
        switch ($device.exposureLevel) {
            "High"   { $report.HighExposure++ }
            "Medium" { $report.MediumExposure++ }
            "Low"    { $report.LowExposure++ }
        }

        # Stale device check (no activity in 14 days)
        if ($device.lastSeen) {
            $lastSeen = [datetime]$device.lastSeen
            if ($lastSeen -lt (Get-Date).AddDays(-14)) {
                $report.StaleDevices++
                $report.Issues += [PSCustomObject]@{
                    DeviceName = $device.computerDnsName
                    Issue      = "Stale device: last seen $($lastSeen.ToString('yyyy-MM-dd'))"
                    Severity   = "Medium"
                }
            }
        }
    }

    return $report
}

# ============================================================================
# Reporting
# ============================================================================

function Write-HealthReport {
    param(
        [PSCustomObject]$Report,
        [string]$OutputPath,
        [switch]$ExportCsv
    )

    # Ensure output directory exists
    if (-not (Test-Path $OutputPath)) {
        New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
    }

    # Console output
    Write-Host "`n========================================" -ForegroundColor Cyan
    Write-Host "  MDE Health Check Report" -ForegroundColor Cyan
    Write-Host "  $($Report.Timestamp)" -ForegroundColor Cyan
    Write-Host "========================================`n" -ForegroundColor Cyan

    Write-Host "DEVICE INVENTORY" -ForegroundColor Yellow
    Write-Host "  Total Devices:         $($Report.TotalDevices)"
    Write-Host "  Active & Onboarded:    $($Report.OnboardedActive)" -ForegroundColor Green
    Write-Host "  Inactive:              $($Report.OnboardedInactive)" -ForegroundColor Red
    Write-Host "  Stale (14+ days):      $($Report.StaleDevices)" -ForegroundColor Red

    Write-Host "`nPLATFORM BREAKDOWN" -ForegroundColor Yellow
    Write-Host "  Windows:  $($Report.WindowsDevices)"
    Write-Host "  macOS:    $($Report.MacOSDevices)"
    Write-Host "  Linux:    $($Report.LinuxDevices)"

    Write-Host "`nSENSOR HEALTH" -ForegroundColor Yellow
    Write-Host "  Healthy:   $($Report.SensorHealthy)" -ForegroundColor Green
    Write-Host "  Unhealthy: $($Report.SensorUnhealthy)" -ForegroundColor Red

    Write-Host "`nEXPOSURE LEVELS" -ForegroundColor Yellow
    Write-Host "  High:   $($Report.HighExposure)" -ForegroundColor Red
    Write-Host "  Medium: $($Report.MediumExposure)" -ForegroundColor Yellow
    Write-Host "  Low:    $($Report.LowExposure)" -ForegroundColor Green

    # Coverage percentage
    if ($Report.TotalDevices -gt 0) {
        $coverage = [math]::Round(($Report.OnboardedActive / $Report.TotalDevices) * 100, 1)
        $healthRate = [math]::Round(($Report.SensorHealthy / $Report.TotalDevices) * 100, 1)
        Write-Host "`nKEY METRICS" -ForegroundColor Yellow
        Write-Host "  Onboarding Coverage:  $coverage%"
        Write-Host "  Sensor Health Rate:   $healthRate%"
    }

    # Issues
    if ($Report.Issues.Count -gt 0) {
        Write-Host "`nISSUES FOUND: $($Report.Issues.Count)" -ForegroundColor Red
        $Report.Issues | Format-Table -AutoSize
    }

    # CSV export
    if ($ExportCsv) {
        $csvPath = Join-Path $OutputPath "mde-health-$(Get-Date -Format 'yyyyMMdd').csv"
        $Report.Issues | Export-Csv -Path $csvPath -NoTypeInformation
        Write-Host "`nReport exported to: $csvPath" -ForegroundColor Green
    }
}

# ============================================================================
# Main Execution
# ============================================================================

try {
    Write-Host "Connecting to Defender for Endpoint API..." -ForegroundColor Cyan
    $token = Connect-DefenderAPI -TenantId $TenantId -ClientId $ClientId -ClientSecret $ClientSecret

    Write-Host "Retrieving device inventory..." -ForegroundColor Cyan
    $devices = Get-MdeDevices -Token $token

    Write-Host "Analyzing health status..." -ForegroundColor Cyan
    $report = Invoke-HealthCheck -Devices $devices

    Write-HealthReport -Report $report -OutputPath $OutputPath -ExportCsv:$ExportCsv
}
catch {
    Write-Error "Health check failed: $_"
    exit 1
}
