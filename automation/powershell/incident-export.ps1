<#
.SYNOPSIS
    Export Microsoft 365 Defender Incidents to CSV

.DESCRIPTION
    Retrieves incidents from the Microsoft 365 Defender API and exports them
    to CSV format for executive reporting, trend analysis, and compliance auditing.

.PREREQUISITES
    - PowerShell 7.x+
    - App registration with Incident.Read.All permission

.NOTES
    Author: Security Operations
    Version: 1.0
    Schedule: Daily or weekly via Azure Automation
#>

#Requires -Version 7.0

param(
    [string]$TenantId = $env:AZURE_TENANT_ID,
    [string]$ClientId = $env:AZURE_CLIENT_ID,
    [string]$ClientSecret = $env:AZURE_CLIENT_SECRET,
    [string]$OutputPath = "./reports",
    [int]$DaysBack = 30,
    [ValidateSet("All", "Active", "Resolved", "Redirected")]
    [string]$StatusFilter = "All"
)

# ============================================================================
# Authentication
# ============================================================================

function Get-AccessToken {
    param(
        [string]$TenantId,
        [string]$ClientId,
        [string]$ClientSecret
    )

    $body = @{
        grant_type    = "client_credentials"
        client_id     = $ClientId
        client_secret = $ClientSecret
        scope         = "https://api.security.microsoft.com/.default"
    }

    $tokenResponse = Invoke-RestMethod -Method Post `
        -Uri "https://login.microsoftonline.com/$TenantId/oauth2/v2.0/token" `
        -ContentType "application/x-www-form-urlencoded" `
        -Body $body

    return $tokenResponse.access_token
}

# ============================================================================
# Data Retrieval
# ============================================================================

function Get-DefenderIncidents {
    param(
        [string]$Token,
        [int]$DaysBack,
        [string]$StatusFilter
    )

    $headers = @{
        Authorization  = "Bearer $Token"
        "Content-Type" = "application/json"
    }

    $startDate = (Get-Date).AddDays(-$DaysBack).ToString("yyyy-MM-ddTHH:mm:ssZ")
    $filter = "createdDateTime ge $startDate"

    if ($StatusFilter -ne "All") {
        $filter += " and status eq '$($StatusFilter.ToLower())'"
    }

    $incidents = @()
    $uri = "https://api.security.microsoft.com/api/incidents?`$filter=$filter&`$top=100&`$orderby=createdDateTime desc"

    do {
        $response = Invoke-RestMethod -Method Get -Uri $uri -Headers $headers
        $incidents += $response.value
        $uri = $response.'@odata.nextLink'
    } while ($uri)

    return $incidents
}

# ============================================================================
# Data Transformation
# ============================================================================

function ConvertTo-ReportFormat {
    param([array]$Incidents)

    $reportData = foreach ($incident in $Incidents) {
        # Calculate resolution time if resolved
        $resolutionHours = $null
        if ($incident.status -eq "resolved" -and $incident.lastUpdateDateTime -and $incident.createdDateTime) {
            $created = [datetime]$incident.createdDateTime
            $resolved = [datetime]$incident.lastUpdateDateTime
            $resolutionHours = [math]::Round(($resolved - $created).TotalHours, 1)
        }

        # Extract alert count and categories
        $alertCount = if ($incident.alerts) { $incident.alerts.Count } else { 0 }
        $categories = if ($incident.alerts) {
            ($incident.alerts | Select-Object -ExpandProperty category -Unique) -join ", "
        } else { "" }

        # Extract affected entities
        $deviceCount = 0
        $userCount = 0
        if ($incident.alerts) {
            $deviceCount = ($incident.alerts.devices | Select-Object -Unique).Count
            $userCount = ($incident.alerts.entities |
                Where-Object { $_.entityType -eq "User" } |
                Select-Object -ExpandProperty accountName -Unique).Count
        }

        [PSCustomObject]@{
            IncidentId       = $incident.incidentId
            Title            = $incident.incidentName
            Severity         = $incident.severity
            Status           = $incident.status
            Classification   = $incident.classification
            Determination    = $incident.determination
            Categories       = $categories
            AlertCount       = $alertCount
            DevicesAffected  = $deviceCount
            UsersAffected    = $userCount
            CreatedDateTime  = $incident.createdDateTime
            LastUpdated      = $incident.lastUpdateDateTime
            ResolutionHours  = $resolutionHours
            AssignedTo       = $incident.assignedTo
            Tags             = ($incident.tags -join ", ")
        }
    }

    return $reportData
}

# ============================================================================
# Summary Statistics
# ============================================================================

function Get-IncidentSummary {
    param([array]$ReportData)

    $summary = [PSCustomObject]@{
        TotalIncidents    = $ReportData.Count
        Critical          = ($ReportData | Where-Object Severity -eq "high").Count
        Medium            = ($ReportData | Where-Object Severity -eq "medium").Count
        Low               = ($ReportData | Where-Object Severity -eq "low").Count
        Informational     = ($ReportData | Where-Object Severity -eq "informational").Count
        Active            = ($ReportData | Where-Object Status -eq "active").Count
        Resolved          = ($ReportData | Where-Object Status -eq "resolved").Count
        AvgResolutionHrs  = 0
        TruePositiveRate  = 0
    }

    # Average resolution time (resolved incidents only)
    $resolvedIncidents = $ReportData | Where-Object { $null -ne $_.ResolutionHours }
    if ($resolvedIncidents.Count -gt 0) {
        $summary.AvgResolutionHrs = [math]::Round(
            ($resolvedIncidents | Measure-Object -Property ResolutionHours -Average).Average, 1
        )
    }

    # True positive rate
    $classifiedIncidents = $ReportData | Where-Object { $_.Classification -ne "" -and $null -ne $_.Classification }
    if ($classifiedIncidents.Count -gt 0) {
        $truePositives = ($classifiedIncidents | Where-Object Classification -eq "truePositive").Count
        $summary.TruePositiveRate = [math]::Round(($truePositives / $classifiedIncidents.Count) * 100, 1)
    }

    return $summary
}

# ============================================================================
# Output
# ============================================================================

function Export-Report {
    param(
        [array]$ReportData,
        [PSCustomObject]$Summary,
        [string]$OutputPath
    )

    if (-not (Test-Path $OutputPath)) {
        New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
    }

    $dateStr = Get-Date -Format "yyyyMMdd"

    # Export detailed CSV
    $csvPath = Join-Path $OutputPath "defender-incidents-$dateStr.csv"
    $ReportData | Export-Csv -Path $csvPath -NoTypeInformation
    Write-Host "Detailed report exported: $csvPath" -ForegroundColor Green

    # Console summary
    Write-Host "`n========================================" -ForegroundColor Cyan
    Write-Host "  Incident Summary Report" -ForegroundColor Cyan
    Write-Host "  Period: Last $DaysBack days" -ForegroundColor Cyan
    Write-Host "========================================`n" -ForegroundColor Cyan

    Write-Host "VOLUME" -ForegroundColor Yellow
    Write-Host "  Total Incidents:   $($Summary.TotalIncidents)"
    Write-Host "  Active:            $($Summary.Active)" -ForegroundColor Red
    Write-Host "  Resolved:          $($Summary.Resolved)" -ForegroundColor Green

    Write-Host "`nSEVERITY BREAKDOWN" -ForegroundColor Yellow
    Write-Host "  Critical/High:     $($Summary.Critical)" -ForegroundColor Red
    Write-Host "  Medium:            $($Summary.Medium)" -ForegroundColor Yellow
    Write-Host "  Low:               $($Summary.Low)" -ForegroundColor Green
    Write-Host "  Informational:     $($Summary.Informational)"

    Write-Host "`nPERFORMANCE METRICS" -ForegroundColor Yellow
    Write-Host "  Avg Resolution Time: $($Summary.AvgResolutionHrs) hours"
    Write-Host "  True Positive Rate:  $($Summary.TruePositiveRate)%"

    # Top categories
    $topCategories = $ReportData |
        Where-Object { $_.Categories -ne "" } |
        Group-Object Categories |
        Sort-Object Count -Descending |
        Select-Object -First 5

    if ($topCategories) {
        Write-Host "`nTOP INCIDENT CATEGORIES" -ForegroundColor Yellow
        foreach ($cat in $topCategories) {
            Write-Host "  $($cat.Name): $($cat.Count)"
        }
    }
}

# ============================================================================
# Main Execution
# ============================================================================

try {
    Write-Host "Authenticating..." -ForegroundColor Cyan
    $token = Get-AccessToken -TenantId $TenantId -ClientId $ClientId -ClientSecret $ClientSecret

    Write-Host "Retrieving incidents (last $DaysBack days)..." -ForegroundColor Cyan
    $incidents = Get-DefenderIncidents -Token $token -DaysBack $DaysBack -StatusFilter $StatusFilter

    Write-Host "Processing $($incidents.Count) incidents..." -ForegroundColor Cyan
    $reportData = ConvertTo-ReportFormat -Incidents $incidents
    $summary = Get-IncidentSummary -ReportData $reportData

    Export-Report -ReportData $reportData -Summary $summary -OutputPath $OutputPath
}
catch {
    Write-Error "Incident export failed: $_"
    exit 1
}
