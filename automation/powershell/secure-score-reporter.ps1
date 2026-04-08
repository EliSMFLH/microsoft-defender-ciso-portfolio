<#
.SYNOPSIS
    Microsoft Secure Score Reporting and Trend Analysis

.DESCRIPTION
    Retrieves current Secure Score, generates trend analysis, identifies
    top improvement actions, and produces an executive-ready report.

.PREREQUISITES
    - PowerShell 7.x+
    - Microsoft.Graph PowerShell SDK
    - API permissions: SecurityEvents.Read.All

.NOTES
    Author: Security Operations
    Version: 1.0
    Schedule: Weekly via Azure Automation
#>

#Requires -Version 7.0

param(
    [string]$TenantId = $env:AZURE_TENANT_ID,
    [string]$ClientId = $env:AZURE_CLIENT_ID,
    [string]$ClientSecret = $env:AZURE_CLIENT_SECRET,
    [string]$OutputPath = "./reports",
    [int]$TrendDays = 90
)

# ============================================================================
# Authentication
# ============================================================================

function Get-GraphToken {
    param(
        [string]$TenantId,
        [string]$ClientId,
        [string]$ClientSecret
    )

    $body = @{
        grant_type    = "client_credentials"
        client_id     = $ClientId
        client_secret = $ClientSecret
        scope         = "https://graph.microsoft.com/.default"
    }

    $response = Invoke-RestMethod -Method Post `
        -Uri "https://login.microsoftonline.com/$TenantId/oauth2/v2.0/token" `
        -ContentType "application/x-www-form-urlencoded" -Body $body

    return $response.access_token
}

# ============================================================================
# Data Retrieval
# ============================================================================

function Get-SecureScore {
    param([string]$Token)

    $headers = @{ Authorization = "Bearer $Token" }

    $response = Invoke-RestMethod -Method Get `
        -Uri "https://graph.microsoft.com/v1.0/security/secureScores?`$top=90" `
        -Headers $headers

    return $response.value
}

function Get-SecureScoreProfiles {
    param([string]$Token)

    $headers = @{ Authorization = "Bearer $Token" }

    $response = Invoke-RestMethod -Method Get `
        -Uri "https://graph.microsoft.com/v1.0/security/secureScoreControlProfiles" `
        -Headers $headers

    return $response.value
}

# ============================================================================
# Analysis
# ============================================================================

function Get-ScoreTrend {
    param([array]$Scores)

    $trend = $Scores | Sort-Object createdDateTime | ForEach-Object {
        [PSCustomObject]@{
            Date       = ([datetime]$_.createdDateTime).ToString("yyyy-MM-dd")
            Current    = $_.currentScore
            Max        = $_.maxScore
            Percentage = [math]::Round(($_.currentScore / $_.maxScore) * 100, 1)
        }
    }

    return $trend
}

function Get-TopImprovementActions {
    param([array]$Scores)

    $latestScore = $Scores | Sort-Object createdDateTime -Descending | Select-Object -First 1

    $actions = $latestScore.controlScores | ForEach-Object {
        $maxImpact = $_.scoreInPercentage
        $currentScore = $_.score

        if ($currentScore -lt $maxImpact) {
            [PSCustomObject]@{
                Control       = $_.controlName
                Category      = $_.controlCategory
                CurrentScore  = $currentScore
                MaxScore      = $maxImpact
                PotentialGain = $maxImpact - $currentScore
                Description   = $_.description
            }
        }
    } | Where-Object { $null -ne $_ } | Sort-Object PotentialGain -Descending

    return $actions
}

# ============================================================================
# Reporting
# ============================================================================

function Write-ScoreReport {
    param(
        [array]$Trend,
        [array]$Actions,
        [string]$OutputPath
    )

    if (-not (Test-Path $OutputPath)) {
        New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
    }

    $latest = $Trend | Select-Object -Last 1
    $earliest = $Trend | Select-Object -First 1
    $change = $latest.Percentage - $earliest.Percentage

    Write-Host "`n========================================" -ForegroundColor Cyan
    Write-Host "  Microsoft Secure Score Report" -ForegroundColor Cyan
    Write-Host "  $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" -ForegroundColor Cyan
    Write-Host "========================================`n" -ForegroundColor Cyan

    Write-Host "CURRENT SCORE" -ForegroundColor Yellow
    Write-Host "  Score: $($latest.Current) / $($latest.Max) ($($latest.Percentage)%)"
    Write-Host "  Trend: $(if ($change -ge 0) { '+' })$([math]::Round($change, 1))% over $($Trend.Count) days" `
        -ForegroundColor $(if ($change -ge 0) { "Green" } else { "Red" })

    Write-Host "`nTOP 10 IMPROVEMENT OPPORTUNITIES" -ForegroundColor Yellow
    $topActions = $Actions | Select-Object -First 10
    $rank = 1
    foreach ($action in $topActions) {
        Write-Host "  $rank. $($action.Control) (+$($action.PotentialGain) pts) [$($action.Category)]"
        $rank++
    }

    # Export trend data
    $dateStr = Get-Date -Format "yyyyMMdd"
    $trendPath = Join-Path $OutputPath "secure-score-trend-$dateStr.csv"
    $Trend | Export-Csv -Path $trendPath -NoTypeInformation

    $actionsPath = Join-Path $OutputPath "secure-score-actions-$dateStr.csv"
    $Actions | Select-Object -First 25 | Export-Csv -Path $actionsPath -NoTypeInformation

    Write-Host "`nReports exported:" -ForegroundColor Green
    Write-Host "  Trend: $trendPath"
    Write-Host "  Actions: $actionsPath"
}

# ============================================================================
# Main
# ============================================================================

try {
    Write-Host "Authenticating..." -ForegroundColor Cyan
    $token = Get-GraphToken -TenantId $TenantId -ClientId $ClientId -ClientSecret $ClientSecret

    Write-Host "Retrieving Secure Score data..." -ForegroundColor Cyan
    $scores = Get-SecureScore -Token $token

    Write-Host "Analyzing trends and improvement actions..." -ForegroundColor Cyan
    $trend = Get-ScoreTrend -Scores $scores
    $actions = Get-TopImprovementActions -Scores $scores

    Write-ScoreReport -Trend $trend -Actions $actions -OutputPath $OutputPath
}
catch {
    Write-Error "Secure Score report failed: $_"
    exit 1
}
