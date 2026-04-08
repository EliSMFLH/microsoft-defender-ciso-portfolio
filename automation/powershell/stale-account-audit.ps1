<#
.SYNOPSIS
    Audit Stale and Risky Accounts in Entra ID

.DESCRIPTION
    Identifies dormant accounts (no sign-in for 90+ days), accounts without MFA,
    over-privileged accounts, and guest accounts for security review.
    Outputs a prioritized remediation report.

.PREREQUISITES
    - PowerShell 7.x+
    - Microsoft.Graph PowerShell SDK
    - API permissions: User.Read.All, AuditLog.Read.All, Directory.Read.All,
      RoleManagement.Read.Directory

.NOTES
    Author: Security Operations
    Version: 1.0
    Schedule: Monthly via Azure Automation
#>

#Requires -Version 7.0
#Requires -Modules Microsoft.Graph.Authentication, Microsoft.Graph.Users, Microsoft.Graph.Identity.DirectoryManagement

param(
    [string]$TenantId = $env:AZURE_TENANT_ID,
    [string]$ClientId = $env:AZURE_CLIENT_ID,
    [string]$ClientSecret = $env:AZURE_CLIENT_SECRET,
    [string]$OutputPath = "./reports",
    [int]$StaleThresholdDays = 90,
    [int]$GuestStaleThresholdDays = 60
)

# ============================================================================
# Authentication
# ============================================================================

function Connect-GraphAPI {
    param(
        [string]$TenantId,
        [string]$ClientId,
        [string]$ClientSecret
    )

    $secureSecret = ConvertTo-SecureString -String $ClientSecret -AsPlainText -Force
    $credential = New-Object System.Management.Automation.PSCredential($ClientId, $secureSecret)

    Connect-MgGraph -TenantId $TenantId -ClientSecretCredential $credential -NoWelcome
}

# ============================================================================
# Data Collection
# ============================================================================

function Get-StaleAccounts {
    param([int]$ThresholdDays)

    $cutoffDate = (Get-Date).AddDays(-$ThresholdDays)

    Write-Host "  Checking for accounts inactive since $($cutoffDate.ToString('yyyy-MM-dd'))..."

    $staleUsers = Get-MgUser -All -Property Id, DisplayName, UserPrincipalName, UserType,
        AccountEnabled, SignInActivity, CreatedDateTime, AssignedLicenses |
        Where-Object {
            $_.AccountEnabled -eq $true -and
            ($null -eq $_.SignInActivity.LastSignInDateTime -or
             $_.SignInActivity.LastSignInDateTime -lt $cutoffDate)
        } |
        Select-Object @{N='UserId';E={$_.Id}},
            @{N='DisplayName';E={$_.DisplayName}},
            @{N='UPN';E={$_.UserPrincipalName}},
            @{N='UserType';E={$_.UserType}},
            @{N='LastSignIn';E={$_.SignInActivity.LastSignInDateTime}},
            @{N='AccountCreated';E={$_.CreatedDateTime}},
            @{N='Licensed';E={$_.AssignedLicenses.Count -gt 0}},
            @{N='Issue';E={"Stale account ($ThresholdDays+ days inactive)"}},
            @{N='Risk';E={"High"}}

    return $staleUsers
}

function Get-AccountsWithoutMFA {
    Write-Host "  Checking for accounts without MFA..."

    # Get MFA registration details
    $mfaDetails = Get-MgReportAuthenticationMethodUserRegistrationDetail -All

    $noMfa = $mfaDetails |
        Where-Object { $_.IsMfaRegistered -eq $false -and $_.IsAdmin -eq $false } |
        Select-Object @{N='UserId';E={$_.Id}},
            @{N='UPN';E={$_.UserPrincipalName}},
            @{N='DisplayName';E={$_.UserDisplayName}},
            @{N='Issue';E={"No MFA registered"}},
            @{N='Risk';E={"Critical"}}

    $noMfaAdmins = $mfaDetails |
        Where-Object { $_.IsMfaRegistered -eq $false -and $_.IsAdmin -eq $true } |
        Select-Object @{N='UserId';E={$_.Id}},
            @{N='UPN';E={$_.UserPrincipalName}},
            @{N='DisplayName';E={$_.UserDisplayName}},
            @{N='Issue';E={"ADMIN with no MFA registered"}},
            @{N='Risk';E={"Critical"}}

    return @($noMfaAdmins) + @($noMfa)
}

function Get-OverPrivilegedAccounts {
    Write-Host "  Checking for over-privileged accounts..."

    $privilegedRoles = @(
        "Global Administrator",
        "Security Administrator",
        "Privileged Role Administrator",
        "Exchange Administrator",
        "SharePoint Administrator",
        "User Administrator",
        "Application Administrator"
    )

    $findings = @()

    foreach ($roleName in $privilegedRoles) {
        $roleDefinition = Get-MgRoleManagementDirectoryRoleDefinition -Filter "displayName eq '$roleName'"
        if ($roleDefinition) {
            $assignments = Get-MgRoleManagementDirectoryRoleAssignment -Filter "roleDefinitionId eq '$($roleDefinition.Id)'"
            foreach ($assignment in $assignments) {
                # Check if it's a permanent (not PIM) assignment
                if ($assignment.ScheduleInfo.Expiration.Type -ne "afterDateTime") {
                    $user = Get-MgUser -UserId $assignment.PrincipalId -ErrorAction SilentlyContinue
                    if ($user) {
                        $findings += [PSCustomObject]@{
                            UserId      = $user.Id
                            DisplayName = $user.DisplayName
                            UPN         = $user.UserPrincipalName
                            Role        = $roleName
                            Issue       = "Permanent $roleName assignment (should use PIM)"
                            Risk        = if ($roleName -eq "Global Administrator") { "Critical" } else { "High" }
                        }
                    }
                }
            }
        }
    }

    return $findings
}

function Get-StaleGuestAccounts {
    param([int]$ThresholdDays)

    $cutoffDate = (Get-Date).AddDays(-$ThresholdDays)

    Write-Host "  Checking for stale guest accounts..."

    $staleGuests = Get-MgUser -All -Filter "userType eq 'Guest'" -Property Id, DisplayName,
        UserPrincipalName, SignInActivity, CreatedDateTime, AccountEnabled |
        Where-Object {
            $_.AccountEnabled -eq $true -and
            ($null -eq $_.SignInActivity.LastSignInDateTime -or
             $_.SignInActivity.LastSignInDateTime -lt $cutoffDate)
        } |
        Select-Object @{N='UserId';E={$_.Id}},
            @{N='DisplayName';E={$_.DisplayName}},
            @{N='UPN';E={$_.UserPrincipalName}},
            @{N='LastSignIn';E={$_.SignInActivity.LastSignInDateTime}},
            @{N='Issue';E={"Stale guest account ($ThresholdDays+ days inactive)"}},
            @{N='Risk';E={"Medium"}}

    return $staleGuests
}

# ============================================================================
# Reporting
# ============================================================================

function Write-AuditReport {
    param(
        [array]$StaleAccounts,
        [array]$NoMfaAccounts,
        [array]$PrivilegedAccounts,
        [array]$StaleGuests,
        [string]$OutputPath
    )

    if (-not (Test-Path $OutputPath)) {
        New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
    }

    $dateStr = Get-Date -Format "yyyyMMdd"

    # Console summary
    Write-Host "`n========================================" -ForegroundColor Cyan
    Write-Host "  Account Security Audit Report" -ForegroundColor Cyan
    Write-Host "  $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" -ForegroundColor Cyan
    Write-Host "========================================`n" -ForegroundColor Cyan

    Write-Host "FINDINGS SUMMARY" -ForegroundColor Yellow
    Write-Host "  Stale user accounts:        $($StaleAccounts.Count)" -ForegroundColor $(if ($StaleAccounts.Count -gt 0) { "Red" } else { "Green" })
    Write-Host "  Accounts without MFA:        $($NoMfaAccounts.Count)" -ForegroundColor $(if ($NoMfaAccounts.Count -gt 0) { "Red" } else { "Green" })
    Write-Host "  Permanent privileged roles:  $($PrivilegedAccounts.Count)" -ForegroundColor $(if ($PrivilegedAccounts.Count -gt 0) { "Red" } else { "Green" })
    Write-Host "  Stale guest accounts:        $($StaleGuests.Count)" -ForegroundColor $(if ($StaleGuests.Count -gt 0) { "Yellow" } else { "Green" })

    $totalFindings = $StaleAccounts.Count + $NoMfaAccounts.Count + $PrivilegedAccounts.Count + $StaleGuests.Count
    Write-Host "`n  TOTAL FINDINGS: $totalFindings" -ForegroundColor $(if ($totalFindings -gt 0) { "Red" } else { "Green" })

    # Export all findings to CSV
    $allFindings = @($StaleAccounts) + @($NoMfaAccounts) + @($PrivilegedAccounts) + @($StaleGuests)
    if ($allFindings.Count -gt 0) {
        $csvPath = Join-Path $OutputPath "account-audit-$dateStr.csv"
        $allFindings | Export-Csv -Path $csvPath -NoTypeInformation
        Write-Host "`nDetailed report exported: $csvPath" -ForegroundColor Green
    }

    # Priority remediation summary
    $critical = ($allFindings | Where-Object Risk -eq "Critical").Count
    $high = ($allFindings | Where-Object Risk -eq "High").Count
    $medium = ($allFindings | Where-Object Risk -eq "Medium").Count

    Write-Host "`nREMEDIATION PRIORITY" -ForegroundColor Yellow
    Write-Host "  Critical: $critical (action within 24 hours)" -ForegroundColor Red
    Write-Host "  High:     $high (action within 7 days)" -ForegroundColor Yellow
    Write-Host "  Medium:   $medium (action within 30 days)" -ForegroundColor Cyan
}

# ============================================================================
# Main Execution
# ============================================================================

try {
    Write-Host "Connecting to Microsoft Graph..." -ForegroundColor Cyan
    Connect-GraphAPI -TenantId $TenantId -ClientId $ClientId -ClientSecret $ClientSecret

    Write-Host "Running account security audit..." -ForegroundColor Cyan
    $staleAccounts = Get-StaleAccounts -ThresholdDays $StaleThresholdDays
    $noMfaAccounts = Get-AccountsWithoutMFA
    $privilegedAccounts = Get-OverPrivilegedAccounts
    $staleGuests = Get-StaleGuestAccounts -ThresholdDays $GuestStaleThresholdDays

    Write-AuditReport -StaleAccounts $staleAccounts -NoMfaAccounts $noMfaAccounts `
        -PrivilegedAccounts $privilegedAccounts -StaleGuests $staleGuests -OutputPath $OutputPath

    Disconnect-MgGraph | Out-Null
}
catch {
    Write-Error "Account audit failed: $_"
    exit 1
}
