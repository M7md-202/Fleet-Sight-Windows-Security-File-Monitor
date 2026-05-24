#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Installs Windows Server SMTP (IIS 6.0) and opens firewall ports for local relay.

.NOTES
  Run in elevated PowerShell on Windows Server.
  After install, configure relay restrictions in IIS 6.0 Manager (see thesis / README).
#>

$ErrorActionPreference = 'Stop'

Write-Host "Installing SMTP Server feature..." -ForegroundColor Cyan
Install-WindowsFeature -Name SMTP-Server -IncludeManagementTools

Write-Host "Installing IIS Legacy Management Snap-In..." -ForegroundColor Cyan
Install-WindowsFeature -Name IIS-LegacySnapIn

Write-Host "Configuring SMTPSVC service..." -ForegroundColor Cyan
Set-Service -Name SMTPSVC -StartupType Automatic
Start-Service -Name SMTPSVC

$ports = @(25, 465, 587)
foreach ($port in $ports) {
    $ruleName = "MOJ Monitor SMTP TCP $port"
    $existing = Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue
    if ($existing) {
        Write-Host "Firewall rule already exists: $ruleName" -ForegroundColor Yellow
        continue
    }
    Write-Host "Adding firewall rule for TCP $port..." -ForegroundColor Cyan
    New-NetFirewallRule `
        -DisplayName $ruleName `
        -Description "Allow inbound SMTP for MOJ Monitor local relay (port $port)" `
        -Direction Inbound `
        -Action Allow `
        -Protocol TCP `
        -LocalPort $port `
        -Profile Any
}

Write-Host ""
Write-Host "Done. SMTPSVC status:" -ForegroundColor Green
Get-Service SMTPSVC | Format-Table Name, Status, StartType -AutoSize
Write-Host ""
Write-Host "Next: open IIS 6.0 Manager -> SMTP Virtual Server #1 -> Properties -> Access -> Relay"
Write-Host "      Allow relay only from 127.0.0.1 (localhost)."
