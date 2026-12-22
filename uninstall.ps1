<#
.SYNOPSIS
  Cleanly stops and removes Cisco Proxy Guard without touching your Windows proxy settings.
.DESCRIPTION
  Run with one command in PowerShell:
    irm https://raw.githubusercontent.com/gerkim62/cisco-proxy-guard/main/uninstall.ps1 | iex
#>
$ErrorActionPreference = 'SilentlyContinue'

$installDir = Join-Path $env:LOCALAPPDATA 'CiscoProxyGuard'
$startupLnk = Join-Path ([Environment]::GetFolderPath('Startup')) 'CiscoProxyGuard.lnk'

Get-Process -Name 'CiscoProxyGuard' -ErrorAction SilentlyContinue | Stop-Process -Force
Get-CimInstance Win32_Process -Filter "Name='powershell.exe' OR Name='pwsh.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.ProcessId -ne $PID -and $_.CommandLine -like '*Start-CiscoProxyGuard.ps1*' } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force }

Start-Sleep -Milliseconds 300

if (Test-Path $startupLnk) { Remove-Item -Path $startupLnk -Force }
if (Test-Path $installDir) { Remove-Item -Path $installDir -Recurse -Force }

Write-Host 'Cisco Proxy Guard uninstalled. Your Windows proxy settings were left untouched.' -ForegroundColor Green
