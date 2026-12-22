<#
.SYNOPSIS
  Cleanly stops Cisco Proxy Guard and removes its Startup shortcut (leaves proxy settings untouched).
#>
[CmdletBinding()]
param()

$startupDir = [Environment]::GetFolderPath('Startup')
$shortcutPath = Join-Path $startupDir 'CiscoProxyGuard.lnk'

if (Test-Path $shortcutPath) {
    Remove-Item -Path $shortcutPath -Force
    Write-Host "Removed Startup shortcut: $shortcutPath"
} else {
    Write-Host "Startup shortcut was not present."
}

$procs = Get-CimInstance Win32_Process -Filter "Name = 'powershell.exe' OR Name = 'pwsh.exe'" |
    Where-Object { $_.CommandLine -match '-File\s+.*Start-CiscoProxyGuard\.ps1' }
foreach ($p in $procs) {
    Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue
    Write-Host "Stopped CiscoProxyGuard process PID $($p.ProcessId)"
}
