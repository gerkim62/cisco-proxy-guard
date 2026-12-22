<#
.SYNOPSIS
  Unblocks downloaded scripts (Mark-of-the-Web) and installs a user-level Windows Startup shortcut (no admin needed).
#>
[CmdletBinding()]
param()

# Remove Mark-of-the-Web on GitHub ZIP downloads so RemoteSigned does not silently block hidden startup
Get-ChildItem -Path $PSScriptRoot -Recurse -File -ErrorAction SilentlyContinue |
    Where-Object { $_.Extension -in @('.ps1', '.psm1', '.vbs') } |
    ForEach-Object { Unblock-File -Path $_.FullName -ErrorAction SilentlyContinue }

$startupDir = [Environment]::GetFolderPath('Startup')
$shortcutPath = Join-Path $startupDir 'CiscoProxyGuard.lnk'
$vbsPath = Join-Path $PSScriptRoot 'Launch-Hidden.vbs'

$wsh = New-Object -ComObject WScript.Shell
$sc = $wsh.CreateShortcut($shortcutPath)
$sc.TargetPath = 'wscript.exe'
$sc.Arguments = "`"$vbsPath`""
$sc.WorkingDirectory = $PSScriptRoot
$sc.Description = 'Automatically manages Windows manual proxy around Cisco VPN reconnects'
$sc.Save()

Write-Host "Installed Startup shortcut: $shortcutPath"
