<#
.SYNOPSIS
  Cleanly stops and removes Cisco Proxy Guard without touching your Windows proxy settings.
.DESCRIPTION
  Run with one command in PowerShell:
    irm https://raw.githubusercontent.com/gerkim62/cisco-proxy-guard/main/uninstall.ps1 | iex
#>

# Isolated scope so `irm ... | iex` never mutates the caller's ErrorActionPreference or variables
& {
    $ErrorActionPreference = 'Stop'

    $installDir = Join-Path $env:LOCALAPPDATA 'CiscoProxyGuard'
    $startupLnk = Join-Path ([Environment]::GetFolderPath('Startup')) 'CiscoProxyGuard.lnk'

    $procs = @(Get-Process -Name 'CiscoProxyGuard' -ErrorAction SilentlyContinue)
    if ($procs.Count -gt 0) {
        $procs | Stop-Process -Force -ErrorAction SilentlyContinue
        for ($i = 0; $i -lt 50; $i++) {
            if (-not (Get-Process -Name 'CiscoProxyGuard' -ErrorAction SilentlyContinue)) { break }
            Start-Sleep -Milliseconds 100
        }
    }

    try {
        Get-CimInstance Win32_Process -Filter "Name='powershell.exe' OR Name='pwsh.exe'" -ErrorAction SilentlyContinue |
            Where-Object { $_.ProcessId -ne $PID -and $_.CommandLine -like '*Start-CiscoProxyGuard.ps1*' } |
            ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    } catch {}

    $leftover = @()
    if (Test-Path $startupLnk) {
        try { Remove-Item -Path $startupLnk -Force } catch { $leftover += "$startupLnk ($($_.Exception.Message))" }
    }
    if (Test-Path $installDir) {
        $removed = $false
        for ($i = 0; $i -lt 8; $i++) {
            try {
                Remove-Item -Path $installDir -Recurse -Force
                $removed = $true
                break
            } catch {
                Start-Sleep -Milliseconds 250
            }
        }
        if (-not $removed -and (Test-Path $installDir)) {
            $leftover += "$installDir (folder or file still in use)"
        }
    }

    if ($leftover.Count -gt 0) {
        Write-Host 'Cisco Proxy Guard stopped, but some items could not be deleted:' -ForegroundColor Yellow
        $leftover | ForEach-Object { Write-Host "  - $_" -ForegroundColor Yellow }
        Write-Host 'Close any open log file and re-run uninstall.' -ForegroundColor DarkGray
    } else {
        Write-Host 'Cisco Proxy Guard uninstalled. Your Windows proxy settings were left untouched.' -ForegroundColor Green
    }
}
