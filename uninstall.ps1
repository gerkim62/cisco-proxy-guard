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

    $installDir  = Join-Path $env:LOCALAPPDATA 'CiscoProxyGuard'
    $startupLnk  = Join-Path ([Environment]::GetFolderPath('Startup')) 'CiscoProxyGuard.lnk'
    $mySessionId = [System.Diagnostics.Process]::GetCurrentProcess().SessionId

    function Get-MyGuardProcesses {
        return @(Get-Process -Name 'CiscoProxyGuard' -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -eq $mySessionId })
    }

    $stopErrors = @()
    if ((Get-MyGuardProcesses).Count -gt 0) {
        # Graceful shutdown first so NotifyIcon disposes cleanly (zero ghost tray icon)
        try {
            $ev = [System.Threading.EventWaitHandle]::OpenExisting('Local\CiscoProxyGuard_Shutdown')
            [void]$ev.Set()
            $ev.Dispose()
            for ($i = 0; $i -lt 80; $i++) {
                if ((Get-MyGuardProcesses).Count -eq 0) { break }
                Start-Sleep -Milliseconds 100
            }
        } catch {}

        $remaining = Get-MyGuardProcesses
        if ($remaining.Count -gt 0) {
            foreach ($p in $remaining) {
                try { Stop-Process -Id $p.Id -Force } catch { $stopErrors += "PID $($p.Id): $($_.Exception.Message)" }
            }
            for ($i = 0; $i -lt 30; $i++) {
                if ((Get-MyGuardProcesses).Count -eq 0) { break }
                Start-Sleep -Milliseconds 100
            }
        }
    }

    try {
        Get-CimInstance Win32_Process -Filter "Name='powershell.exe' OR Name='pwsh.exe'" -ErrorAction SilentlyContinue |
            Where-Object { $_.ProcessId -ne $PID -and $_.SessionId -eq $mySessionId -and $_.CommandLine -like '*Start-CiscoProxyGuard.ps1*' } |
            ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    } catch {}

    $stillRunning = Get-MyGuardProcesses
    if ($stillRunning.Count -gt 0) {
        Write-Host 'Could not stop running CiscoProxyGuard process(es):' -ForegroundColor Red
        foreach ($e in $stopErrors) { Write-Host "  - $e" -ForegroundColor Red }
        Write-Host 'Close Cisco Proxy Guard from the tray icon (or run PowerShell elevated if it was started as admin), then re-run uninstall.' -ForegroundColor Yellow
        throw 'Uninstall incomplete: CiscoProxyGuard is still running.'
    }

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
        throw 'Uninstall incomplete: leftover files remain.'
    }

    Write-Host 'Cisco Proxy Guard uninstalled. Your Windows proxy settings were left untouched.' -ForegroundColor Green
}
