<#
.SYNOPSIS
  Zero-friction, zero-admin installer & updater for Cisco Proxy Guard.
.DESCRIPTION
  Run with one command in PowerShell (no git, no SDK, no admin, no SmartScreen):
    irm https://raw.githubusercontent.com/gerkim62/cisco-proxy-guard/main/install.ps1 | iex

  Re-running the same command checks your installed version:
    - If already up to date, ensures it is running and exits cleanly without touching it.
    - If a newer version is available, compiles to a staging binary, cleanly stops the old
      instance, swaps atomically, and relaunches.
  Set $env:CPG_FORCE = '1' (or pass -Force locally) to force a reinstall of the same version.
#>
param(
    [switch]$Force
)

# Isolated scope so `irm ... | iex` never mutates the caller's ErrorActionPreference or variables
& {
    param([bool]$ForceParam, [string]$ScriptRoot)

    $ErrorActionPreference = 'Stop'

    $forceInstall = $ForceParam -or ($env:CPG_FORCE -eq '1')
    $repoRawBase  = 'https://raw.githubusercontent.com/gerkim62/cisco-proxy-guard/main/src'
    $installDir   = Join-Path $env:LOCALAPPDATA 'CiscoProxyGuard'
    $tempSrcDir   = Join-Path $installDir ("_build_" + $PID)
    $exePath      = Join-Path $installDir 'CiscoProxyGuard.exe'
    $stagedExe    = Join-Path $installDir ("CiscoProxyGuard.$PID.new.exe")
    $startupDir   = [Environment]::GetFolderPath('Startup')
    $startupLnk   = Join-Path $startupDir 'CiscoProxyGuard.lnk'
    $mySessionId  = [System.Diagnostics.Process]::GetCurrentProcess().SessionId

    $sourceFiles = @(
        'AssemblyInfo.cs',
        'app.manifest',
        'GuardCore.cs',
        'WindowsAdapters.cs',
        'TrayUi.cs',
        'Program.cs'
    )

    function Format-ShortVersion {
        param([version]$v)
        if ($null -eq $v) { return 'unknown' }
        return "v$($v.Major).$($v.Minor).$($v.Build)"
    }

    function Get-MyGuardProcesses {
        return @(Get-Process -Name 'CiscoProxyGuard' -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -eq $mySessionId })
    }

    function Stop-MyGuardGracefully {
        $procs = Get-MyGuardProcesses
        if ($procs.Count -eq 0) { return }
        Write-Host 'Stopping previous instance...' -ForegroundColor DarkGray
        # Ask v4.4+ cleanly via named shutdown event so NotifyIcon disposes without leaving a ghost tray dot
        try {
            $ev = [System.Threading.EventWaitHandle]::OpenExisting('Local\CiscoProxyGuard_Shutdown')
            [void]$ev.Set()
            $ev.Dispose()
            for ($i = 0; $i -lt 80; $i++) {
                if ((Get-MyGuardProcesses).Count -eq 0) { return }
                Start-Sleep -Milliseconds 100
            }
        } catch {}

        # Fallback force-stop for pre-v4.4 or unresponsive instances
        $procs = Get-MyGuardProcesses
        if ($procs.Count -gt 0) {
            $procs | Stop-Process -Force -ErrorAction SilentlyContinue
            for ($i = 0; $i -lt 30; $i++) {
                if ((Get-MyGuardProcesses).Count -eq 0) { break }
                Start-Sleep -Milliseconds 100
            }
        }
    }

    function Ensure-StartupShortcut {
        try {
            if (-not (Test-Path $startupDir)) { New-Item -Path $startupDir -ItemType Directory -Force | Out-Null }
            $wsh = New-Object -ComObject WScript.Shell
            $sc = $wsh.CreateShortcut($startupLnk)
            $sc.TargetPath = $exePath
            $sc.WorkingDirectory = $installDir
            $sc.Description = 'Cisco Proxy Guard - Auto-toggle Windows proxy with Cisco VPN'
            $sc.Save()
            return $true
        } catch {
            Write-Host "Warning: could not update Startup shortcut ($($_.Exception.Message)). You can enable it from the tray right-click menu." -ForegroundColor Yellow
            return $false
        }
    }

    function Start-GuardDetached {
        if (Test-Path $startupLnk) {
            Start-Process -FilePath 'explorer.exe' -ArgumentList "`"$startupLnk`""
            for ($i = 0; $i -lt 12; $i++) {
                Start-Sleep -Milliseconds 250
                if ((Get-MyGuardProcesses).Count -gt 0) { return }
            }
        }
        Start-Process -FilePath $exePath -WorkingDirectory $installDir
    }

    $csc = @(
        "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe",
        "$env:WINDIR\Microsoft.NET\Framework\v4.0.30319\csc.exe"
    ) | Where-Object { Test-Path $_ } | Select-Object -First 1

    if (-not $csc) {
        throw 'Built-in Windows .NET Framework 4.x compiler (csc.exe) was not found.'
    }

    $localSrcDir = if ($ScriptRoot) { Join-Path $ScriptRoot 'src' } else { '' }
    $useLocal = (-not [string]::IsNullOrWhiteSpace($localSrcDir)) -and (Test-Path (Join-Path $localSrcDir 'Program.cs'))
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch {}

    # 1. Check target version from AssemblyInfo.cs BEFORE downloading/stopping anything
    if ($useLocal) {
        $asmInfoText = Get-Content -Path (Join-Path $localSrcDir 'AssemblyInfo.cs') -Raw
    } else {
        $asmInfoText = Invoke-RestMethod -Uri "$repoRawBase/AssemblyInfo.cs" -UseBasicParsing
    }

    [version]$targetVer = $null
    if ($asmInfoText -match 'AssemblyFileVersion\("([0-9]+\.[0-9]+\.[0-9]+(?:\.[0-9]+)?)"\)') {
        $targetVer = [version]$matches[1]
    }

    [version]$installedVer = $null
    if (Test-Path $exePath) {
        try {
            $fv = (Get-Item $exePath).VersionInfo.FileVersion
            if ($fv) { $installedVer = [version]$fv }
        } catch {}
    }

    # 2. Short-circuit if already installed & up to date
    if ((-not $forceInstall) -and ($null -ne $installedVer) -and ($null -ne $targetVer) -and ($installedVer -ge $targetVer)) {
        if ((Get-MyGuardProcesses).Count -eq 0) {
            Start-GuardDetached
            Write-Host "Cisco Proxy Guard $(Format-ShortVersion $installedVer) is already up to date (restarted)." -ForegroundColor Green
        } else {
            Write-Host "Cisco Proxy Guard $(Format-ShortVersion $installedVer) is already installed and up to date (running)." -ForegroundColor Green
        }
        Write-Host "  App: $exePath" -ForegroundColor DarkGray
        Write-Host '  To force reinstall: $env:CPG_FORCE="1"; irm https://raw.githubusercontent.com/gerkim62/cisco-proxy-guard/main/install.ps1 | iex' -ForegroundColor DarkGray
        return
    }

    # 3. Stage source files and compile to staged exe FIRST (existing app keeps running if build fails)
    New-Item -Path $installDir -ItemType Directory -Force | Out-Null
    New-Item -Path $tempSrcDir -ItemType Directory -Force | Out-Null

    try {
        if ($useLocal) {
            Write-Host "Preparing local source ($(Format-ShortVersion $targetVer))..." -ForegroundColor Cyan
            foreach ($f in $sourceFiles) {
                Copy-Item -Path (Join-Path $localSrcDir $f) -Destination (Join-Path $tempSrcDir $f) -Force
            }
        } else {
            Write-Host "Downloading Cisco Proxy Guard $(Format-ShortVersion $targetVer)..." -ForegroundColor Cyan
            Set-Content -Path (Join-Path $tempSrcDir 'AssemblyInfo.cs') -Value $asmInfoText -Encoding UTF8
            foreach ($f in ($sourceFiles | Where-Object { $_ -ne 'AssemblyInfo.cs' })) {
                Invoke-RestMethod -Uri "$repoRawBase/$f" -OutFile (Join-Path $tempSrcDir $f) -UseBasicParsing
            }
        }

        Write-Host 'Compiling native CiscoProxyGuard.exe locally (no SmartScreen)...' -ForegroundColor Cyan
        $csPaths = @(
            'AssemblyInfo.cs',
            'GuardCore.cs',
            'WindowsAdapters.cs',
            'TrayUi.cs',
            'Program.cs'
        ) | ForEach-Object { Join-Path $tempSrcDir $_ }

        $buildArgs = @(
            '/nologo',
            '/target:winexe',
            '/optimize+',
            "/win32manifest:$(Join-Path $tempSrcDir 'app.manifest')",
            "/out:$stagedExe",
            '/r:System.dll',
            '/r:System.Core.dll',
            '/r:System.Drawing.dll',
            '/r:System.Windows.Forms.dll',
            '/r:System.Xml.dll'
        ) + $csPaths

        & $csc @buildArgs
        if ($LASTEXITCODE -ne 0) {
            throw "Compilation failed with exit code $LASTEXITCODE"
        }
    } finally {
        Remove-Item -Path $tempSrcDir -Recurse -Force -ErrorAction SilentlyContinue
    }

    # 4. Stop any running instance in this session (gracefully first, then force) + legacy PS watcher
    Stop-MyGuardGracefully
    try {
        Get-CimInstance Win32_Process -Filter "Name='powershell.exe' OR Name='pwsh.exe'" -ErrorAction SilentlyContinue |
            Where-Object { $_.ProcessId -ne $PID -and $_.SessionId -eq $mySessionId -and $_.CommandLine -like '*Start-CiscoProxyGuard.ps1*' } |
            ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    } catch {}

    # 5. Swap binary with retry (handles transient AV/EDR scan locks)
    $swapped = $false
    for ($i = 0; $i -lt 10; $i++) {
        try {
            Move-Item -Path $stagedExe -Destination $exePath -Force
            $swapped = $true
            break
        } catch {
            Start-Sleep -Milliseconds 250
        }
    }
    if (-not $swapped) {
        Remove-Item -Path $stagedExe -Force -ErrorAction SilentlyContinue
        if (Test-Path $exePath) { Start-GuardDetached }
        throw "Could not replace $exePath (file remained locked). Previous binary kept intact."
    }

    # Preserve existing startup opt-out on upgrades; create shortcut on fresh install (never aborts launch)
    if (($null -eq $installedVer) -or (Test-Path $startupLnk)) {
        [void](Ensure-StartupShortcut)
    }
    Start-GuardDetached

    $sizeKb = [Math]::Round((Get-Item $exePath).Length / 1KB, 1)
    Write-Host ''
    if ($null -ne $installedVer -and $installedVer -lt $targetVer) {
        Write-Host "Updated Cisco Proxy Guard $(Format-ShortVersion $installedVer) -> $(Format-ShortVersion $targetVer)! ($sizeKb KB)" -ForegroundColor Green
    } elseif ($null -ne $installedVer) {
        Write-Host "Reinstalled Cisco Proxy Guard $(Format-ShortVersion $targetVer)! ($sizeKb KB)" -ForegroundColor Green
    } else {
        Write-Host "Cisco Proxy Guard $(Format-ShortVersion $targetVer) installed and running! ($sizeKb KB)" -ForegroundColor Green
    }
    Write-Host "  App:     $exePath"
    if (Test-Path $startupLnk) { Write-Host "  Startup: $startupLnk" }
    Write-Host '  Look for the status dot in your taskbar tray (click it for the panel).'
    Write-Host '  Uninstall anytime: irm https://raw.githubusercontent.com/gerkim62/cisco-proxy-guard/main/uninstall.ps1 | iex' -ForegroundColor DarkGray
} $Force.IsPresent $PSScriptRoot
