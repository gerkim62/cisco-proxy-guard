<#
.SYNOPSIS
  Zero-friction, zero-admin installer for Cisco Proxy Guard.
.DESCRIPTION
  Run with one command in PowerShell (no git, no SDK, no admin, no SmartScreen):
    irm https://raw.githubusercontent.com/gerkim62/cisco-proxy-guard/main/install.ps1 | iex
#>
$ErrorActionPreference = 'Stop'

$repoRawBase = 'https://raw.githubusercontent.com/gerkim62/cisco-proxy-guard/main/src'
$installDir  = Join-Path $env:LOCALAPPDATA 'CiscoProxyGuard'
$tempSrcDir  = Join-Path $installDir '_build_src'
$exePath     = Join-Path $installDir 'CiscoProxyGuard.exe'
$startupLnk  = Join-Path ([Environment]::GetFolderPath('Startup')) 'CiscoProxyGuard.lnk'

$sourceFiles = @(
    'AssemblyInfo.cs',
    'app.manifest',
    'GuardCore.cs',
    'WindowsAdapters.cs',
    'TrayUi.cs',
    'Program.cs'
)

$csc = @(
    "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe",
    "$env:WINDIR\Microsoft.NET\Framework\v4.0.30319\csc.exe"
) | Where-Object { Test-Path $_ } | Select-Object -First 1

if (-not $csc) {
    throw 'Built-in Windows .NET Framework 4.x compiler (csc.exe) was not found.'
}

New-Item -Path $installDir -ItemType Directory -Force | Out-Null
New-Item -Path $tempSrcDir -ItemType Directory -Force | Out-Null

$localSrcDir = if ($PSScriptRoot) { Join-Path $PSScriptRoot 'src' } else { '' }
$useLocal = (-not [string]::IsNullOrWhiteSpace($localSrcDir)) -and (Test-Path (Join-Path $localSrcDir 'Program.cs'))

if ($useLocal) {
    Write-Host 'Using local source files...' -ForegroundColor Cyan
    foreach ($f in $sourceFiles) {
        Copy-Item -Path (Join-Path $localSrcDir $f) -Destination (Join-Path $tempSrcDir $f) -Force
    }
} else {
    Write-Host 'Downloading Cisco Proxy Guard source...' -ForegroundColor Cyan
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch {}
    foreach ($f in $sourceFiles) {
        $url = "$repoRawBase/$f"
        Invoke-RestMethod -Uri $url -OutFile (Join-Path $tempSrcDir $f) -UseBasicParsing
    }
}

# Stop any currently running instance (exe or legacy PS watcher) so we can cleanly replace the binary
Write-Host 'Stopping any existing instance...' -ForegroundColor DarkGray
Get-Process -Name 'CiscoProxyGuard' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
try {
    Get-CimInstance Win32_Process -Filter "Name='powershell.exe' OR Name='pwsh.exe'" -ErrorAction SilentlyContinue |
        Where-Object { $_.ProcessId -ne $PID -and $_.CommandLine -like '*Start-CiscoProxyGuard.ps1*' } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
} catch {}
Start-Sleep -Milliseconds 400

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
    "/out:$exePath",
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

Remove-Item -Path $tempSrcDir -Recurse -Force -ErrorAction SilentlyContinue

# Register auto-start on Windows sign-in (user-level Startup folder, zero admin)
$wsh = New-Object -ComObject WScript.Shell
$sc = $wsh.CreateShortcut($startupLnk)
$sc.TargetPath = $exePath
$sc.WorkingDirectory = $installDir
$sc.Description = 'Cisco Proxy Guard - Auto-toggle Windows proxy with Cisco VPN'
$sc.Save()

# Launch detached via Explorer shell and wait briefly for handoff so it survives terminal exit
Start-Process -FilePath 'explorer.exe' -ArgumentList "`"$startupLnk`""
$launched = $false
for ($i = 0; $i -lt 10; $i++) {
    Start-Sleep -Milliseconds 250
    if (Get-Process -Name 'CiscoProxyGuard' -ErrorAction SilentlyContinue) { $launched = $true; break }
}
if (-not $launched) {
    Start-Process -FilePath $exePath -WorkingDirectory $installDir
}

$sizeKb = [Math]::Round((Get-Item $exePath).Length / 1KB, 1)
Write-Host ''
Write-Host "Cisco Proxy Guard installed and running! ($sizeKb KB)" -ForegroundColor Green
Write-Host "  App:     $exePath"
Write-Host "  Startup: $startupLnk"
Write-Host '  Look for the status dot in your taskbar tray (click it for the panel).'
Write-Host '  Uninstall anytime: irm https://raw.githubusercontent.com/gerkim62/cisco-proxy-guard/main/uninstall.ps1 | iex' -ForegroundColor DarkGray
