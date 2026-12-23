[CmdletBinding()]
param(
    [switch]$Test,
    [string]$OutDir = ''
)

$ErrorActionPreference = 'Stop'

$repoRoot = $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($OutDir)) {
    $OutDir = Join-Path $repoRoot 'dist'
}
New-Item -Path $OutDir -ItemType Directory -Force | Out-Null

$csc = @(
    "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe",
    "$env:WINDIR\Microsoft.NET\Framework\v4.0.30319\csc.exe"
) | Where-Object { Test-Path $_ } | Select-Object -First 1

if (-not $csc) {
    throw 'Built-in .NET Framework 4.x C# compiler (csc.exe) was not found on this machine.'
}

$srcDir = Join-Path $repoRoot 'src'
$exeOut = Join-Path $OutDir 'CiscoProxyGuard.exe'
$srcFiles = @(
    'AssemblyInfo.cs',
    'GuardCore.cs',
    'WindowsAdapters.cs',
    'TrayUi.cs',
    'Program.cs'
) | ForEach-Object { Join-Path $srcDir $_ }

Write-Host "Building CiscoProxyGuard.exe with $csc..." -ForegroundColor Cyan
$buildArgs = @(
    '/nologo',
    '/warnaserror',
    '/target:winexe',
    '/optimize+',
    "/win32manifest:$(Join-Path $srcDir 'app.manifest')",
    "/out:$exeOut",
    '/r:System.dll',
    '/r:System.Core.dll',
    '/r:System.Drawing.dll',
    '/r:System.Windows.Forms.dll',
    '/r:System.Xml.dll'
) + $srcFiles

& $csc @buildArgs
if ($LASTEXITCODE -ne 0) {
    throw "Build failed with exit code $LASTEXITCODE"
}

$sizeKb = [Math]::Round((Get-Item $exeOut).Length / 1KB, 1)
Write-Host "Built: $exeOut ($sizeKb KB)" -ForegroundColor Green

if ($Test) {
    $testExe = Join-Path $OutDir 'GuardCoreTests.exe'
    $testSources = @(
        (Join-Path $srcDir 'GuardCore.cs'),
        (Join-Path $srcDir 'WindowsAdapters.cs'),
        (Join-Path $repoRoot 'tests\GuardCoreTests.cs')
    )
    Write-Host 'Compiling hermetic C# test suite...' -ForegroundColor Cyan
    & $csc /nologo /warnaserror /target:exe /optimize+ "/out:$testExe" /r:System.dll /r:System.Core.dll /r:System.Xml.dll @testSources
    if ($LASTEXITCODE -ne 0) {
        throw "Test build failed with exit code $LASTEXITCODE"
    }
    try {
        & $testExe
        if ($LASTEXITCODE -ne 0) {
            throw "Tests failed with exit code $LASTEXITCODE"
        }
    } finally {
        Remove-Item -Path $testExe -Force -ErrorAction SilentlyContinue
    }
}
