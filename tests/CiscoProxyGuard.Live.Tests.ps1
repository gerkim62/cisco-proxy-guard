<#
.SYNOPSIS
  Opt-in live Windows OS smoke tests (read-only & idempotent; never disables an active proxy or disconnects Wi-Fi).
  Run explicitly via: Invoke-Pester -Path .\tests\CiscoProxyGuard.Live.Tests.ps1
#>

$script:ModulePath = Join-Path (Split-Path -Parent $PSScriptRoot) 'CiscoProxyGuard.psm1'
Import-Module $script:ModulePath -Force

function Assert-Equal($Actual, $Expected) {
    if ($Actual -ne $Expected) { throw "Expected [$Expected], but got [$Actual]." }
}

Describe 'Live OS Boundary Smoke Tests (Non-Destructive, Relative Invariants)' {
    It 'preserves ProxyOverride and keeps DefaultConnectionSettings/SavedLegacySettings in lockstep on an idempotent WinINET Option 75 call' {
        $live = New-WinInetProxyAdapter -NotifySystem $true
        $before = & $live.GetDiagnostics
        $wasEnabled = ($before.ProxyEnable -eq 1)

        $res = & $live.SetEnabled $wasEnabled
        $after = & $live.GetDiagnostics

        Assert-Equal $res.Success $true
        Assert-Equal $after.ProxyEnable $before.ProxyEnable
        Assert-Equal $after.BypassLen $before.BypassLen
        Assert-Equal $after.DefCounter $after.SavedCounter
        Assert-Equal $after.DefFlags $after.SavedFlags
    }

    It 'auto-detects the local Cisco event log channel and subscribes to available logs without admin rights' {
        $subs = New-CiscoEventSubscriptions
        try {
            if ($null -ne $subs.CiscoWatcher) {
                $subs.CiscoWatcher.Enabled = $true
                Assert-Equal $subs.CiscoWatcher.Enabled $true
            }
            if ($null -ne $subs.WlanWatcher) {
                $subs.WlanWatcher.Enabled = $true
                Assert-Equal $subs.WlanWatcher.Enabled $true
            }
            if ($null -ne $subs.NetworkWatcher) {
                $subs.NetworkWatcher.Enabled = $true
                Assert-Equal $subs.NetworkWatcher.Enabled $true
            }
        } finally {
            foreach ($w in @($subs.CiscoWatcher, $subs.CiscoChurnWatcher, $subs.WlanWatcher, $subs.NetworkWatcher)) {
                if ($null -ne $w) {
                    try { $w.Enabled = $false } catch {}
                    try { $w.Dispose() } catch {}
                }
            }
        }
    }

    It 'auto-resolves the current Windows proxy endpoint without hardcoded hostnames' {
        $ep = Resolve-SystemProxyEndpoint
        if ($ep.Mode -eq 'Manual') {
            if ([string]::IsNullOrWhiteSpace($ep.Host) -or $ep.Port -le 0) {
                throw "Expected valid Host and Port for Manual proxy mode."
            }
        }
    }
}
