<#
.SYNOPSIS
  Hermetic, offline-safe Pester test suite for Cisco Proxy Guard (compatible with Windows built-in Pester 3.4 and Pester 5).
  Runs on any Windows machine with zero corporate/personal dependencies and never touches live proxy settings or Wi-Fi.
#>

$script:ModulePath = Join-Path (Split-Path -Parent $PSScriptRoot) 'CiscoProxyGuard.psm1'
Import-Module $script:ModulePath -Force

# Small Pester 3.4 + Pester 5 assertion helpers
function Assert-Equal($Actual, $Expected) {
    if ($Actual -ne $Expected) { throw "Expected [$Expected], but got [$Actual]." }
}
function Assert-Match($Actual, $Pattern) {
    if ($Actual -notmatch $Pattern) { throw "Expected [$Actual] to match /$Pattern/." }
}
function Assert-NullOrEmpty($Actual) {
    if (-not [string]::IsNullOrEmpty($Actual)) { throw "Expected null or empty, but got [$Actual]." }
}

function New-FakeBoundary {
    param(
        [bool]$InitialProxyEnabled = $true,
        [bool[]]$ReachableSequence = @($true),
        [string]$BypassList = '*.corp.example;vpn.corp.example;<local>',
        [string]$WifiInterface = 'Wi-Fi',
        [string]$WifiProfile = 'HomeWiFi'
    )

    $state = [pscustomobject]@{
        Enabled       = $InitialProxyEnabled
        BypassList    = $BypassList
        Transitions   = New-Object System.Collections.ArrayList
        ActionLog     = New-Object System.Collections.ArrayList
        ProbeCalls    = 0
        SleepTotalMs  = 0
        NowMs         = [int64]100000
        Sequence      = $ReachableSequence
        WifiInterface = $WifiInterface
        WifiProfile   = $WifiProfile
        WifiBounces   = 0
    }

    $proxyAdapter = [pscustomobject]@{
        GetEnabled    = { return $state.Enabled }.GetNewClosure()
        SetEnabled    = {
            param([bool]$val)
            $state.Enabled = $val
            [void]$state.Transitions.Add($val)
            [void]$state.ActionLog.Add("Proxy:$val")
        }.GetNewClosure()
        GetBypassList = { return $state.BypassList }.GetNewClosure()
    }

    $probe = [pscustomobject]@{
        TestProxyReachable = {
            $idx = [Math]::Min($state.ProbeCalls, $state.Sequence.Length - 1)
            $state.ProbeCalls++
            return [bool]$state.Sequence[$idx]
        }.GetNewClosure()
    }

    $clock = [pscustomobject]@{
        SleepMs  = {
            param([int]$ms)
            $state.SleepTotalMs += $ms
            $state.NowMs += $ms
        }.GetNewClosure()
        GetNowMs = { return $state.NowMs }.GetNewClosure()
    }

    $wlan = [pscustomobject]@{
        GetActiveWifi = {
            if ([string]::IsNullOrEmpty($state.WifiProfile)) { return $null }
            return [pscustomobject]@{ Interface = $state.WifiInterface; Profile = $state.WifiProfile }
        }.GetNewClosure()
        Disconnect = {
            param([string]$iface)
            [void]$state.ActionLog.Add("WifiDisconnect:$iface")
            return [pscustomobject]@{ Ok = $true; ExitCode = 0; Output = '' }
        }.GetNewClosure()
        Connect = {
            param([string]$iface, [string]$profile)
            $state.WifiBounces++
            [void]$state.ActionLog.Add("WifiConnect:${iface}:${profile}")
            return [pscustomobject]@{ Ok = $true; ExitCode = 0; Output = '' }
        }.GetNewClosure()
    }

    return [pscustomobject]@{
        State        = $state
        ProxyAdapter = $proxyAdapter
        Probe        = $probe
        Clock        = $clock
        WlanAdapter  = $wlan
    }
}

Describe 'Seam 1: Parsers (Cisco Event 3020, WLAN-AutoConfig XML/Text, ProxyServer, Netsh)' {
    It 'parses recorded Cisco Event 3020 state transitions accurately' {
        $rawConn = @"
VPN state: Connected
Network state: Network Accessible
Network control state: Network Access: Restricted
Network type: Undefined
"@
        Assert-Equal (ConvertFrom-CiscoVpnEventMessage -Message $rawConn) 'Connected'
        Assert-Equal (ConvertFrom-CiscoVpnEventMessage -Message "VPN state: Reconnecting`r`nNetwork state: Network Accessible") 'Reconnecting'
        Assert-Equal (ConvertFrom-CiscoVpnEventMessage -Message "VPN state: Reconnecting (waiting for network connectivity)`r`nNetwork state: No Network Connectivity") 'Reconnecting'
        Assert-Equal (ConvertFrom-CiscoVpnEventMessage -Message "VPN state: Connecting`r`nNetwork state: Network Accessible") 'Connecting'
        Assert-Equal (ConvertFrom-CiscoVpnEventMessage -Message "VPN state: Disconnected`r`nNetwork state: Network Accessible") 'Disconnected'
        Assert-Equal (ConvertFrom-CiscoVpnEventMessage -Message "VPN state: Disconnecting`r`nNetwork state: Network Accessible") 'Disconnected'
        Assert-Equal (ConvertFrom-CiscoVpnEventMessage -Message '') 'Unknown'
        Assert-Equal (ConvertFrom-CiscoVpnEventMessage -Message 'Unrelated event text') 'Unknown'
    }

    It 'parses WLAN-AutoConfig 8000/8003 events from both locale-independent XML and plain text' {
        $xml = @'
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <EventData>
    <Data Name="ConnectionMode">Manual connection with a profile</Data>
    <Data Name="ProfileName">HomeWiFi</Data>
    <Data Name="Reason">The network is disconnected by the user.</Data>
  </EventData>
</Event>
'@
        $pXml = ConvertFrom-WlanAutoConfigEvent -EventXml $xml
        Assert-Equal $pXml.ProfileName 'HomeWiFi'
        Assert-Equal $pXml.ConnectionMode 'Manual'
        Assert-Match $pXml.Reason 'disconnected by the user'

        $rawText = "Connection Mode: Automatic connection with a profile`r`nProfile Name: OfficeGuest`r`nReason: The network is disconnected by the user."
        $pTxt = ConvertFrom-WlanAutoConfigEvent -Message $rawText
        Assert-Equal $pTxt.ProfileName 'OfficeGuest'
        Assert-Equal $pTxt.ConnectionMode 'Automatic'
    }

    It 'resolves all Windows ProxyServer formats and safely classifies Loopback, PacOnly, GpoLocked, and Unconfigured' {
        $r1 = Resolve-SystemProxyEndpoint -ProxyServer 'proxy.corp.example:8080'
        Assert-Equal $r1.Mode 'Manual'
        Assert-Equal $r1.Host 'proxy.corp.example'
        Assert-Equal $r1.Port 8080
        Assert-Equal $r1.IsShortName $false

        $r2 = Resolve-SystemProxyEndpoint -ProxyServer 'http://proxy:8080'
        Assert-Equal $r2.Mode 'Manual'
        Assert-Equal $r2.Host 'proxy'
        Assert-Equal $r2.Port 8080
        Assert-Equal $r2.IsShortName $true

        $r3 = Resolve-SystemProxyEndpoint -ProxyServer 'http=p1.corp.example:8080;https=p2.corp.example:8443;socks=s.corp.example:1080'
        Assert-Equal $r3.Mode 'Manual'
        Assert-Equal $r3.Host 'p2.corp.example'
        Assert-Equal $r3.Port 8443

        Assert-Equal (Resolve-SystemProxyEndpoint -ProxyServer '127.0.0.1:9000').Mode 'Loopback'
        Assert-Equal (Resolve-SystemProxyEndpoint -ProxyServer '[::1]:8080').Mode 'Loopback'
        Assert-Equal (Resolve-SystemProxyEndpoint -ProxyServer '' -AutoConfigUrl 'http://pac.corp.example/proxy.pac').Mode 'PacOnly'
        Assert-Equal (Resolve-SystemProxyEndpoint -ProxyServer '' -AutoConfigUrl '').Mode 'Unconfigured'
        Assert-Equal (Resolve-SystemProxyEndpoint -ProxyServer 'proxy.corp.example:8080' -GpoLocked $true).Mode 'GpoLocked'
    }

    It 'auto-detects Cisco Secure Client 5.x over AnyConnect 4.x and degrades gracefully when absent' {
        Assert-Equal (Get-CiscoEventLogName -AvailableLogs @('Application', 'Cisco AnyConnect Secure Mobility Client', 'Cisco Secure Client - AnyConnect VPN')) 'Cisco Secure Client - AnyConnect VPN'
        Assert-Equal (Get-CiscoEventLogName -AvailableLogs @('Application', 'Cisco AnyConnect Secure Mobility Client')) 'Cisco AnyConnect Secure Mobility Client'
        Assert-NullOrEmpty (Get-CiscoEventLogName -AvailableLogs @('Application', 'System'))
    }

    It 'parses netsh wlan show interfaces output for both Wi-Fi and WiFi interface names' {
        $connectedText = @"
There is 1 interface on the system:

    Name                   : Wi-Fi
    Description            : Wireless Network Adapter
    State                  : connected
    SSID                   : HomeWiFi
    Profile                : HomeWiFi
"@
        $disconnectedText = "    Name                   : WiFi`r`n    State                  : disconnected"

        $active = ConvertFrom-NetshWlanOutput -Text $connectedText
        Assert-Equal $active.Interface 'Wi-Fi'
        Assert-Equal $active.Profile 'HomeWiFi'
        Assert-NullOrEmpty (ConvertFrom-NetshWlanOutput -Text $disconnectedText)
    }
}

Describe 'Seam 2: Proxy Guard State Machine' {
    It 'turns proxy OFF immediately on Connecting or Reconnecting without modifying bypass list' {
        $fake = New-FakeBoundary -InitialProxyEnabled $true
        $guard = New-ProxyGuard -ProxyAdapter $fake.ProxyAdapter -ReachabilityProbe $fake.Probe -Clock $fake.Clock

        Invoke-ProxyGuardEvent -Guard $guard -EventType 'VpnStateChanged' -VpnState 'Reconnecting'
        Assert-Equal (& $fake.ProxyAdapter.GetEnabled) $false
        Assert-Equal (& $fake.ProxyAdapter.GetBypassList) '*.corp.example;vpn.corp.example;<local>'

        & $fake.ProxyAdapter.SetEnabled $true
        Invoke-ProxyGuardEvent -Guard $guard -EventType 'VpnStateChanged' -VpnState 'Connecting'
        Assert-Equal (& $fake.ProxyAdapter.GetEnabled) $false
    }

    It 'waits for proxy reachability on Connected and then enables proxy' {
        $fake = New-FakeBoundary -InitialProxyEnabled $false -ReachableSequence @($false, $false, $true)
        $guard = New-ProxyGuard -ProxyAdapter $fake.ProxyAdapter -ReachabilityProbe $fake.Probe -Clock $fake.Clock -ConnectRetryAttempts 5 -ConnectRetryDelayMs 500

        Invoke-ProxyGuardEvent -Guard $guard -EventType 'VpnStateChanged' -VpnState 'Connected'
        Assert-Equal (& $fake.ProxyAdapter.GetEnabled) $true
        Assert-Equal $fake.State.ProbeCalls 3
    }

    It 'forces an OFF then ON cycle on Connected even if proxy was already ON (micro-blip recovery)' {
        $fake = New-FakeBoundary -InitialProxyEnabled $true -ReachableSequence @($true)
        $guard = New-ProxyGuard -ProxyAdapter $fake.ProxyAdapter -ReachabilityProbe $fake.Probe -Clock $fake.Clock

        Invoke-ProxyGuardEvent -Guard $guard -EventType 'VpnStateChanged' -VpnState 'Connected'
        Assert-Equal (& $fake.ProxyAdapter.GetEnabled) $true
        Assert-Equal ($fake.State.Transitions -join ',') 'False,True'
    }

    It 'keeps proxy OFF if proxy never becomes reachable after Connected retries' {
        $fake = New-FakeBoundary -InitialProxyEnabled $false -ReachableSequence @($false)
        $guard = New-ProxyGuard -ProxyAdapter $fake.ProxyAdapter -ReachabilityProbe $fake.Probe -Clock $fake.Clock -ConnectRetryAttempts 3 -ConnectRetryDelayMs 200

        Invoke-ProxyGuardEvent -Guard $guard -EventType 'VpnStateChanged' -VpnState 'Connected'
        Assert-Equal (& $fake.ProxyAdapter.GetEnabled) $false
        Assert-Equal $fake.State.ProbeCalls 3
    }

    It 'handles remote disconnect (OFF) vs corporate office LAN without VPN (ON)' {
        $fakeRemote = New-FakeBoundary -InitialProxyEnabled $true -ReachableSequence @($false)
        $guardRemote = New-ProxyGuard -ProxyAdapter $fakeRemote.ProxyAdapter -ReachabilityProbe $fakeRemote.Probe -Clock $fakeRemote.Clock
        Invoke-ProxyGuardEvent -Guard $guardRemote -EventType 'VpnStateChanged' -VpnState 'Disconnected'
        Assert-Equal (& $fakeRemote.ProxyAdapter.GetEnabled) $false

        $fakeOffice = New-FakeBoundary -InitialProxyEnabled $false -ReachableSequence @($true)
        $guardOffice = New-ProxyGuard -ProxyAdapter $fakeOffice.ProxyAdapter -ReachabilityProbe $fakeOffice.Probe -Clock $fakeOffice.Clock
        Invoke-ProxyGuardEvent -Guard $guardOffice -EventType 'NetworkChanged'
        Assert-Equal (& $fakeOffice.ProxyAdapter.GetEnabled) $true
    }

    It 'never turns proxy ON during NetworkChanged while mid-Connecting/Reconnecting, and never turns OFF while VPN Connected' {
        $fake1 = New-FakeBoundary -InitialProxyEnabled $true -ReachableSequence @($true)
        $guard1 = New-ProxyGuard -ProxyAdapter $fake1.ProxyAdapter -ReachabilityProbe $fake1.Probe -Clock $fake1.Clock
        Invoke-ProxyGuardEvent -Guard $guard1 -EventType 'VpnStateChanged' -VpnState 'Reconnecting'
        Invoke-ProxyGuardEvent -Guard $guard1 -EventType 'NetworkChanged'
        Assert-Equal (& $fake1.ProxyAdapter.GetEnabled) $false

        $fake2 = New-FakeBoundary -InitialProxyEnabled $true -ReachableSequence @($false)
        $guard2 = New-ProxyGuard -ProxyAdapter $fake2.ProxyAdapter -ReachabilityProbe $fake2.Probe -Clock $fake2.Clock
        $guard2.LastVpnState = 'Connected'
        Invoke-ProxyGuardEvent -Guard $guard2 -EventType 'NetworkChanged'
        Assert-Equal (& $fake2.ProxyAdapter.GetEnabled) $true
    }

    It 'self-heals guard-caused Proxy OFF without fighting user manual proxy OFF' {
        $fakeHeal = New-FakeBoundary -InitialProxyEnabled $false -ReachableSequence @($false, $false, $true)
        $guardHeal = New-ProxyGuard -ProxyAdapter $fakeHeal.ProxyAdapter -ReachabilityProbe $fakeHeal.Probe -Clock $fakeHeal.Clock -ConnectRetryAttempts 2 -ConnectRetryDelayMs 10
        Invoke-ProxyGuardEvent -Guard $guardHeal -EventType 'VpnStateChanged' -VpnState 'Connected'
        Assert-Equal (& $fakeHeal.ProxyAdapter.GetEnabled) $false
        Invoke-ProxyGuardHealthCheck -Guard $guardHeal
        Assert-Equal (& $fakeHeal.ProxyAdapter.GetEnabled) $true

        $fakeUser = New-FakeBoundary -InitialProxyEnabled $true -ReachableSequence @($true)
        $guardUser = New-ProxyGuard -ProxyAdapter $fakeUser.ProxyAdapter -ReachabilityProbe $fakeUser.Probe -Clock $fakeUser.Clock
        $guardUser.LastVpnState = 'Connected'
        & $fakeUser.ProxyAdapter.SetEnabled $false
        Invoke-ProxyGuardExternalProxyChange -Guard $guardUser -IsProxyEnabled $false
        Assert-Equal $guardUser.ManualOverride 'UserOff'
        Invoke-ProxyGuardHealthCheck -Guard $guardUser
        Assert-Equal (& $fakeUser.ProxyAdapter.GetEnabled) $false

        Resume-ProxyGuardAuto -Guard $guardUser
        Assert-Equal $guardUser.ManualOverride 'None'
        Assert-Equal (& $fakeUser.ProxyAdapter.GetEnabled) $true
    }

    It 'skips duplicate queued Connected OFF->ON cycle when no discontinuity occurred, but cycles on genuine micro-drops' {
        $fake = New-FakeBoundary -InitialProxyEnabled $false -ReachableSequence @($true)
        $guard = New-ProxyGuard -ProxyAdapter $fake.ProxyAdapter -ReachabilityProbe $fake.Probe -Clock $fake.Clock

        Invoke-ProxyGuardEvent -Guard $guard -EventType 'VpnStateChanged' -VpnState 'Connected'
        Assert-Equal $fake.State.Transitions.Count 1
        Invoke-ProxyGuardEvent -Guard $guard -EventType 'VpnStateChanged' -VpnState 'Connected'
        Assert-Equal $fake.State.Transitions.Count 1

        Invoke-ProxyGuardEvent -Guard $guard -EventType 'VpnStateChanged' -VpnState 'Reconnecting'
        Invoke-ProxyGuardEvent -Guard $guard -EventType 'VpnStateChanged' -VpnState 'Connected'
        Assert-Equal ($fake.State.Transitions -join ',') 'True,False,True'
    }

    It 'avoids redundant OFF writes during repeated Reconnecting storms and ignores events while Paused' {
        $fake = New-FakeBoundary -InitialProxyEnabled $true -ReachableSequence @($false)
        $guard = New-ProxyGuard -ProxyAdapter $fake.ProxyAdapter -ReachabilityProbe $fake.Probe -Clock $fake.Clock
        Invoke-ProxyGuardEvent -Guard $guard -EventType 'VpnStateChanged' -VpnState 'Reconnecting'
        Invoke-ProxyGuardEvent -Guard $guard -EventType 'VpnStateChanged' -VpnState 'Reconnecting'
        Assert-Equal $fake.State.Transitions.Count 1

        Set-ProxyGuardPaused -Guard $guard -Paused $true
        & $fake.ProxyAdapter.SetEnabled $true
        Invoke-ProxyGuardEvent -Guard $guard -EventType 'VpnStateChanged' -VpnState 'Reconnecting'
        Assert-Equal (& $fake.ProxyAdapter.GetEnabled) $true
    }

    It 'executes strict recovery order (Proxy OFF -> Wi-Fi bounce -> hold OFF -> Proxy ON after Connected) and tracks interface dynamically' {
        $fake = New-FakeBoundary -InitialProxyEnabled $true -ReachableSequence @($true) -WifiInterface 'Wi-Fi' -WifiProfile 'HomeWiFi'
        $guard = New-ProxyGuard -ProxyAdapter $fake.ProxyAdapter -ReachabilityProbe $fake.Probe -Clock $fake.Clock -WlanAdapter $fake.WlanAdapter
        $guard.LastVpnState = 'Connected'

        Invoke-ProxyGuardRecovery -Guard $guard -Reason 'DeadTunnel'
        Assert-Equal (& $fake.ProxyAdapter.GetEnabled) $false
        Assert-Equal $guard.BounceTargetInterface 'Wi-Fi'
        Assert-Equal $guard.BounceTargetProfile 'HomeWiFi'
        Assert-Equal ($fake.State.ActionLog -join ' -> ') 'Proxy:False -> WifiDisconnect:Wi-Fi -> WifiConnect:Wi-Fi:HomeWiFi'

        Invoke-ProxyGuardEvent -Guard $guard -EventType 'NetworkChanged'
        Assert-Equal (& $fake.ProxyAdapter.GetEnabled) $false

        Invoke-ProxyGuardEvent -Guard $guard -EventType 'VpnStateChanged' -VpnState 'Reconnecting'
        Invoke-ProxyGuardEvent -Guard $guard -EventType 'VpnStateChanged' -VpnState 'Connected'
        Assert-Equal (& $fake.ProxyAdapter.GetEnabled) $true
    }

    It 'enforces exponential backoff anti-spam, pre-bounce gates (locked/WLAN yield), and Waiting state timeout' {
        $fake = New-FakeBoundary -InitialProxyEnabled $true -ReachableSequence @($false, $false, $false, $false, $false, $false, $true)
        $guard = New-ProxyGuard -ProxyAdapter $fake.ProxyAdapter -ReachabilityProbe $fake.Probe -Clock $fake.Clock -WlanAdapter $fake.WlanAdapter -DeadCheckThreshold 2
        $guard.LastVpnState = 'Connected'

        Invoke-ProxyGuardHealthCheck -Guard $guard
        Assert-Equal $fake.State.WifiBounces 0
        Invoke-ProxyGuardHealthCheck -Guard $guard
        Assert-Equal $fake.State.WifiBounces 1

        $fake.State.NowMs += 5000
        Invoke-ProxyGuardHealthCheck -Guard $guard
        Invoke-ProxyGuardHealthCheck -Guard $guard
        Assert-Equal $fake.State.WifiBounces 1

        # Screen lock gate blocks bounce
        $fake.State.NowMs += 25000
        $guard.ScreenLocked = $true
        Invoke-ProxyGuardHealthCheck -Guard $guard
        Invoke-ProxyGuardHealthCheck -Guard $guard
        Assert-Equal $fake.State.WifiBounces 1

        # Unlock + user manual Wi-Fi switch yields immediately
        $guard.ScreenLocked = $false
        Invoke-ProxyGuardWlanEvent -Guard $guard -EventId 8000 -ProfileName 'GuestWiFi' -ConnectionMode 'Manual'
        Invoke-ProxyGuardHealthCheck -Guard $guard
        Invoke-ProxyGuardHealthCheck -Guard $guard
        Assert-Equal $fake.State.WifiBounces 1

        # Waiting timeout transitions UI cleanly
        $guard.RecoveryPending = $true
        $guard.RecoveryStartedMs = $fake.State.NowMs - 26000
        Assert-Equal (Get-ProxyGuardUiState -Guard $guard).Key 'waiting'
    }
}

Describe 'Seam 3: Hermetic OS Boundary Contracts (Isolated Registry + Local Loopback TCP Listener)' {
    It 'toggles ProxyEnable, DefaultConnectionSettings, and SavedLegacySettings in lockstep in a disposable test registry key' {
        $testReg = 'HKCU:\Software\CiscoProxyGuard_Test'
        $testConn = "$testReg\Connections"
        $sampleBypass = '*.corp.example;vpn.corp.example;192.168.*;<local>'
        $sampleServer = 'http://proxy.corp.example:8080'
        [byte[]]$sampleBlob = @(0x46,0x00,0x00,0x00, 0x01,0x00,0x00,0x00, 0x09,0x00,0x00,0x00, 0x00,0x00,0x00,0x00)

        try {
            New-Item -Path $testConn -Force | Out-Null
            Set-ItemProperty -Path $testReg -Name 'ProxyEnable' -Value 0 -Type DWord
            Set-ItemProperty -Path $testReg -Name 'ProxyServer' -Value $sampleServer -Type String
            Set-ItemProperty -Path $testReg -Name 'ProxyOverride' -Value $sampleBypass -Type String
            Set-ItemProperty -Path $testConn -Name 'DefaultConnectionSettings' -Value $sampleBlob -Type Binary
            Set-ItemProperty -Path $testConn -Name 'SavedLegacySettings' -Value $sampleBlob -Type Binary

            $adapter = New-WinInetProxyAdapter -RegistryPath $testReg -NotifySystem $false
            Assert-Equal (& $adapter.GetEnabled) $false

            [void](& $adapter.SetEnabled $true)
            Assert-Equal (& $adapter.GetEnabled) $true
            Assert-Equal (Get-ItemProperty -Path $testReg).ProxyOverride $sampleBypass
            Assert-Equal (Get-ItemProperty -Path $testReg).ProxyServer $sampleServer
            $blobOn = (Get-ItemProperty -Path $testConn).DefaultConnectionSettings
            $savedOn = (Get-ItemProperty -Path $testConn).SavedLegacySettings
            Assert-Equal ($blobOn[8] -band 0x02) 2
            Assert-Equal ($blobOn[8] -band 0x08) 8
            Assert-Equal ($savedOn[8] -band 0x02) 2
            Assert-Equal ([BitConverter]::ToUInt32($savedOn, 4)) ([BitConverter]::ToUInt32($blobOn, 4))

            [void](& $adapter.SetEnabled $false)
            Assert-Equal (& $adapter.GetEnabled) $false
            Assert-Equal (Get-ItemProperty -Path $testReg).ProxyOverride $sampleBypass
            $blobOff = (Get-ItemProperty -Path $testConn).DefaultConnectionSettings
            $savedOff = (Get-ItemProperty -Path $testConn).SavedLegacySettings
            Assert-Equal ($blobOff[8] -band 0x02) 0
            Assert-Equal ($savedOff[8] -band 0x02) 0
            Assert-Equal ([BitConverter]::ToUInt32($savedOff, 4)) ([BitConverter]::ToUInt32($blobOff, 4))
        } finally {
            if (Test-Path $testReg) {
                Remove-Item -Path $testReg -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
    }

    It 'probes TCP reachability accurately against a local ephemeral listener vs closed port (100% offline)' {
        $listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
        try {
            $listener.Start()
            $openPort = ([System.Net.IPEndPoint]$listener.LocalEndpoint).Port
            $openProbe = New-TcpReachabilityProbe -HostName '127.0.0.1' -Port $openPort -TimeoutMs 1000
            $deadProbe = New-TcpReachabilityProbe -HostName '127.0.0.1' -Port 1 -TimeoutMs 300

            Assert-Equal (& $openProbe.TestProxyReachable) $true
            Assert-Equal (& $deadProbe.TestProxyReachable) $false
        } finally {
            try { $listener.Stop() } catch {}
        }
    }
}
