function ConvertFrom-CiscoVpnEventMessage {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [AllowEmptyString()]
        [string]$Message
    )

    if ([string]::IsNullOrWhiteSpace($Message)) {
        return 'Unknown'
    }

    if ($Message -match '(?im)^\s*VPN state:\s*Reconnecting\b') {
        return 'Reconnecting'
    }
    if ($Message -match '(?im)^\s*VPN state:\s*Connecting\b') {
        return 'Connecting'
    }
    if ($Message -match '(?im)^\s*VPN state:\s*Connected\b') {
        return 'Connected'
    }
    if ($Message -match '(?im)^\s*VPN state:\s*Disconnect(?:ed|ing)\b') {
        return 'Disconnected'
    }

    return 'Unknown'
}

function New-ProxyGuard {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $ProxyAdapter,
        [Parameter(Mandatory = $true)]
        $ReachabilityProbe,
        [Parameter(Mandatory = $false)]
        $Clock = $null,
        [Parameter(Mandatory = $false)]
        $WlanAdapter = $null,
        [int]$ConnectRetryAttempts = 10,
        [int]$ConnectRetryDelayMs = 1000,
        [int]$CycleOffDurationMs = 250,
        [int]$WifiDisconnectHoldMs = 2500,
        [int]$DeadCheckThreshold = 2,
        [int[]]$BackoffStepsMs = @(20000, 45000, 90000),
        [int]$WaitingTimeoutMs = 25000
    )

    if ($null -eq $Clock) {
        $Clock = [pscustomobject]@{
            SleepMs  = { param([int]$ms) Start-Sleep -Milliseconds $ms }
            GetNowMs = { [int64][DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() }
        }
    } elseif ($null -eq $Clock.PSObject.Properties['GetNowMs']) {
        $Clock | Add-Member -NotePropertyName 'GetNowMs' -NotePropertyValue ({ [int64][DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() })
    }

    return [pscustomobject]@{
        ProxyAdapter            = $ProxyAdapter
        ReachabilityProbe       = $ReachabilityProbe
        Clock                   = $Clock
        WlanAdapter             = $WlanAdapter
        ConnectRetryAttempts    = $ConnectRetryAttempts
        ConnectRetryDelayMs     = $ConnectRetryDelayMs
        CycleOffDurationMs      = $CycleOffDurationMs
        WifiDisconnectHoldMs    = $WifiDisconnectHoldMs
        DeadCheckThreshold      = $DeadCheckThreshold
        BackoffStepsMs          = $BackoffStepsMs
        WaitingTimeoutMs        = $WaitingTimeoutMs
        Paused                  = $false
        ManualOverride          = 'None'
        LastActor               = 'Init'
        SawDiscontinuity        = $true
        LastVpnState            = 'Unknown'
        LastAction              = 'Initialized'
        RecoveryPending         = $false
        RecoveryStartedMs       = [int64]0
        RecoveryStep            = 0
        TunnelHealthy           = $true
        ConsecutiveDeadChecks   = 0
        RecoveryAttempts        = 0
        NextRecoveryAllowedMs   = [int64]0
        ScreenLocked            = $false
        DisplayOff              = $false
        EthernetActive          = $false
        BounceTargetInterface   = $null
        BounceTargetProfile     = $null
        BounceWindowUntilMs     = [int64]0
        WlanLatchCleared        = $true
        UserWlanCooldownUntilMs = [int64]0
    }
}

function Invoke-ProxyGuardExternalProxyChange {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $Guard,
        [Parameter(Mandatory = $true)]
        [bool]$IsProxyEnabled
    )

    $Guard.LastActor = 'User'
    $Guard.ManualOverride = if ($IsProxyEnabled) { 'UserOn' } else { 'UserOff' }
    $Guard.LastAction = if ($IsProxyEnabled) { 'You set Proxy On' } else { 'You set Proxy Off' }
    return $Guard.ManualOverride
}

function Resume-ProxyGuardAuto {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $Guard
    )

    $Guard.Paused = $false
    $Guard.ManualOverride = 'None'
    $Guard.LastActor = 'Guard'
    return Sync-ProxyGuardState -Guard $Guard -Reason 'ResumeAuto'
}

function Invoke-ProxyGuardWlanEvent {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $Guard,
        [Parameter(Mandatory = $true)]
        [int]$EventId,
        [string]$ProfileName = '',
        [string]$ConnectionMode = ''
    )

    $now = & $Guard.Clock.GetNowMs
    $inBounceWindow = ($null -ne $Guard.BounceTargetProfile) -and ($now -le $Guard.BounceWindowUntilMs)
    $isBounceProfile = $inBounceWindow -and ($ProfileName -ieq $Guard.BounceTargetProfile)

    if ($isBounceProfile -and $EventId -eq 8000) {
        $Guard.WlanLatchCleared = $true
        return 'BounceLatchCleared'
    }

    if ($isBounceProfile -and $EventId -eq 8003) {
        return 'BounceDisconnectAck'
    }

    # Any non-owned 8000/8001/8003 means the user switched or disconnected Wi-Fi -> yield immediately
    if ($EventId -in @(8000, 8001, 8003)) {
        $Guard.BounceTargetInterface = $null
        $Guard.BounceTargetProfile = $null
        $Guard.BounceWindowUntilMs = [int64]0
        $Guard.WlanLatchCleared = $true
        $Guard.UserWlanCooldownUntilMs = $now + 30000
        if ($EventId -in @(8000, 8001)) {
            $Guard.ManualOverride = 'None'
        }
        return "UserWlanYield (ID=$EventId Profile=$ProfileName)"
    }

    return 'WlanIgnored'
}

function Get-ProxyGuardUiState {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $Guard
    )

    $dot = [char]0x00B7
    $isOn = & $Guard.ProxyAdapter.GetEnabled
    $now = & $Guard.Clock.GetNowMs

    if ($Guard.Paused) {
        return [pscustomobject]@{
            Key = 'paused'; Title = 'Paused'; Subtitle = 'Not watching Cisco'
            PrimaryLabel = 'Resume'; AutoOn = $false; AutoLabel = 'Auto-proxy'; ShowSteps = $false; ActiveStep = 0
        }
    }

    if ($Guard.ManualOverride -ne 'None') {
        $title = if ($Guard.ManualOverride -eq 'UserOff') { 'Proxy Off' } else { 'Proxy On' }
        return [pscustomobject]@{
            Key = 'manual'; Title = $title; Subtitle = "Set by you $dot Paused"
            PrimaryLabel = 'Resume'; AutoOn = $false; AutoLabel = 'Auto-proxy'; ShowSteps = $false; ActiveStep = 0
        }
    }

    if ($Guard.RecoveryPending -or $Guard.LastVpnState -eq 'Reconnecting' -or $Guard.LastVpnState -eq 'Connecting') {
        $elapsed = if ($Guard.RecoveryStartedMs -gt 0) { $now - $Guard.RecoveryStartedMs } else { 0 }
        if ($Guard.RecoveryStartedMs -gt 0 -and $elapsed -ge $Guard.WaitingTimeoutMs) {
            return [pscustomobject]@{
                Key = 'waiting'; Title = 'Proxy Off'; Subtitle = 'Waiting for Cisco sign-in'
                PrimaryLabel = 'Reset Wi-Fi'; AutoOn = $true; AutoLabel = 'Auto-proxy'; ShowSteps = $false; ActiveStep = 0
            }
        }
        $step = if ($Guard.RecoveryStep -gt 0) { $Guard.RecoveryStep } else { 3 }
        $sub = switch ($step) {
            1 { 'Turning proxy off...' }
            2 { 'Resetting Wi-Fi...' }
            default { 'Cisco reconnecting...' }
        }
        return [pscustomobject]@{
            Key = 'reconnecting'; Title = 'Proxy Off'; Subtitle = $sub
            PrimaryLabel = 'Working...'; AutoOn = $true; AutoLabel = 'Auto-proxy'; ShowSteps = $true; ActiveStep = $step
        }
    }

    if ($Guard.LastVpnState -eq 'Connected' -and (-not $Guard.TunnelHealthy)) {
        return [pscustomobject]@{
            Key = 'stuck'; Title = 'Cisco Stuck'; Subtitle = 'Reset Wi-Fi to unstick'
            PrimaryLabel = 'Reset Wi-Fi'; AutoOn = $true; AutoLabel = 'Auto-proxy'; ShowSteps = $false; ActiveStep = 0
        }
    }

    if ($Guard.LastVpnState -eq 'Connected' -and $isOn) {
        return [pscustomobject]@{
            Key = 'protected'; Title = 'Proxy On'; Subtitle = 'Cisco connected'
            PrimaryLabel = 'Check'; AutoOn = $true; AutoLabel = 'Auto-proxy'; ShowSteps = $false; ActiveStep = 0
        }
    }

    if ($Guard.LastVpnState -eq 'Disconnected' -and $isOn) {
        return [pscustomobject]@{
            Key = 'protected'; Title = 'Proxy On'; Subtitle = 'Office network'
            PrimaryLabel = 'Check'; AutoOn = $true; AutoLabel = 'Auto-proxy'; ShowSteps = $false; ActiveStep = 0
        }
    }

    return [pscustomobject]@{
        Key = 'direct'; Title = 'Proxy Off'; Subtitle = 'Cisco disconnected'
        PrimaryLabel = 'Check'; AutoOn = $true; AutoLabel = 'Auto-proxy'; ShowSteps = $false; ActiveStep = 0
    }
}

function Invoke-ProxyGuardRecovery {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $Guard,
        [string]$Reason = 'Recovery',
        [switch]$Force,
        [scriptblock]$IsCiscoReconnecting = $null
    )

    $now = & $Guard.Clock.GetNowMs
    $Guard.RecoveryStep = 1
    $Guard.LastActor = 'Guard'
    $Guard.ManualOverride = 'None'
    $Guard.SawDiscontinuity = $true

    # Step 1: ALWAYS ensure Proxy is OFF before touching Wi-Fi
    if (& $Guard.ProxyAdapter.GetEnabled) {
        [void](& $Guard.ProxyAdapter.SetEnabled $false)
    }

    $Guard.RecoveryPending = $true
    $Guard.RecoveryStartedMs = $now
    $Guard.ConsecutiveDeadChecks = 0
    $Guard.TunnelHealthy = $false

    $stepIdx = [Math]::Min($Guard.RecoveryAttempts, $Guard.BackoffStepsMs.Length - 1)
    $cooldownMs = [int64]$Guard.BackoffStepsMs[$stepIdx]
    $Guard.RecoveryAttempts++
    $Guard.NextRecoveryAllowedMs = $now + $cooldownMs

    if ($null -eq $Guard.WlanAdapter) {
        $Guard.RecoveryStep = 3
        $Guard.LastAction = "Proxy OFF ($Reason - no Wi-Fi adapter)"
        return $Guard.LastAction
    }

    $wifi = & $Guard.WlanAdapter.GetActiveWifi
    if ($null -eq $wifi -or [string]::IsNullOrEmpty($wifi.Profile)) {
        $Guard.RecoveryStep = 3
        $Guard.LastAction = "Proxy OFF ($Reason - no active Wi-Fi profile)"
        return $Guard.LastAction
    }

    # Step 2: Bounce ONLY the currently active Wi-Fi while Proxy is strictly OFF
    $Guard.RecoveryStep = 2
    $Guard.BounceTargetInterface = $wifi.Interface
    $Guard.BounceTargetProfile = $wifi.Profile
    $Guard.BounceWindowUntilMs = $now + 8000
    $Guard.WlanLatchCleared = $false

    [void](& $Guard.WlanAdapter.Disconnect $wifi.Interface)

    if ($null -ne $IsCiscoReconnecting) {
        $waited = 0
        $stepMs = 200
        while ($waited -lt $Guard.WifiDisconnectHoldMs) {
            & $Guard.Clock.SleepMs $stepMs
            $waited += $stepMs
            if ($waited -ge 600 -and (& $IsCiscoReconnecting)) { break }
        }
    } else {
        & $Guard.Clock.SleepMs $Guard.WifiDisconnectHoldMs
    }

    [void](& $Guard.WlanAdapter.Connect $wifi.Interface $wifi.Profile)
    $Guard.RecoveryStep = 3

    $Guard.LastAction = "Recovering ($Reason - bounced Wi-Fi '$($wifi.Profile)', waiting for Cisco Connected)"
    return $Guard.LastAction
}

function Invoke-ProxyGuardHealthCheck {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $Guard,
        [int]$ThresholdOverride = 0
    )

    if ($Guard.Paused) {
        return 'Ignored (Paused)'
    }

    if ($Guard.LastVpnState -ne 'Connected') {
        $Guard.ConsecutiveDeadChecks = 0
        return "Skipped (VPN=$($Guard.LastVpnState))"
    }

    if (& $Guard.ReachabilityProbe.TestProxyReachable) {
        $Guard.ConsecutiveDeadChecks = 0
        $Guard.RecoveryAttempts = 0
        $Guard.NextRecoveryAllowedMs = [int64]0
        $Guard.RecoveryPending = $false
        $Guard.RecoveryStartedMs = [int64]0
        $Guard.RecoveryStep = 0
        $Guard.TunnelHealthy = $true

        # Self-heal ONLY if Guard left Proxy OFF (never fight user manual override!)
        if ((-not (& $Guard.ProxyAdapter.GetEnabled)) -and ($Guard.ManualOverride -eq 'None') -and ($Guard.LastActor -eq 'Guard')) {
            [void](& $Guard.ProxyAdapter.SetEnabled $true)
            $Guard.LastActor = 'Guard'
            $Guard.LastAction = 'Proxy ON (Self-healed)'
            return 'SelfHealed'
        }
        return 'Healthy'
    }

    $Guard.ConsecutiveDeadChecks++
    $Guard.TunnelHealthy = $false

    $threshold = if ($ThresholdOverride -gt 0) { $ThresholdOverride } else { $Guard.DeadCheckThreshold }
    if ($Guard.ConsecutiveDeadChecks -lt $threshold) {
        return "DeadCheck $($Guard.ConsecutiveDeadChecks)/$threshold"
    }

    if ($Guard.ScreenLocked -or $Guard.DisplayOff -or $Guard.EthernetActive) {
        $reason = if ($Guard.ScreenLocked) { 'locked' } elseif ($Guard.DisplayOff) { 'display-off' } else { 'ethernet' }
        $Guard.LastAction = "Tunnel Dead (gated: $reason)"
        return "DeadTunnel (gated: $reason)"
    }

    $now = & $Guard.Clock.GetNowMs
    if ($now -lt $Guard.UserWlanCooldownUntilMs) {
        $Guard.LastAction = 'Tunnel Dead (user Wi-Fi cooldown)'
        return 'DeadTunnel (user Wi-Fi cooldown)'
    }

    if ($now -lt $Guard.NextRecoveryAllowedMs) {
        $remSec = [Math]::Ceiling(($Guard.NextRecoveryAllowedMs - $now) / 1000.0)
        $Guard.LastAction = "Tunnel Dead (cooldown ${remSec}s)"
        return "DeadTunnel (cooldown ${remSec}s)"
    }

    return Invoke-ProxyGuardRecovery -Guard $Guard -Reason 'AutoDeadTunnel'
}

function Set-ProxyGuardPaused {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $Guard,
        [Parameter(Mandatory = $true)]
        [bool]$Paused
    )

    $Guard.Paused = $Paused
    $Guard.LastAction = if ($Paused) { 'Paused' } else { 'Resumed' }
    return $Guard.LastAction
}

function Sync-ProxyGuardState {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $Guard,
        [switch]$ForceCycleOnEnable,
        [string]$Reason = 'Sync'
    )

    $Guard.LastActor = 'Guard'
    if (& $Guard.ReachabilityProbe.TestProxyReachable) {
        if ($ForceCycleOnEnable -and (& $Guard.ProxyAdapter.GetEnabled)) {
            [void](& $Guard.ProxyAdapter.SetEnabled $false)
            & $Guard.Clock.SleepMs $Guard.CycleOffDurationMs
        }
        if (-not (& $Guard.ProxyAdapter.GetEnabled)) {
            [void](& $Guard.ProxyAdapter.SetEnabled $true)
        }
        $Guard.TunnelHealthy = $true
        $Guard.LastAction = "Proxy ON ($Reason - proxy reachable)"
    } else {
        if (& $Guard.ProxyAdapter.GetEnabled) {
            [void](& $Guard.ProxyAdapter.SetEnabled $false)
        }
        $Guard.LastAction = "Proxy OFF ($Reason - proxy unreachable)"
    }

    return $Guard.LastAction
}

function Invoke-ProxyGuardEvent {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $Guard,
        [Parameter(Mandatory = $true)]
        [ValidateSet('VpnStateChanged', 'NetworkChanged', 'SystemResumed')]
        [string]$EventType,
        [Parameter(Mandatory = $false)]
        [string]$VpnState = 'Unknown'
    )

    if ($Guard.Paused) {
        return 'Ignored (Paused)'
    }

    $now = & $Guard.Clock.GetNowMs

    if ($EventType -eq 'VpnStateChanged') {
        if ($VpnState -eq 'Connecting' -or $VpnState -eq 'Reconnecting') {
            $Guard.LastVpnState = $VpnState
            $Guard.SawDiscontinuity = $true
            $Guard.ManualOverride = 'None'
            $Guard.LastActor = 'Guard'
            if ($Guard.RecoveryStartedMs -eq 0) { $Guard.RecoveryStartedMs = $now }
            if ($Guard.RecoveryStep -eq 0) { $Guard.RecoveryStep = 3 }
            if (& $Guard.ProxyAdapter.GetEnabled) {
                [void](& $Guard.ProxyAdapter.SetEnabled $false)
                $Guard.LastAction = "Proxy OFF ($VpnState)"
            } else {
                $Guard.LastAction = "Already OFF ($VpnState)"
            }
            return $Guard.LastAction
        }

        if ($VpnState -eq 'Connected') {
            $Guard.LastVpnState = 'Connected'

            # Skip redundant OFF->ON double-blink on duplicate queued Connected events with no discontinuity
            if ((& $Guard.ProxyAdapter.GetEnabled) -and (-not $Guard.SawDiscontinuity) -and (-not $Guard.RecoveryPending) -and ($Guard.ManualOverride -eq 'None')) {
                $Guard.LastAction = 'Already ON (Duplicate Connected ignored)'
                return $Guard.LastAction
            }

            $Guard.ManualOverride = 'None'
            $Guard.LastActor = 'Guard'
            if (& $Guard.ProxyAdapter.GetEnabled) {
                [void](& $Guard.ProxyAdapter.SetEnabled $false)
                & $Guard.Clock.SleepMs $Guard.CycleOffDurationMs
            }

            $reachable = $false
            $attemptsUsed = 0
            for ($i = 1; $i -le $Guard.ConnectRetryAttempts; $i++) {
                $attemptsUsed = $i
                if (& $Guard.ReachabilityProbe.TestProxyReachable) {
                    $reachable = $true
                    break
                }
                if ($i -lt $Guard.ConnectRetryAttempts) {
                    & $Guard.Clock.SleepMs $Guard.ConnectRetryDelayMs
                }
            }

            if ($reachable) {
                [void](& $Guard.ProxyAdapter.SetEnabled $true)
                $Guard.RecoveryPending = $false
                $Guard.RecoveryStartedMs = [int64]0
                $Guard.RecoveryStep = 0
                $Guard.ConsecutiveDeadChecks = 0
                $Guard.RecoveryAttempts = 0
                $Guard.NextRecoveryAllowedMs = [int64]0
                $Guard.TunnelHealthy = $true
                $Guard.SawDiscontinuity = $false
                $Guard.BounceTargetInterface = $null
                $Guard.BounceTargetProfile = $null
                $Guard.WlanLatchCleared = $true
                $Guard.LastAction = "Proxy ON (VPN Connected, probe $attemptsUsed/$($Guard.ConnectRetryAttempts))"
            } else {
                if (& $Guard.ProxyAdapter.GetEnabled) {
                    [void](& $Guard.ProxyAdapter.SetEnabled $false)
                }
                $Guard.TunnelHealthy = $false
                $Guard.LastAction = "Proxy OFF (VPN Connected but proxy unreachable after $attemptsUsed/$($Guard.ConnectRetryAttempts))"
            }
            return $Guard.LastAction
        }

        if ($VpnState -eq 'Disconnected') {
            $Guard.LastVpnState = 'Disconnected'
            $Guard.SawDiscontinuity = $true
            $Guard.ManualOverride = 'None'
            $Guard.RecoveryPending = $false
            $Guard.RecoveryStartedMs = [int64]0
            $Guard.RecoveryStep = 0
            $Guard.ConsecutiveDeadChecks = 0
            return Sync-ProxyGuardState -Guard $Guard -Reason 'VPN Disconnected'
        }

        return 'NoOp'
    }

    if ($EventType -eq 'NetworkChanged') {
        if ($Guard.RecoveryPending -or $Guard.LastVpnState -eq 'Connecting' -or $Guard.LastVpnState -eq 'Reconnecting') {
            if (& $Guard.ProxyAdapter.GetEnabled) {
                [void](& $Guard.ProxyAdapter.SetEnabled $false)
                $Guard.LastActor = 'Guard'
                $Guard.LastAction = "Proxy OFF (NetworkChanged while recovering/$($Guard.LastVpnState))"
            } else {
                $Guard.LastAction = "Already OFF (NetworkChanged while recovering/$($Guard.LastVpnState))"
            }
            return $Guard.LastAction
        }
        # Never turn Proxy OFF on a noisy NetworkProfile notice while VPN is Connected!
        if ($Guard.LastVpnState -eq 'Connected') {
            $Guard.LastAction = 'Deferred (NetworkChanged while VPN Connected)'
            return $Guard.LastAction
        }
        return Sync-ProxyGuardState -Guard $Guard -Reason 'NetworkChanged'
    }

    if ($EventType -eq 'SystemResumed') {
        $Guard.SawDiscontinuity = $true
        if ($Guard.ManualOverride -ne 'None') {
            return 'Ignored (ManualOverride)'
        }
        return Sync-ProxyGuardState -Guard $Guard -Reason 'SystemResumed'
    }

    return 'NoOp'
}

if (-not ([System.Management.Automation.PSTypeName]'CiscoProxyGuard.WinInetApi').Type) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

namespace CiscoProxyGuard
{
    public sealed class WinInetSetResult
    {
        public bool Success { get; set; }
        public uint PrevFlags { get; set; }
        public uint NewFlags { get; set; }
        public int LastError { get; set; }
        public bool Notify39 { get; set; }
        public bool Notify37 { get; set; }
        public bool BroadcastOk { get; set; }
    }

    public sealed class WinHttpInfo
    {
        public bool Ok { get; set; }
        public bool AutoDetect { get; set; }
        public string Proxy { get; set; }
        public int BypassLen { get; set; }
    }

    public static class WinInetApi
    {
        private const uint INTERNET_OPTION_REFRESH = 37;
        private const uint INTERNET_OPTION_SETTINGS_CHANGED = 39;
        private const uint INTERNET_OPTION_PER_CONNECTION_OPTION = 75;
        private const uint INTERNET_PER_CONNECTION_FLAGS = 1;
        private const uint INTERNET_PER_CONNECTION_FLAGS_UI = 10;
        private const uint PROXY_TYPE_DIRECT = 0x00000001;
        private const uint PROXY_TYPE_PROXY = 0x00000002;
        private const uint WM_SETTINGCHANGE = 0x001A;
        private const uint SMTO_ABORTIFHUNG = 0x0002;

        [StructLayout(LayoutKind.Explicit)]
        private struct INTERNET_PER_CONNECTION_OPTION_VALUE
        {
            [FieldOffset(0)] public uint dwValue;
            [FieldOffset(0)] public IntPtr pszValue;
            [FieldOffset(0)] public System.Runtime.InteropServices.ComTypes.FILETIME ftValue;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct INTERNET_PER_CONNECTION_OPTION
        {
            public uint dwOption;
            public INTERNET_PER_CONNECTION_OPTION_VALUE Value;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct INTERNET_PER_CONNECTION_OPTION_LIST
        {
            public uint dwSize;
            public IntPtr pszConnection;
            public uint dwOptionCount;
            public uint dwOptionError;
            public IntPtr pOptions;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WINHTTP_CURRENT_USER_IE_PROXY_CONFIG
        {
            public bool fAutoDetect;
            public IntPtr lpszAutoConfigUrl;
            public IntPtr lpszProxy;
            public IntPtr lpszProxyBypass;
        }

        [DllImport("wininet.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool InternetQueryOption(IntPtr hInternet, uint dwOption, ref INTERNET_PER_CONNECTION_OPTION_LIST lpBuffer, ref uint lpdwBufferLength);

        [DllImport("wininet.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool InternetSetOption(IntPtr hInternet, uint dwOption, ref INTERNET_PER_CONNECTION_OPTION_LIST lpBuffer, uint dwBufferLength);

        [DllImport("wininet.dll", SetLastError = true)]
        private static extern bool InternetSetOption(IntPtr hInternet, uint dwOption, IntPtr lpBuffer, uint dwBufferLength);

        [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint Msg, UIntPtr wParam, string lParam, uint fuFlags, uint uTimeout, out UIntPtr lpdwResult);

        [DllImport("winhttp.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool WinHttpGetIEProxyConfigForCurrentUser(out WINHTTP_CURRENT_USER_IE_PROXY_CONFIG pProxyConfig);

        [DllImport("kernel32.dll")]
        private static extern IntPtr GlobalFree(IntPtr hMem);

        public static uint QueryFlagsUi()
        {
            int optSize = Marshal.SizeOf(typeof(INTERNET_PER_CONNECTION_OPTION));
            IntPtr pOpt = Marshal.AllocHGlobal(optSize);
            try
            {
                var opt = new INTERNET_PER_CONNECTION_OPTION { dwOption = INTERNET_PER_CONNECTION_FLAGS_UI };
                Marshal.StructureToPtr(opt, pOpt, false);
                var list = new INTERNET_PER_CONNECTION_OPTION_LIST
                {
                    dwSize = (uint)Marshal.SizeOf(typeof(INTERNET_PER_CONNECTION_OPTION_LIST)),
                    pszConnection = IntPtr.Zero,
                    dwOptionCount = 1,
                    dwOptionError = 0,
                    pOptions = pOpt
                };
                uint sz = list.dwSize;
                if (!InternetQueryOption(IntPtr.Zero, INTERNET_OPTION_PER_CONNECTION_OPTION, ref list, ref sz))
                {
                    opt.dwOption = INTERNET_PER_CONNECTION_FLAGS;
                    Marshal.StructureToPtr(opt, pOpt, false);
                    sz = list.dwSize;
                    InternetQueryOption(IntPtr.Zero, INTERNET_OPTION_PER_CONNECTION_OPTION, ref list, ref sz);
                }
                var res = (INTERNET_PER_CONNECTION_OPTION)Marshal.PtrToStructure(pOpt, typeof(INTERNET_PER_CONNECTION_OPTION));
                return res.Value.dwValue;
            }
            finally
            {
                Marshal.FreeHGlobal(pOpt);
            }
        }

        public static WinInetSetResult SetProxyFlag(bool enabled)
        {
            var result = new WinInetSetResult();
            uint prev = QueryFlagsUi();
            if (prev == 0) prev = PROXY_TYPE_DIRECT;
            uint next = enabled ? (prev | PROXY_TYPE_PROXY | PROXY_TYPE_DIRECT) : ((prev & ~PROXY_TYPE_PROXY) | PROXY_TYPE_DIRECT);
            result.PrevFlags = prev;
            result.NewFlags = next;

            int optSize = Marshal.SizeOf(typeof(INTERNET_PER_CONNECTION_OPTION));
            IntPtr pOpt = Marshal.AllocHGlobal(optSize);
            try
            {
                var opt = new INTERNET_PER_CONNECTION_OPTION { dwOption = INTERNET_PER_CONNECTION_FLAGS_UI };
                opt.Value.dwValue = next;
                Marshal.StructureToPtr(opt, pOpt, false);
                var list = new INTERNET_PER_CONNECTION_OPTION_LIST
                {
                    dwSize = (uint)Marshal.SizeOf(typeof(INTERNET_PER_CONNECTION_OPTION_LIST)),
                    pszConnection = IntPtr.Zero,
                    dwOptionCount = 1,
                    dwOptionError = 0,
                    pOptions = pOpt
                };
                bool ok = InternetSetOption(IntPtr.Zero, INTERNET_OPTION_PER_CONNECTION_OPTION, ref list, list.dwSize);
                if (!ok)
                {
                    opt.dwOption = INTERNET_PER_CONNECTION_FLAGS;
                    Marshal.StructureToPtr(opt, pOpt, false);
                    list.dwOptionError = 0;
                    ok = InternetSetOption(IntPtr.Zero, INTERNET_OPTION_PER_CONNECTION_OPTION, ref list, list.dwSize);
                }
                result.Success = ok;
                result.LastError = ok ? 0 : Marshal.GetLastWin32Error();
                result.Notify39 = InternetSetOption(IntPtr.Zero, INTERNET_OPTION_SETTINGS_CHANGED, IntPtr.Zero, 0);
                result.Notify37 = InternetSetOption(IntPtr.Zero, INTERNET_OPTION_REFRESH, IntPtr.Zero, 0);

                UIntPtr smRes;
                IntPtr b = SendMessageTimeout(new IntPtr(0xFFFF), WM_SETTINGCHANGE, UIntPtr.Zero, "Internet Settings", SMTO_ABORTIFHUNG, 1000, out smRes);
                result.BroadcastOk = (b != IntPtr.Zero);
                return result;
            }
            finally
            {
                Marshal.FreeHGlobal(pOpt);
            }
        }

        public static WinHttpInfo GetWinHttpConfig()
        {
            var info = new WinHttpInfo();
            WINHTTP_CURRENT_USER_IE_PROXY_CONFIG cfg;
            info.Ok = WinHttpGetIEProxyConfigForCurrentUser(out cfg);
            if (info.Ok)
            {
                info.AutoDetect = cfg.fAutoDetect;
                info.Proxy = cfg.lpszProxy != IntPtr.Zero ? Marshal.PtrToStringUni(cfg.lpszProxy) : string.Empty;
                string bypass = cfg.lpszProxyBypass != IntPtr.Zero ? Marshal.PtrToStringUni(cfg.lpszProxyBypass) : string.Empty;
                info.BypassLen = bypass.Length;
                if (cfg.lpszAutoConfigUrl != IntPtr.Zero) GlobalFree(cfg.lpszAutoConfigUrl);
                if (cfg.lpszProxy != IntPtr.Zero) GlobalFree(cfg.lpszProxy);
                if (cfg.lpszProxyBypass != IntPtr.Zero) GlobalFree(cfg.lpszProxyBypass);
            }
            return info;
        }
    }
}
'@
}

function New-WinInetProxyAdapter {
    [CmdletBinding()]
    param(
        [string]$RegistryPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings',
        [bool]$NotifySystem = $true
    )

    $defaultPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    $regPath = $RegistryPath
    $connPath = Join-Path $RegistryPath 'Connections'
    $useNativeWinInet = $NotifySystem -and ($RegistryPath -ieq $defaultPath)

    return [pscustomobject]@{
        GetEnabled = {
            $props = Get-ItemProperty -Path $regPath -ErrorAction SilentlyContinue
            if ($null -eq $props -or $null -eq $props.ProxyEnable) { return $false }
            return ([int]$props.ProxyEnable -eq 1)
        }.GetNewClosure()

        GetBypassList = {
            $props = Get-ItemProperty -Path $regPath -ErrorAction SilentlyContinue
            if ($null -eq $props) { return '' }
            return [string]$props.ProxyOverride
        }.GetNewClosure()

        GetDiagnostics = {
            $props = Get-ItemProperty -Path $regPath -ErrorAction SilentlyContinue
            $conn = if (Test-Path $connPath) { Get-ItemProperty -Path $connPath -ErrorAction SilentlyContinue } else { $null }
            $defCounter = -1; $defFlags = -1; $savedCounter = -1; $savedFlags = -1
            if ($null -ne $conn -and $null -ne $conn.DefaultConnectionSettings -and $conn.DefaultConnectionSettings.Length -ge 9) {
                $defCounter = [int][BitConverter]::ToUInt32($conn.DefaultConnectionSettings, 4)
                $defFlags = [int]$conn.DefaultConnectionSettings[8]
            }
            if ($null -ne $conn -and $null -ne $conn.SavedLegacySettings -and $conn.SavedLegacySettings.Length -ge 9) {
                $savedCounter = [int][BitConverter]::ToUInt32($conn.SavedLegacySettings, 4)
                $savedFlags = [int]$conn.SavedLegacySettings[8]
            }
            $winHttpProxy = ''
            $winInetFlags = -1
            if ($useNativeWinInet) {
                $wh = [CiscoProxyGuard.WinInetApi]::GetWinHttpConfig()
                $winHttpProxy = if ($wh.Ok) { $wh.Proxy } else { '<err>' }
                $winInetFlags = [int][CiscoProxyGuard.WinInetApi]::QueryFlagsUi()
            }
            return [pscustomobject]@{
                ProxyEnable  = if ($null -ne $props -and $null -ne $props.ProxyEnable) { [int]$props.ProxyEnable } else { -1 }
                ProxyServer  = if ($null -ne $props) { [string]$props.ProxyServer } else { '' }
                BypassLen    = if ($null -ne $props -and $null -ne $props.ProxyOverride) { ([string]$props.ProxyOverride).Length } else { 0 }
                DefCounter   = $defCounter
                DefFlags     = $defFlags
                SavedCounter = $savedCounter
                SavedFlags   = $savedFlags
                WinInetFlags = $winInetFlags
                WinHttpProxy = $winHttpProxy
            }
        }.GetNewClosure()

        SetEnabled = {
            param([bool]$Enabled)
            if ($useNativeWinInet) {
                return [CiscoProxyGuard.WinInetApi]::SetProxyFlag($Enabled)
            }

            $val = if ($Enabled) { 1 } else { 0 }
            Set-ItemProperty -Path $regPath -Name 'ProxyEnable' -Value $val -Type DWord

            if (Test-Path $connPath) {
                $connProps = Get-ItemProperty -Path $connPath -ErrorAction SilentlyContinue
                $nextCounter = $null
                foreach ($blobName in @('DefaultConnectionSettings', 'SavedLegacySettings')) {
                    if ($null -ne $connProps -and $null -ne $connProps.$blobName) {
                        [byte[]]$blob = [byte[]]$connProps.$blobName.Clone()
                        if ($blob.Length -ge 9) {
                            if ($null -eq $nextCounter) {
                                $nextCounter = [uint32]([BitConverter]::ToUInt32($blob, 4) + 1)
                            }
                            $counterBytes = [BitConverter]::GetBytes($nextCounter)
                            [Array]::Copy($counterBytes, 0, $blob, 4, 4)
                            if ($Enabled) {
                                $blob[8] = [byte]($blob[8] -bor 0x02)
                            } else {
                                $blob[8] = [byte]($blob[8] -band 0xFD)
                            }
                            Set-ItemProperty -Path $connPath -Name $blobName -Value $blob -Type Binary
                        }
                    }
                }
            }
            return [pscustomobject]@{ Success = $true; LastError = 0 }
        }.GetNewClosure()
    }
}

if (-not ([System.Management.Automation.PSTypeName]'CiscoProxyGuard.DnsHelper').Type) {
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace CiscoProxyGuard
{
    public static class DnsHelper
    {
        private const uint DNS_TYPE_A = 0x0001;
        private const uint DNS_QUERY_BYPASS_CACHE = 0x00000008;

        [StructLayout(LayoutKind.Sequential)]
        private struct DNS_RECORD_A
        {
            public IntPtr pNext;
            public IntPtr pName;
            public ushort wType;
            public ushort wDataLength;
            public uint Flags;
            public uint dwTtl;
            public uint dwReserved;
            public uint IpAddress;
        }

        [DllImport("dnsapi.dll", EntryPoint = "DnsQuery_W", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern int DnsQuery(string pszName, ushort wType, uint options, IntPtr pExtra, out IntPtr ppQueryResults, IntPtr pReserved);

        [DllImport("dnsapi.dll", EntryPoint = "DnsRecordListFree")]
        private static extern void DnsRecordListFree(IntPtr pRecordList, int freeType);

        public static string GetCiscoDnsSuffix()
        {
            try
            {
                foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (nic.OperationalStatus != OperationalStatus.Up) continue;
                    string desc = nic.Description ?? "";
                    if (desc.IndexOf("Cisco", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        desc.IndexOf("AnyConnect", StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        string suffix = nic.GetIPProperties().DnsSuffix;
                        if (!string.IsNullOrWhiteSpace(suffix)) return suffix.Trim();
                    }
                }
            }
            catch { }
            return string.Empty;
        }

        public static IPAddress ResolveIPv4BypassCache(string hostName)
        {
            IntPtr ptr = IntPtr.Zero;
            try
            {
                int status = DnsQuery(hostName, (ushort)DNS_TYPE_A, DNS_QUERY_BYPASS_CACHE, IntPtr.Zero, out ptr, IntPtr.Zero);
                if (status != 0 || ptr == IntPtr.Zero) return null;
                IntPtr cur = ptr;
                while (cur != IntPtr.Zero)
                {
                    var rec = (DNS_RECORD_A)Marshal.PtrToStructure(cur, typeof(DNS_RECORD_A));
                    if (rec.wType == DNS_TYPE_A)
                    {
                        return new IPAddress(rec.IpAddress);
                    }
                    cur = rec.pNext;
                }
            }
            catch { }
            finally
            {
                if (ptr != IntPtr.Zero) { try { DnsRecordListFree(ptr, 1); } catch { } }
            }
            return null;
        }

        public static bool ProbeHostBypassCache(string hostName, int port, int timeoutMs)
        {
            if (string.IsNullOrWhiteSpace(hostName) || port <= 0) return false;

            IPAddress directIp;
            bool isIp = IPAddress.TryParse(hostName.Trim('[', ']'), out directIp);

            // For short hostnames (no dot, non-IP), bypass Windows Dnscache negative-cache (900s NXDOMAIN trap)
            if (!isIp && hostName.IndexOf('.') < 0)
            {
                string suffix = GetCiscoDnsSuffix();
                var candidates = new List<string>();
                if (!string.IsNullOrEmpty(suffix)) candidates.Add(hostName + "." + suffix);
                candidates.Add(hostName);

                foreach (var fqdn in candidates)
                {
                    IPAddress resolved = ResolveIPv4BypassCache(fqdn);
                    if (resolved != null)
                    {
                        try
                        {
                            using (var client = new TcpClient(AddressFamily.InterNetwork))
                            {
                                var t = client.ConnectAsync(resolved, port);
                                if (t.Wait(timeoutMs) && client.Connected) return true;
                            }
                        }
                        catch { }
                    }
                }
            }

            // Standard fallback (covers FQDNs, IP literals, IPv6, hosts file entries)
            try
            {
                using (var client = new TcpClient())
                {
                    var t = client.ConnectAsync(hostName.Trim('[', ']'), port);
                    if (!t.Wait(timeoutMs)) return false;
                    return client.Connected;
                }
            }
            catch { return false; }
        }
    }
}
'@
}

function Resolve-SystemProxyEndpoint {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [AllowEmptyString()]
        [string]$ProxyServer,
        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [AllowEmptyString()]
        [string]$AutoConfigUrl,
        [Parameter(Mandatory = $false)]
        [Nullable[bool]]$GpoLocked = $null,
        [string]$RegistryPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    )

    if (-not $PSBoundParameters.ContainsKey('ProxyServer') -and -not $PSBoundParameters.ContainsKey('AutoConfigUrl')) {
        $props = Get-ItemProperty -Path $RegistryPath -ErrorAction SilentlyContinue
        if ($null -ne $props) {
            $ProxyServer = [string]$props.ProxyServer
            $AutoConfigUrl = [string]$props.AutoConfigURL
        }
    }

    if ($null -eq $GpoLocked) {
        $GpoLocked = $false
        try {
            $pol = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings' -Name 'ProxySettingsPerUser' -ErrorAction SilentlyContinue
            if ($null -ne $pol -and $null -ne $pol.ProxySettingsPerUser -and ([int]$pol.ProxySettingsPerUser -eq 0)) {
                $GpoLocked = $true
            }
        } catch {}
    }

    if ($GpoLocked) {
        return [pscustomobject]@{ Mode = 'GpoLocked'; Host = ''; Port = 0; IsShortName = $false; Raw = [string]$ProxyServer }
    }

    $raw = if ($null -eq $ProxyServer) { '' } else { $ProxyServer.Trim() }
    $pac = if ($null -eq $AutoConfigUrl) { '' } else { $AutoConfigUrl.Trim() }

    if ([string]::IsNullOrWhiteSpace($raw)) {
        if (-not [string]::IsNullOrWhiteSpace($pac)) {
            return [pscustomobject]@{ Mode = 'PacOnly'; Host = ''; Port = 0; IsShortName = $false; Raw = $pac }
        }
        return [pscustomobject]@{ Mode = 'Unconfigured'; Host = ''; Port = 0; IsShortName = $false; Raw = '' }
    }

    $tokens = @($raw -split '[;\s]+' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    $schemeMap = @{}
    $chosenScheme = 'http'
    $chosenVal = $null

    foreach ($tok in $tokens) {
        if ($tok -match '^([a-zA-Z0-9]+)=(.+)$') {
            $schemeMap[$matches[1].ToLowerInvariant()] = $matches[2].Trim()
        } elseif ($null -eq $chosenVal) {
            $chosenVal = $tok.Trim()
        }
    }

    if ($schemeMap.Count -gt 0) {
        foreach ($pref in @('https', 'http', 'socks')) {
            if ($schemeMap.ContainsKey($pref)) {
                $chosenScheme = $pref
                $chosenVal = $schemeMap[$pref]
                break
            }
        }
        if ($null -eq $chosenVal) {
            $firstKey = @($schemeMap.Keys)[0]
            $chosenScheme = $firstKey
            $chosenVal = $schemeMap[$firstKey]
        }
    }

    if ([string]::IsNullOrWhiteSpace($chosenVal)) {
        return [pscustomobject]@{ Mode = 'Unconfigured'; Host = ''; Port = 0; IsShortName = $false; Raw = $raw }
    }

    $uriText = if ($chosenVal -match '^[a-zA-Z][a-zA-Z0-9+\-.]*://') { $chosenVal } else { "${chosenScheme}://${chosenVal}" }
    [Uri]$parsedUri = $null
    if (-not [Uri]::TryCreate($uriText, [UriKind]::Absolute, [ref]$parsedUri)) {
        return [pscustomobject]@{ Mode = 'Unconfigured'; Host = ''; Port = 0; IsShortName = $false; Raw = $raw }
    }

    $hostName = $parsedUri.DnsSafeHost
    $port = $parsedUri.Port
    if ($port -le 0) {
        $port = switch ($chosenScheme) {
            'https' { 443 }
            'socks' { 1080 }
            default { 80 }
        }
    }

    $ipObj = $null
    $isIp = [System.Net.IPAddress]::TryParse($hostName, [ref]$ipObj)
    $isLoopback = ($hostName -ieq 'localhost') -or ($hostName -eq '0.0.0.0') -or ($isIp -and [System.Net.IPAddress]::IsLoopback($ipObj))
    if ($isLoopback) {
        return [pscustomobject]@{ Mode = 'Loopback'; Host = $hostName; Port = $port; IsShortName = $false; Raw = $raw }
    }

    $isShort = (-not $isIp) -and ($hostName.IndexOf('.') -lt 0)
    return [pscustomobject]@{
        Mode        = 'Manual'
        Host        = $hostName
        Port        = $port
        IsShortName = $isShort
        Raw         = $raw
    }
}

function Get-CiscoEventLogName {
    [CmdletBinding()]
    param(
        [string[]]$AvailableLogs = $null
    )

    if ($null -eq $AvailableLogs) {
        try {
            $AvailableLogs = @([System.Diagnostics.Eventing.Reader.EventLogSession]::GlobalSession.GetLogNames())
        } catch {
            $AvailableLogs = @()
        }
    }

    foreach ($candidate in @(
        'Cisco Secure Client - AnyConnect VPN',
        'Cisco AnyConnect Secure Mobility Client'
    )) {
        if ($AvailableLogs -contains $candidate) {
            return $candidate
        }
    }
    return $null
}

function New-TcpReachabilityProbe {
    [CmdletBinding()]
    param(
        [string]$HostName = '',
        [int]$Port = 0,
        [int]$TimeoutMs = 2500
    )

    $explicitHost = $HostName
    $explicitPort = $Port
    $timeout = $TimeoutMs

    return [pscustomobject]@{
        TestProxyReachable = {
            $h = $explicitHost
            $p = $explicitPort
            if ([string]::IsNullOrWhiteSpace($h) -or $p -le 0) {
                $ep = Resolve-SystemProxyEndpoint
                if ($ep.Mode -ne 'Manual') { return $false }
                $h = $ep.Host
                $p = $ep.Port
            }
            return [CiscoProxyGuard.DnsHelper]::ProbeHostBypassCache($h, $p, $timeout)
        }.GetNewClosure()
    }
}

function New-CiscoEventSubscriptions {
    [CmdletBinding()]
    param(
        [string]$CiscoLogName = ''
    )

    if ([string]::IsNullOrWhiteSpace($CiscoLogName)) {
        $CiscoLogName = Get-CiscoEventLogName
    }

    $ciscoWatcher = $null
    $churnWatcher = $null
    if (-not [string]::IsNullOrWhiteSpace($CiscoLogName)) {
        $ciscoQuery = New-Object System.Diagnostics.Eventing.Reader.EventLogQuery(
            $CiscoLogName,
            [System.Diagnostics.Eventing.Reader.PathType]::LogName,
            '*[System[(EventID=3020)]]'
        )
        $churnQuery = New-Object System.Diagnostics.Eventing.Reader.EventLogQuery(
            $CiscoLogName,
            [System.Diagnostics.Eventing.Reader.PathType]::LogName,
            '*[System[(EventID=2070 or EventID=2071 or EventID=2026)]]'
        )
        $ciscoWatcher = New-Object System.Diagnostics.Eventing.Reader.EventLogWatcher($ciscoQuery)
        $churnWatcher = New-Object System.Diagnostics.Eventing.Reader.EventLogWatcher($churnQuery)
    }

    $wlanWatcher = $null
    try {
        $wlanQuery = New-Object System.Diagnostics.Eventing.Reader.EventLogQuery(
            'Microsoft-Windows-WLAN-AutoConfig/Operational',
            [System.Diagnostics.Eventing.Reader.PathType]::LogName,
            '*[System[(EventID=8000 or EventID=8001 or EventID=8003)]]'
        )
        $wlanWatcher = New-Object System.Diagnostics.Eventing.Reader.EventLogWatcher($wlanQuery)
    } catch {}

    $netWatcher = $null
    try {
        $netQuery = New-Object System.Diagnostics.Eventing.Reader.EventLogQuery(
            'Microsoft-Windows-NetworkProfile/Operational',
            [System.Diagnostics.Eventing.Reader.PathType]::LogName,
            '*[System[(EventID=10000 or EventID=10001)]]'
        )
        $netWatcher = New-Object System.Diagnostics.Eventing.Reader.EventLogWatcher($netQuery)
    } catch {}

    return [pscustomobject]@{
        CiscoLogName      = $CiscoLogName
        CiscoWatcher      = $ciscoWatcher
        CiscoChurnWatcher = $churnWatcher
        WlanWatcher       = $wlanWatcher
        NetworkWatcher    = $netWatcher
    }
}

function ConvertFrom-WlanAutoConfigEvent {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [AllowEmptyString()]
        [string]$Message,
        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [AllowEmptyString()]
        [string]$EventXml
    )

    $profile = ''
    $mode = 'Unknown'
    $reason = ''

    # Prefer locale-independent Event XML when provided
    if (-not [string]::IsNullOrWhiteSpace($EventXml)) {
        try {
            [xml]$doc = $EventXml
            $nodes = $doc.SelectNodes('//*[local-name()="EventData"]/*[local-name()="Data"]')
            foreach ($n in $nodes) {
                $attr = $n.GetAttribute('Name')
                $val = ([string]$n.InnerText).Trim()
                if ($attr -eq 'ProfileName' -and -not [string]::IsNullOrEmpty($val)) { $profile = $val }
                elseif ($attr -eq 'ConnectionMode' -and -not [string]::IsNullOrEmpty($val)) {
                    if ($val -match 'Manual') { $mode = 'Manual' }
                    elseif ($val -match 'Automatic') { $mode = 'Automatic' }
                    else { $mode = $val }
                }
                elseif ($attr -eq 'Reason' -and -not [string]::IsNullOrEmpty($val)) { $reason = $val }
            }
        } catch {}
    }

    if ([string]::IsNullOrEmpty($profile) -and -not [string]::IsNullOrWhiteSpace($Message)) {
        if ($Message -match '(?im)^\s*Profile Name:\s*(.+?)\s*$') {
            $profile = $matches[1].Trim()
        }
    }
    if ($mode -eq 'Unknown' -and -not [string]::IsNullOrWhiteSpace($Message)) {
        if ($Message -match '(?im)^\s*Connection Mode:\s*(.+?)\s*$') {
            $rawMode = $matches[1].Trim()
            if ($rawMode -match 'Manual') { $mode = 'Manual' }
            elseif ($rawMode -match 'Automatic') { $mode = 'Automatic' }
            else { $mode = $rawMode }
        }
    }
    if ([string]::IsNullOrEmpty($reason) -and -not [string]::IsNullOrWhiteSpace($Message)) {
        if ($Message -match '(?im)^\s*Reason:\s*(.+?)\s*$') {
            $reason = $matches[1].Trim()
        }
    }

    return [pscustomobject]@{
        ProfileName    = $profile
        ConnectionMode = $mode
        Reason         = $reason
    }
}

function ConvertFrom-NetshWlanOutput {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [AllowEmptyString()]
        [string]$Text
    )

    if ([string]::IsNullOrWhiteSpace($Text)) { return $null }

    $currentName = $null
    $currentState = $null
    $currentProfile = $null

    foreach ($rawLine in ($Text -split "`r?`n")) {
        $line = $rawLine.Trim()
        if ($line -match '^Name\s*:\s*(.+)$') {
            if ($currentName -and ($currentState -ieq 'connected') -and $currentProfile) {
                return [pscustomobject]@{ Interface = $currentName; Profile = $currentProfile }
            }
            $currentName = $matches[1].Trim()
            $currentState = $null
            $currentProfile = $null
        } elseif ($line -match '^State\s*:\s*(.+)$') {
            $currentState = $matches[1].Trim()
        } elseif ($line -match '^Profile\s*:\s*(.+)$') {
            $currentProfile = $matches[1].Trim()
        }
    }

    if ($currentName -and ($currentState -ieq 'connected') -and $currentProfile) {
        return [pscustomobject]@{ Interface = $currentName; Profile = $currentProfile }
    }

    return $null
}

function New-WlanAdapter {
    [CmdletBinding()]
    param()

    $cache = [pscustomobject]@{ LastWifi = $null }
    $runNetsh = {
        param([string]$Arguments)
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = 'netsh.exe'
        $psi.Arguments = $Arguments
        $psi.UseShellExecute = $false
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.CreateNoWindow = $true
        $proc = [System.Diagnostics.Process]::Start($psi)
        $stdout = $proc.StandardOutput.ReadToEnd()
        $proc.WaitForExit(5000) | Out-Null
        return [pscustomobject]@{ ExitCode = $proc.ExitCode; Output = $stdout }
    }

    return [pscustomobject]@{
        GetActiveWifi = {
            $r = & $runNetsh 'wlan show interfaces'
            $parsed = ConvertFrom-NetshWlanOutput -Text $r.Output
            if ($null -ne $parsed) {
                $cache.LastWifi = $parsed
                return $parsed
            }
            return $null
        }.GetNewClosure()

        GetLastKnownWifi = { return $cache.LastWifi }.GetNewClosure()

        Disconnect = {
            param([string]$Interface)
            $r = & $runNetsh "wlan disconnect interface=`"$Interface`""
            return [pscustomobject]@{ Ok = ($r.ExitCode -eq 0); ExitCode = $r.ExitCode; Output = ($r.Output -replace '\r?\n', ' ').Trim() }
        }.GetNewClosure()

        Connect = {
            param([string]$Interface, [string]$Profile)
            $r = & $runNetsh "wlan connect name=`"$Profile`" interface=`"$Interface`""
            return [pscustomobject]@{ Ok = ($r.ExitCode -eq 0); ExitCode = $r.ExitCode; Output = ($r.Output -replace '\r?\n', ' ').Trim() }
        }.GetNewClosure()

        TestProfileVisible = {
            param([string]$Profile)
            if ([string]::IsNullOrWhiteSpace($Profile)) { return $false }
            $r = & $runNetsh 'wlan show networks'
            if ($r.ExitCode -ne 0) { return $false }
            $escaped = [regex]::Escape($Profile)
            return ($r.Output -match "(?im)^\s*SSID\s+\d+\s*:\s*$escaped\s*$")
        }.GetNewClosure()

        HasActiveEthernet = {
            try {
                $eth = [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() |
                    Where-Object {
                        $_.OperationalStatus -eq [System.Net.NetworkInformation.OperationalStatus]::Up -and
                        $_.NetworkInterfaceType -eq [System.Net.NetworkInformation.NetworkInterfaceType]::Ethernet -and
                        $_.Description -notmatch 'Cisco|AnyConnect|Virtual|VMware|VirtualBox|vEthernet|WSL|WireGuard|Tailscale|Npcap|Hyper-V|TAP|Bluetooth|Loopback' -and
                        $_.GetIPProperties().GatewayAddresses.Count -gt 0
                    }
                return ($null -ne $eth -and @($eth).Count -gt 0)
            } catch {
                return $false
            }
        }.GetNewClosure()
    }
}

function Get-LatestCiscoVpnState {
    [CmdletBinding()]
    param(
        [string]$CiscoLogName = ''
    )

    if ([string]::IsNullOrWhiteSpace($CiscoLogName)) {
        $CiscoLogName = Get-CiscoEventLogName
    }
    if ([string]::IsNullOrWhiteSpace($CiscoLogName)) {
        return 'Unknown'
    }

    try {
        $ev = Get-WinEvent -FilterHashtable @{
            LogName = $CiscoLogName
            Id      = 3020
        } -MaxEvents 1 -ErrorAction SilentlyContinue
        if ($null -ne $ev) {
            return ConvertFrom-CiscoVpnEventMessage -Message $ev.Message
        }
    } catch {}
    return 'Unknown'
}

Export-ModuleMember -Function ConvertFrom-CiscoVpnEventMessage, ConvertFrom-NetshWlanOutput, ConvertFrom-WlanAutoConfigEvent, Resolve-SystemProxyEndpoint, Get-CiscoEventLogName, New-ProxyGuard, Set-ProxyGuardPaused, Resume-ProxyGuardAuto, Invoke-ProxyGuardExternalProxyChange, Invoke-ProxyGuardWlanEvent, Get-ProxyGuardUiState, Sync-ProxyGuardState, Invoke-ProxyGuardEvent, Invoke-ProxyGuardRecovery, Invoke-ProxyGuardHealthCheck, New-WinInetProxyAdapter, New-TcpReachabilityProbe, New-CiscoEventSubscriptions, New-WlanAdapter, Get-LatestCiscoVpnState
