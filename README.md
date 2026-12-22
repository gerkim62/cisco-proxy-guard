# Cisco Proxy Guard

A lightweight, **no-admin** Windows 10/11 system tray helper that automatically toggles your Windows manual proxy around **Cisco Secure Client 5.x** / **Cisco AnyConnect 4.x** connects, drops, and frozen hotspot tunnels—without ever modifying your proxy bypass list (`ProxyOverride`) or Cisco configuration.

## The Problem It Solves

On corporate Windows machines that use both **Cisco VPN** and an **internal manual HTTP proxy** (only reachable inside the VPN or office LAN):

1. When Cisco connects or auto-reconnects after an internet drop, it hits a deadlock unless Windows Proxy is turned **OFF** first and turned **ON** again after Cisco connects.
2. On phone hotspots (e.g., when a phone call pauses cellular data while Wi-Fi stays connected), Cisco VPN servers with Dead Peer Detection disabled (`DPD=0`) silently freeze in `Connected` state until you turn Proxy **OFF**, bounce Wi-Fi, let Cisco reconnect, and turn Proxy **ON** again.

## How It Works (Zero Config)

- **Auto-detects your Windows proxy** from `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings\ProxyServer` (supports `host:port`, `http://host:port`, `[ipv6]:port`, and per-scheme `http=...;https=...`).
- **Auto-detects your Cisco Event Log** (`Cisco Secure Client - AnyConnect VPN` on 5.x or `Cisco AnyConnect Secure Mobility Client` on 4.x).
- **Native OS toggle:** Uses Windows' `InternetSetOption(75, INTERNET_PER_CONNECTION_FLAGS_UI)` + `WM_SETTINGCHANGE` so `ProxyEnable`, `DefaultConnectionSettings`, `SavedLegacySettings`, and WinHTTP/browsers stay in lockstep while **`ProxyServer` and `ProxyOverride` are never modified**.
- **Bypasses Windows DNS negative cache** (`dnsapi.dll` `DNS_QUERY_BYPASS_CACHE`) for short internal proxy names (e.g. `proxy:8080`) using the active Cisco adapter's DNS suffix.
- **Zero-chaos Wi-Fi recovery:** Only bounces the currently active Wi-Fi when a frozen tunnel is confirmed (skips when locked, display-off, on wired Ethernet, or already `Reconnecting`), watches `WLAN-AutoConfig` (`8000`/`8001`/`8003`) to yield immediately on manual Wi-Fi switches/disconnects, and uses exponential backoff (`20s -> 45s -> 90s`).
- **Never fights your manual proxy changes:** Uses `RegNotifyChangeKeyValue` + `DefaultConnectionSettings` counter tracking—if you manually toggle Proxy in Windows Settings, it pauses automatically (`Set by you · Paused`) until you click **Resume** or the next VPN transition.
- **Safe passive guard rails:** Auto-pauses if your PC uses a PAC-only setup, loopback proxy (`127.0.0.1` / Umbrella SWG), or machine-enforced GPO (`ProxySettingsPerUser = 0`).

## Quick Start (No Admin Required)

```powershell
git clone https://github.com/gerkim62/cisco-proxy-guard.git
cd cisco-proxy-guard

# Install Startup shortcut (also unblocks files if downloaded as a ZIP)
powershell -ExecutionPolicy RemoteSigned -File .\Install-Startup.ps1

# Launch immediately (silent, no console window)
wscript.exe .\Launch-Hidden.vbs
```

> **Downloaded as ZIP instead of `git clone`?** Run `Unblock-File -Path .\*.ps1, .\*.psm1, .\*.vbs` first (or run `Install-Startup.ps1`, which unblocks them automatically) so Windows Mark-of-the-Web does not silently block hidden startup.

### Optional Overrides

```powershell
powershell -NoProfile -File .\Start-CiscoProxyGuard.ps1 -ProxyHost proxy.corp.example -ProxyPort 8080
```

### Uninstall

```powershell
powershell -ExecutionPolicy RemoteSigned -File .\Uninstall-Startup.ps1
```

Stops the running background watcher and removes the user Startup shortcut without changing your current proxy settings.

## Tray Icon & Flyout

- **Taskbar dot:** Green = `Proxy On` · Gray = `Proxy Off` / `Waiting` · Blue = `Reconnecting` · Red = `Cisco Stuck` · Amber = `Paused` · Indigo = `Set by you`
- **Left-click** the tray dot to open the compact Windows 11 flyout card (`Check`, `Reset Wi-Fi`, `Resume`, `Auto-proxy` toggle, `Logs`, and 2-click `⏻` exit).
- **Right-click** for quick menu actions (`Open Status Panel`, `Fix Connection Now`, `Refresh Proxy Only`, `Pause Auto`, `Open Log File`, `Close App`).

## Running Tests

```powershell
# 100% offline, hermetic tests (works on Windows built-in Pester 3.4 and Pester 5)
Invoke-Pester -Path .\tests\CiscoProxyGuard.Tests.ps1

# Optional non-destructive live Windows OS smoke tests
Invoke-Pester -Path .\tests\CiscoProxyGuard.Live.Tests.ps1
```

## Notes & Troubleshooting

- **Logs:** Written to `%LOCALAPPDATA%\CiscoProxyGuard\watcher.log` (auto-trimmed at 512 KB). Redact your Wi-Fi SSID and internal proxy host before sharing logs in public issues.
- **Corporate EDR / PowerShell policy:** Some locked-down enterprise endpoints flag `wscript.exe -> powershell.exe -WindowStyle Hidden` or restrict `Add-Type` under Constrained Language Mode (WDAC). If `Launch-Hidden.vbs` is blocked by policy, you can launch `Start-CiscoProxyGuard.ps1` directly from a minimized PowerShell shortcut.
