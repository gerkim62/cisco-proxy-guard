# Cisco Proxy Guard

[![Build & Test](https://github.com/gerkim62/cisco-proxy-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/gerkim62/cisco-proxy-guard/actions/workflows/ci.yml)
![Windows 10 / 11](https://img.shields.io/badge/Windows-10%20%2F%2011-0078D4)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

A small Windows system tray app that switches your Windows manual proxy on and off automatically as Cisco VPN connects and disconnects, and recovers frozen Wi-Fi hotspot VPN sessions.

## What it fixes

- **VPN reconnect loops:** If Cisco VPN connects or reconnects while Windows manual proxy is still enabled, the tunnel can stall until you turn the proxy off and back on after the VPN connects. Cisco Proxy Guard turns the proxy off during reconnects and turns it back on once the proxy responds.
- **Frozen hotspot tunnels:** On mobile hotspots (for example, when cellular data pauses briefly during a phone call), Cisco VPN can stay stuck showing "Connected" with no traffic getting through. When the proxy stops responding, the app turns the proxy off, resets Wi-Fi, waits for Cisco to reconnect, and turns the proxy back on.

## Requirements and safety

- **Requirements:** Windows 10 or 11, Cisco Secure Client 5.x or Cisco AnyConnect 4.x, and a configured Windows manual proxy. No admin rights, Git, or extra SDKs required.
- **Never edits your proxy settings:** Only toggles the Windows proxy on/off switch. Your proxy address, bypass list, and PAC/auto-detect settings are never modified.
- **Yields to manual changes:** If you flip Windows Proxy yourself or switch Wi-Fi networks manually, the app pauses or steps aside instead of fighting your changes.
- **Safe auto-pause:** Automatically pauses on startup if your PC uses a PAC-only script, a loopback proxy (`127.0.0.1`, `localhost`, `::1`, `0.0.0.0`), a proxy locked by Group Policy, or no manual proxy.
- **Compiled locally from source:** The installer builds the C# source files directly on your machine using Windows' built-in `.NET Framework 4.x` compiler (`csc.exe`), avoiding unsigned binary downloads and SmartScreen warnings.

## Install and update

Open **PowerShell** and run:

```powershell
irm https://raw.githubusercontent.com/gerkim62/cisco-proxy-guard/main/install.ps1 | iex
```

What the installer does:

1. Checks your installed version first. If you are already up to date, it skips rebuilding and starts the app if it is closed.
2. Downloads the 5 C# source files and `app.manifest`, compiles `CiscoProxyGuard.exe` in `%LOCALAPPDATA%\CiscoProxyGuard\`, and swaps the binary cleanly when updating.
3. Adds a user-level Startup shortcut (`%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\CiscoProxyGuard.lnk`) and starts the tray icon.

Run the same command again anytime to update. To force a reinstall of the same version:

```powershell
$env:CPG_FORCE="1"; irm https://raw.githubusercontent.com/gerkim62/cisco-proxy-guard/main/install.ps1 | iex
```

## Using the tray app

- **Left-click** the colored dot in the taskbar tray to open the status card (follows Windows Dark/Light theme; press `Esc` or click outside to close). Use the card to run a live check (`Check`, which shows response time in ms), toggle `Auto-proxy`, or view your current Wi-Fi or Ethernet connection. The footer also includes a `Logs` link and a power icon (click twice to confirm `Exit?` and close the app without changing your proxy state).
- **Right-click** the dot for quick actions: `Open Status Panel`, `Reset Wi-Fi Now`, `Refresh Proxy Only`, `Pause Auto-proxy` / `Resume Auto-proxy`, `Start with Windows`, `Open Log File`, and `Close App`.

### Tray status reference

| Tray Dot | Card Status | Meaning | Primary Button |
| --- | --- | --- | --- |
| **Green** | `Proxy On` · `Cisco connected` | VPN is connected and the proxy is reachable. | `Check` |
| **Green** | `Proxy On` · `Office network` | VPN is disconnected, and the proxy is reachable directly on the local network. | `Check` |
| **Gray** | `Proxy Off` · `Cisco disconnected` | VPN is disconnected; internet traffic goes direct. | `Check` |
| **Blue** | `Proxy Off` · `Turning proxy off...` / `Resetting Wi-Fi...` / `Cisco reconnecting...` | Reconnect or recovery sequence in progress (`Proxy · Wi-Fi · Cisco · On`). | `Working...` |
| **Gray** | `Proxy Off` · `Waiting for Cisco sign-in` | Waiting more than 25 seconds for Cisco VPN login or MFA. | `Reset Wi-Fi` |
| **Red** | `Cisco Stuck` · `Reset Wi-Fi to unstick` | VPN shows connected, but the proxy is unreachable (auto-reset is gated or cooling down). | `Reset Wi-Fi` |
| **Amber** | `Paused` · `Not watching Cisco` | Auto-proxy is paused by you, or auto-paused on startup for an unsupported proxy mode. | `Resume` |
| **Indigo** | `Proxy Off` / `Proxy On` · `Set by you · Paused` | Manual Windows proxy change detected. Stays paused until you click `Resume` or Cisco connects or disconnects. | `Resume` |

## Uninstall

Open **PowerShell** and run:

```powershell
irm https://raw.githubusercontent.com/gerkim62/cisco-proxy-guard/main/uninstall.ps1 | iex
```

This stops the app, deletes the Startup shortcut and `%LOCALAPPDATA%\CiscoProxyGuard\`, and leaves your current Windows proxy settings untouched.

## Under the hood and development

<details>
<summary>How it works (events, proxy API, DNS, and guard rails)</summary>

- **Event-driven watchers:** Subscribes to Windows Event Log channels for Cisco VPN state changes (Event ID `3020`) and route/IP changes (`2070`, `2071`, `2026`) on both `Cisco Secure Client - AnyConnect VPN` (5.x) and `Cisco AnyConnect Secure Mobility Client` (4.x), plus `Microsoft-Windows-WLAN-AutoConfig/Operational` (`8000`, `8001`, `8003`) and `Microsoft-Windows-NetworkProfile/Operational` (`10000`, `10001`). Watches `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings` via `RegNotifyChangeKeyValue` to detect manual proxy toggles.
- **Active tunnel reachability check:** Runs a lightweight TCP probe every 15 seconds only while VPN is `Connected`, the session is unlocked, the display is on, and not paused. Switches to 3-second probes on failure (triggering recovery after 3 consecutive failures, or 2 within 15 seconds of Cisco route/IP churn).
- **Atomic WinINET switching:** Uses `wininet.dll` `InternetSetOption` (`INTERNET_OPTION_PER_CONNECTION_OPTION` with `INTERNET_PER_CONNECTION_FLAGS_UI`, falling back to `INTERNET_PER_CONNECTION_FLAGS`), followed by `INTERNET_OPTION_SETTINGS_CHANGED`, `INTERNET_OPTION_REFRESH`, and a `WM_SETTINGCHANGE` broadcast. This keeps `ProxyEnable`, `DefaultConnectionSettings`, and `SavedLegacySettings` in sync for browsers, Electron apps, and WinHTTP without modifying `ProxyServer` or `ProxyOverride`.
- **DNS cache bypass for short hostnames:** For unqualified proxy hostnames (no dots), queries `dnsapi.dll` `DnsQuery_W` with `DNS_QUERY_BYPASS_CACHE` using the active Cisco adapter's DNS suffix to avoid Windows `Dnscache` negative-caching after VPN reconnects.
- **Wi-Fi recovery guard rails:** Never resets Wi-Fi while the screen is locked (`WTSRegisterSessionNotification`), the display is off (`GUID_CONSOLE_DISPLAY_STATE`), wired Ethernet is active (ignoring virtual/VPN adapters), within 30 seconds of a manual Wi-Fi change, or during recovery backoff (20s, 45s, 90s).

</details>

<details>
<summary>Command-line options</summary>

Only one instance can run per user session (`Local\CiscoProxyGuard_SingleInstance`).

```powershell
# Override the auto-detected Windows proxy target (both --host and --port are required together)
CiscoProxyGuard.exe --host proxy.example.com --port 8080

# Sync proxy state immediately on startup
CiscoProxyGuard.exe --sync
```

Single-dash variants (`-host`, `-port`, `-sync`) are also accepted.

</details>

<details>
<summary>Building and testing from source</summary>

No Visual Studio or .NET SDK is required, only Windows' built-in `.NET Framework 4.x` compiler (`csc.exe`).

```powershell
# Compile dist\CiscoProxyGuard.exe and run the offline C# test suite (uses an isolated registry key)
.\build.ps1 -Test

# Install from your local src\ folder instead of downloading from GitHub (add -Force to overwrite the same version)
.\install.ps1
```

Project layout:

```text
src/
  AssemblyInfo.cs      Assembly metadata and version
  app.manifest         asInvoker (no admin), Windows 10/11 compatibility, DPI awareness
  GuardCore.cs         Pure C# parsers and state machine (no OS dependencies)
  WindowsAdapters.cs   WinINET API, DNS cache-bypass probe, netsh WLAN, EventLogWatcher host
  TrayUi.cs            Taskbar tray dot, flyout status card, WTS and power hooks
  Program.cs           Single-instance entry point, Startup shortcut helper, rotating log
tests/
  GuardCoreTests.cs    Offline C# unit and isolated-registry contract tests
build.ps1              Local compiler and test runner
install.ps1            Installer and updater (local or remote source)
uninstall.ps1          Clean uninstaller
```

</details>

<details>
<summary>Logs and troubleshooting</summary>

Activity logs are written to:

```text
%LOCALAPPDATA%\CiscoProxyGuard\watcher.log
```

The log trims automatically to the last 250 lines whenever it exceeds 512 KB. You can open it directly from the tray card (`Logs`) or the right-click menu (`Open Log File`). Before sharing logs publicly, redact any Wi-Fi network names (SSIDs) or internal proxy hostnames.

</details>

## License

MIT. See [LICENSE](LICENSE).
