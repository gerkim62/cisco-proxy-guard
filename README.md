# Cisco Proxy Guard

[![Build & Test](https://github.com/gerkim62/cisco-proxy-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/gerkim62/cisco-proxy-guard/actions/workflows/ci.yml)
![Windows 10 / 11](https://img.shields.io/badge/Windows-10%20%2F%2011-0078D4)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

Stops Cisco VPN from breaking your internet when you reconnect or work on a mobile hotspot. It sits in your Windows taskbar tray, turns your manual Windows proxy off while Cisco connects or reconnects, turns it back on once the proxy responds, and resets frozen Wi-Fi hotspot sessions automatically.

## Install

Works on Windows 10 and 11 with Cisco Secure Client 5.x or AnyConnect 4.x. No admin rights required.

1. **Open PowerShell:** Press `Win + X` and select **Terminal** or **Windows PowerShell** (or search **PowerShell** in the Start menu).
2. **Paste and press Enter:**

   ```powershell
   irm https://raw.githubusercontent.com/gerkim62/cisco-proxy-guard/main/install.ps1 | iex
   ```

3. **Confirm it is running:** Wait a few seconds for `installed and running!`, then look for the colored dot near the clock in your bottom-right taskbar. If you do not see it, click the `^` (**Show hidden icons**) arrow and drag the dot onto the taskbar to keep it visible.

**To update later:** Re-run the exact same command. It checks your installed version first and only rebuilds when a newer version is available.

## What it fixes

- **Cisco reconnect stalls:** Turns Windows proxy off while Cisco is connecting or reconnecting, then turns it back on only after the proxy actually responds.
- **Frozen mobile hotspots:** If Wi-Fi stays connected while a phone hotspot drops data and Cisco hangs, it turns proxy off, resets Wi-Fi, waits for Cisco to reconnect, and turns proxy back on (without ever touching wired Ethernet).
- **Stays out of your way:** Never edits your proxy address, bypass list, or PAC settings, and automatically steps aside if you change Windows proxy settings or switch Wi-Fi networks yourself.

## Using the tray icon

### Everyday actions

- **Proxy stuck right now?** Left-click the tray dot and click `Check` to test your proxy live and recover if Cisco is stuck. You can also right-click for `Reset Wi-Fi Now` or `Refresh Proxy Only`.
- **Pause or take manual control:** Left-click and switch `Auto-proxy` off (or right-click and pick `Pause Auto-proxy`). You can also toggle Windows proxy settings directly; the app steps aside automatically until you click `Resume` or Cisco connects or disconnects.
- **Status, logs, startup, or exit:** Hover over the dot for a quick tooltip, or left-click for the status panel (shows your active Wi-Fi or Ethernet connection, `Logs`, and a 2-click power icon to confirm `Exit?`). Right-click to see the installed version, toggle `Start with Windows`, or pick `Open Log File` / `Close App` (closing leaves your current proxy untouched).

### What the dot colors mean

| Dot | Status panel | What it means | Button |
| --- | --- | --- | --- |
| 🟢 Green | **Proxy On**<br>`Cisco connected` or `Office network` | Proxy is on and reachable | `Check` |
| ⚪ Gray | **Proxy Off**<br>`Cisco disconnected` | VPN is disconnected; direct internet | `Check` |
| 🔵 Blue | **Proxy Off**<br>`Turning proxy off...`, `Resetting Wi-Fi...`, or `Cisco reconnecting...` | Recovery in progress (`Proxy` · `Wi-Fi` · `Cisco` · `On`) | `Working...` |
| ⚪ Gray | **Proxy Off**<br>`Waiting for Cisco sign-in` | Waiting over 25s for Cisco login or MFA | `Reset Wi-Fi` |
| 🔴 Red | **Cisco Stuck**<br>`Reset Wi-Fi to unstick` | VPN shows connected, but the proxy is unreachable | `Reset Wi-Fi` |
| 🟠 Amber | **Paused**<br>`Not watching Cisco` | Auto-proxy is paused, or your proxy mode is unsupported | `Resume` |
| 🟣 Indigo | **Proxy Off** / **Proxy On**<br>`Set by you · Paused` | You toggled Windows proxy yourself; resumes on `Resume` or next VPN connect/disconnect | `Resume` |

## Safe for work laptops

- **Built locally, no admin, no SmartScreen:** Downloads 5 plain-text C# source files and `app.manifest` from this repo and compiles `CiscoProxyGuard.exe` locally with Windows' built-in `.NET Framework 4.x` compiler (`csc.exe`) in `%LOCALAPPDATA%\CiscoProxyGuard\`. (Note: while local compilation avoids SmartScreen download warnings, strict corporate EDR/AppLocker policies may still review locally compiled executables.)
- **Private and offline:** Makes zero telemetry, analytics, or cloud calls in the background. After install, it only checks whether your own configured proxy is reachable.
- **Never alters your proxy config:** Only flips Windows' proxy on/off switch. It never changes your proxy address, bypass list, or PAC URL, and it auto-pauses on startup if your PC uses a PAC-only, loopback, unconfigured, or Group Policy locked proxy.

## Uninstall

Run in **PowerShell** to stop Cisco Proxy Guard and remove its app folder and Startup shortcut. Your current Windows proxy settings are left untouched.

```powershell
irm https://raw.githubusercontent.com/gerkim62/cisco-proxy-guard/main/uninstall.ps1 | iex
```

## Technical details

<details>
<summary>Installer details and force reinstall</summary>

1. Checks your installed version against `AssemblyFileVersion` first. If already up to date, it skips rebuilding and starts the app if it is closed.
2. Downloads the 5 C# source files and `app.manifest`, compiles `CiscoProxyGuard.exe` locally with Windows' built-in `.NET Framework 4.x` compiler (`csc.exe`) in `%LOCALAPPDATA%\CiscoProxyGuard\`, and swaps the binary cleanly when updating.
3. Creates a user-level Startup shortcut at `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\CiscoProxyGuard.lnk`.

To force a reinstall of the same version:

```powershell
$env:CPG_FORCE="1"; irm https://raw.githubusercontent.com/gerkim62/cisco-proxy-guard/main/install.ps1 | iex
```

</details>

<details>
<summary>How it works under the hood</summary>

- **Event-driven watchers:** Subscribes to Cisco VPN Event ID `3020` and tunnel/route disruption events (`2016`, `2026`, `2046`, `2070`, `2071`) on `Cisco Secure Client - AnyConnect VPN` (5.x) and `Cisco AnyConnect Secure Mobility Client` (4.x), plus `WLAN-AutoConfig/Operational` (`8000`, `8001`, `8003`), `NetworkProfile/Operational` (`10000`, `10001`), and `RegNotifyChangeKeyValue` on `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`.
- **Active tunnel reachability check:** Probes the proxy over TCP every 8 seconds (2.0-second timeout) only while VPN is `Connected`, the session is unlocked, the display is on, and auto-proxy is active (not paused or manually overridden). Switches to 1.5-second fast confirms on failure (triggering recovery after 3 failures, or 2 within 15 seconds of Cisco disruption events).
- **Atomic WinINET switching:** Calls `wininet.dll` `InternetSetOption` (`INTERNET_OPTION_PER_CONNECTION_OPTION` with `INTERNET_PER_CONNECTION_FLAGS_UI`, fallback `INTERNET_PER_CONNECTION_FLAGS`), `INTERNET_OPTION_SETTINGS_CHANGED`, `INTERNET_OPTION_REFRESH`, and a dirty-coalesced asynchronous `WM_SETTINGCHANGE` broadcast so hung desktop windows never delay toggles and rapid OFF/ON updates are never dropped. Keeps `ProxyEnable`, `DefaultConnectionSettings`, and `SavedLegacySettings` in sync without touching `ProxyServer` or `ProxyOverride`.
- **TTL-respecting DNS with negative-cache bypass:** Resolves both short hostnames and FQDNs using Windows' own `Dnscache` (`DNS_QUERY_STANDARD`, respecting corporate DNS TTL and OS network flushes) first, escalating to `DNS_QUERY_BYPASS_CACHE` only on miss or TCP failure under a strict wall-clock timeout cap.
- **Safety and guard rails:** Auto-pauses on startup for PAC-only, loopback (`127.0.0.1`, `localhost`, `::1`, `0.0.0.0`), Group Policy locked, or unconfigured proxies. Never resets Wi-Fi while the screen is locked, display is off, wired Ethernet is active (ignoring virtual adapters), within 30s of a manual Wi-Fi change, or during backoff (20s, 45s, 90s).

</details>

<details>
<summary>Command-line options</summary>

Only one instance can run per user session (`Local\CiscoProxyGuard_SingleInstance`).

```powershell
# Override the auto-detected proxy target (both --host and --port are required together)
CiscoProxyGuard.exe --host proxy.example.com --port 8080

# Sync proxy state immediately on startup
CiscoProxyGuard.exe --sync
```

Single-dash variants (`-host`, `-port`, `-sync`) are also supported.

</details>

<details>
<summary>Build and test from source</summary>

Requires only Windows' built-in `.NET Framework 4.x` compiler (`csc.exe`):

```powershell
# Compile dist\CiscoProxyGuard.exe and run the offline C# test suite (uses an isolated registry key)
.\build.ps1 -Test

# Install from your local src\ folder (add -Force to overwrite the same version)
.\install.ps1
```

Project layout:

```text
src/
  AssemblyInfo.cs      Assembly metadata and version
  app.manifest         asInvoker (no admin), Windows 10/11 compatibility, DPI awareness
  GuardCore.cs         Pure C# parsers and state machine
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

Activity logs are written to `%LOCALAPPDATA%\CiscoProxyGuard\watcher.log` and rotate automatically to `watcher.log.1` whenever the file exceeds 512 KB. Open them from the tray card (`Logs`) or right-click menu (`Open Log File`). Redact any Wi-Fi names (SSIDs) or internal proxy hostnames before sharing logs publicly.

</details>

## License

MIT. See [LICENSE](LICENSE).
