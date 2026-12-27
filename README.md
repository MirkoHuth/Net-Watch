# Net Watch

**See which program on your Windows PC talks to whom, get warned when something looks odd, and manage Windows Firewall rules in plain sentences.**

[Deutsche Anleitung](LIESMICH.md) · [Build from source](#build-from-source) · [Privacy](#privacy) · Sister apps: [File Watch](https://github.com/MirkoHuth/File-Watch), [Process Watch](https://github.com/MirkoHuth/Process-Watch), [LAN Watch](https://github.com/MirkoHuth/LAN-Watch), [Defender Watch](https://github.com/MirkoHuth/Defender-Watch)

![Live view: programs on the left, their destinations on the internet and in the home network on the right](docs/screenshots/live.png)

*All screenshots show the built-in demo mode with made-up data.*

## Features

- **Live view:** every program and the destinations it is connected to, updated in real time
- **Names instead of numbers:** host, operator, country and purpose of each connection, looked up in a database inside the app
- **Alerts with explanations:** what happened, what it may mean and which action fits
- **Firewall rules as sentences:** "Block this program outbound to any destination permanently"
- **Lockdown:** cut the PC off the internet with one click
- **History:** data use per hour or day, by program and destination, with CSV export
- **One file:** a single EXE, no installation, light and dark theme

## Screenshots

| Connections | Programs |
|---|---|
| ![Connections grouped by program](docs/screenshots/conns.png) | ![Programs with signature and data use](docs/screenshots/apps.png) |
| **World map** | **Firewall** |
| ![World map of destination countries](docs/screenshots/map.png) | ![Firewall rule written as a sentence](docs/screenshots/firewall.png) |
| **Alerts** | **History** |
| ![Alerts with explanation and actions](docs/screenshots/alerts.png) | ![Data use over time](docs/screenshots/usage.png) |

<details>
<summary>Dark theme</summary>

![Live view in the dark theme](docs/screenshots/live-dark.png)

</details>

## Getting started

You need 64-bit Windows 10 or 11 with the Microsoft Edge WebView2 runtime, which Windows 11 already includes.

1. Get `NetWatch.exe` from the [Releases page](https://github.com/MirkoHuth/Net-Watch/releases), or [build it yourself](#build-from-source).
2. Start it and confirm the administrator prompt. Net Watch needs these rights to measure traffic per program and to change firewall rules.

The EXE is not signed, so Windows SmartScreen may warn on first start.

To look around without touching your PC, start the demo:

```
NetWatch.exe --demo
```

Closing the window keeps Net Watch running in the notification area. To quit, right-click its icon.

## What it warns about

- New programs, and programs with a missing or invalid signature
- Processes disguised as system processes
- Unusual ports, port scans and network scans
- Regular check-ins at a fixed interval, and unusually large uploads
- Access from the internet and newly opened ports
- A disabled firewall, or rules changed by someone else
- A changed hardware address of the router
- Many failed name lookups
- Contact with reported addresses (optional blocklist, off by default)

Net Watch spends its first 30 minutes learning which programs are normal on your PC.

## Limits

- Net Watch is **not a virus scanner**. It sees who talks to whom, not what is said.
- Some browsers resolve names themselves. You then see the operator instead of the website. Turning on "Read server names from TLS" in Settings helps.
- Countries show where a network is registered, not where the server stands.
- "Open ports" is an estimate based on firewall rules. Net Watch cannot see what your router forwards.
- If another security product replaces the Windows Firewall, rules made in Net Watch have no effect.

## Firewall changes

- Rules made here are named "Net Watch: …", are visible in Windows Firewall and stay active when Net Watch is closed.
- Rules from other programs can be switched on and off, but not deleted.
- Before the first change of each day, Net Watch saves all rules as a `.wfw` backup in its data folder.
- Lockdown **stays active after a restart** until you turn it off.

## Privacy

Net Watch sends no usage data. Everything it records stays in `%LOCALAPPDATA%\NetWatch`. It goes online only for reverse name lookups, which you can turn off, and to download the optional [FireHOL](https://github.com/firehol/blocklist-ipsets) blocklist.

## Build from source

You need [Go](https://go.dev/dl/) 1.26 or later. No C compiler is required, and all libraries are included.

```
cd quellcode
build.bat
```

This runs the tests and writes `NetWatch.exe` to the main folder.

On Linux or macOS, `go run .` in `quellcode` serves the interface with demo data at `http://127.0.0.1:8077`.

| Path | Contents |
|---|---|
| `quellcode/ui/` | Interface (HTML, CSS, JavaScript) |
| `quellcode/engine.go` | Core |
| `quellcode/detect.go` | Detection and alerts |
| `quellcode/rules.go` | Firewall rules |
| `quellcode/win_*.go` | Windows integration |
| `quellcode/third_party/` | Included libraries |

Code comments are in German.

## License

[MIT](LICENSE). The libraries in `quellcode/third_party/` keep their own licenses: go-webview2 (MIT), go-ole (MIT), go-winloader (ISC), golang.org/x/sys (BSD) and the Microsoft WebView2 loader (BSD style).

Network data comes from [ip-location-db](https://github.com/sapics/ip-location-db) (PDDL), the map from [Natural Earth](https://www.naturalearthdata.com/) (public domain).
