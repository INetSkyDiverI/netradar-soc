<p align="center"><img src="docs/cover-en.jpg" alt="NetRADAR SOC: real-time network monitoring" width="100%"></p>

<h1 align="center">NetRADAR SOC 3.1</h1>

<p align="center"><b>See who is on your network, spot scans and intrusions, know what to do.</b></p>

<p align="center">
<img alt="Windows 10%20%7C%2011" src="https://img.shields.io/badge/Windows-10%20%7C%2011-35ffa8?style=for-the-badge&labelColor=06120f">
<img alt="macOS 11%2B" src="https://img.shields.io/badge/macOS-11%2B-5fe4ff?style=for-the-badge&labelColor=06120f">
<img alt="Linux deb%20%7C%20arch%20%7C%20slackware" src="https://img.shields.io/badge/Linux-deb%20%7C%20arch%20%7C%20slackware-ffc14d?style=for-the-badge&labelColor=06120f">
<img alt="Python 3.9%2B" src="https://img.shields.io/badge/Python-3.9%2B-b98cff?style=for-the-badge&labelColor=06120f">
<a href="LICENSE"><img alt="license MIT" src="https://img.shields.io/badge/license-MIT-35ffa8?style=for-the-badge&labelColor=06120f"></a>
</p>

<p align="center"><a href="README.md">Italiano</a> · <a href="#getting-started">Getting started</a> · <a href="#detection-matrix">What it detects</a></p>

<p align="center"><img src="docs/radar.gif" alt="The device radar at work" width="100%"></p>

## What it does

| | |
|---|---|
| 📡 **Device radar** | Who is connected, with icon, colour and latency |
| 🛡️ **Detection** | Nmap scans, SSH brute force, DoS, ARP spoofing, DNS tunneling |
| 🌍 **Map** | Country of origin, using a local database |
| 📈 **Dashboard** | Attack trends from one hour to 30 days |
| 🔒 **Privacy** | Your data stays on your computer |

## Screenshots

<table>
<tr>
<td width="50%" valign="top"><a href="docs/map.webp"><img src="docs/map.webp" alt="Attack map"></a><br><b>Attack map</b><br>Which countries hostile connections come from.</td>
<td width="50%" valign="top"><a href="docs/dashboard.webp"><img src="docs/dashboard.webp" alt="Dashboard"></a><br><b>Dashboard</b><br>Nmap, SSH, anomalies, DoS and the 10 most common attacks.</td>
</tr>
<tr>
<td width="50%" valign="top"><a href="docs/scheda.webp"><img src="docs/scheda.webp" alt="Who it is and what to do"></a><br><b>Who it is and what to do</b><br>Every address explained in plain words, with countermeasures.</td>
<td width="50%" valign="top"><a href="docs/events.webp"><img src="docs/events.webp" alt="Event archive"></a><br><b>Event archive</b><br>Search, filters, export and PCAP file analysis.</td>
</tr>
<tr>
<td width="50%" valign="top"><a href="docs/wifi.webp"><img src="docs/wifi.webp" alt="Wi-Fi inventory"></a><br><b>Wi-Fi inventory</b><br>Nearby networks, security and signal. It never connects to any.</td>
<td width="50%" valign="top"><a href="docs/settings.webp"><img src="docs/settings.webp" alt="Settings"></a><br><b>Settings</b><br>Alerts, sounds and detection thresholds.</td>
</tr>
</table>

<p align="center"><sub>All images use demo data: addresses, devices and networks are made up. The program interface is in Italian.</sub></p>

---

**Made by Armando Grossi · 2026**

A **defensive** network monitoring platform: passive packet analysis, scan and attack detection, device radar,
Wi-Fi inventory. Use it only on networks you own or are authorised to monitor.

Python (standard library only) + local web interface. The same code runs on Windows, Linux and macOS (the latter not yet tested on a Mac).
The interface, the command-line messages and the Windows installer are in Italian.

## New in 3.4

- **Radar:** the sweep is now a single thin, crisp bar with a phosphor trail that fades out smoothly.
- **Startup:** the «Armando Grossi» signature is written letter by letter as you move the mouse; if the mouse stays still it completes by itself.

## New in 3.1

- **Dashboard:** one live chart for each of the 10 attacks, each with its own colour.
- **Clear screen:** one button resets what you see; the event archive stays.
- **Charts:** one per row; the one detecting something moves to the top and grows.
- **Fewer false positives:** replies from TVs and phones and video traffic no longer count as scans or DoS.
- **What to do:** ready-made commands for Windows, Linux or macOS.
- **Location:** more accurate detection; you can also paste a Google Maps link.
- **Linux:** sensor badges are no longer redrawn every second.

## Getting started

**Windows** — run the installer, or `python -m netradar` from the source.
Packet capture needs [Npcap](https://npcap.com) (also installed by Nmap). Without it, devices, Wi-Fi and the archive
still work. Windows may require location services for Wi-Fi scanning.

**Debian 12 / Ubuntu 22.04 or later**

```
sudo apt install ./netradar-soc_3.4.0_all.deb
netradar-soc                      # unprivileged: devices and archive, no capture
sudo netradar-soc --no-browser    # with capture: open the printed address in your browser (as a normal user)
```

**Arch Linux**: `sudo pacman -U netradar-soc-3.4.0-1-any.pkg.tar.xz`

**Slackware 15.0 or current**: `installpkg netradar-soc-3.4.0-noarch-1.txz` (as root). For network access, `chmod +x /etc/rc.d/rc.netradar-soc`.

**macOS 11 or later** (not yet tested on a Mac): install Python 3.9+, unzip the package and drag the app into
Applications. The app is unsigned, so allow it on first launch. For packet capture, open `Avvia con cattura.command`.

Wi-Fi scanning on Linux needs NetworkManager or `iw` (as root). The SSH log is read from `/var/log/auth.log`
or `journalctl` (root, or the `adm` / `systemd-journal` groups).

Options: `--interface NAME`, `--no-capture`, `--authlog FILE`, `--pcap FILE` (offline analysis), `--data DIR`, `--port N`.

## Architecture

```
capture.py (Npcap / AF_PACKET / libpcap) -> packets.py -> engine.py -> store.py (SQLite)
authlog.py (SSH log) -------------------------------------^           |
wifi.py, hostscan.py, sysinfo.py -> app.py -> server.py (127.0.0.1) -> web/ (radar, dashboard, audio)
```

Security: by default the server listens on `127.0.0.1` only, every API call needs a random session token, the `Host`
header is checked, and data taken from the network is always shown as text and neutralised in CSV exports.

Data: `%LOCALAPPDATA%\NetRadarSOC` (Windows), `~/.local/share/netradar-soc` (Linux),
`~/Library/Application Support/NetRadarSOC` (macOS). Retention is configurable.

## Detection matrix

"Live" = verified with real Nmap 7.98 against a Windows PC (loopback). "Synth." = verified with synthetic traffic.

### Reliable detection (direct signature)

| Technique | Clue | Verified |
|---|---|---|
| SYN scan | SYN without handshake, window 1024-4096 and MSS only | live |
| FIN, NULL, Xmas | flag combinations impossible in normal traffic | live |
| SCTP INIT / COOKIE-ECHO | chunks on many ports | live (INIT), synth. |
| IP protocol scan | many different IP protocols | live |
| OS fingerprinting | set of anomalous probes | live |
| NSE (HTTP scripts) | Nmap User-Agent / paths | live |
| Failed SSH logins, spraying, success after failures | **system log** | synth. |
| Malformed packets | format violation | live |

### Probabilistic detection (thresholds, to be checked)

| Technique | Limit | Verified |
|---|---|---|
| Connect scan | looks like an application trying many ports | live |
| Maimon, UDP | depend on the target's replies | live |
| Version detection | certain only with characteristic probes | live |
| Horizontal, slow, intermittent scans | port/host/time thresholds | synth. |
| Distributed, decoy, spoofed | correlation between sources | synth. |
| Fragmentation (`-f`) | on Windows loopback only the first fragment arrives | live (alert), synth. (reassembly) |
| Ping / ARP / host discovery | legitimate software does it too | synth. |
| SSH attempts seen on the network | repeated connections, failure **unknown** | synth. |
| SYN/UDP/ICMP flood, DoS/DDoS | depends on thresholds | synth. |
| DNS tunneling, NXDOMAIN, beaconing, lateral movement, exfiltration | heuristics; updates and backups can look similar | synth. |
| ARP spoofing / IP spoofing | device changes and DHCP cause false alarms | synth. |
| Statistical and ML anomalies (`UNKNOWN ANOMALY`) | after the learning period | statistics synth.; ML not evaluated on real data |

### Indistinguishable from the network alone

- ACK scan and Window scan (they are the same packets).
- SYN and Connect scan when every port is closed.
- Idle scan: only the "zombie" host is visible.
- Content and outcome of encrypted sessions (SSH, TLS).
- Traffic between other devices on a switched or Wi-Fi network (needs a mirror port or TAP).

## Learning and false positives

- The baseline is built during the first 30 minutes; statistical and ML events stay off.
- Suspicious traffic is kept out of the baseline (5-minute quarantine after an alert).
- Marking a false positive suppresses that type/source/destination combination, and can be undone.
- Thresholds only change by hand; every save is a version you can restore.
- Risk (0-100) and confidence are **heuristics**, not calibrated probabilities.
- Activity started by this PC (including your own Nmap scans) is recorded as INFORMATION.

## Tests and builds

```
python -m unittest discover -s tests     # engine, parsers, archive, API, PCAP, logs, performance
python tools/nmap_check.py               # real Nmap against this PC
python tools/ui_check.py                 # interface in headless Edge
python build.py deb                      # Debian and Ubuntu package
python build.py arch slackware           # Arch Linux and Slackware packages
python build.py macos                    # macOS app (zip, needs Python 3.9+)
python build.py exe                      # Windows executable (needs PyInstaller)
```

## Alerts, dashboard and radar

- **Alerts** (Settings): choose the severity you are alerted from, how often the same alarm repeats and which categories to mute. This only affects pop-ups and sounds; detection is unchanged.
- **Dashboard**: one live chart for each of the 10 recognised attacks (10 minutes to 30 days); click a card to open the latest event and its countermeasures.
- **Attack map**: country of Internet sources from a local database. "Detect position" uses the system location service only when you press it (the browser sends nearby Wi-Fi networks to its provider); you can type coordinates instead.
- **Radar**: drag systems with the mouse and their position is remembered. Sources of scans, SSH attacks, DoS or anomalies flash red.

## License

Code released under the [MIT license](LICENSE). Third-party parts keep their own: [IP Geolocation by DB-IP](https://db-ip.com) (CC BY 4.0), Natural Earth borders (public domain), Kenney sound effects (CC0).
