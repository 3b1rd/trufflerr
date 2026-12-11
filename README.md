# Trufflerr

<p align="center">
  <strong>A compact, button-driven passive Wi-Fi and Ethernet packet capture appliance for Linux and Raspberry Pi.</strong>
</p>

<p align="center">
  <img alt="Platform" src="https://img.shields.io/badge/platform-Linux-informational?logo=linux&logoColor=white">
  <img alt="Language" src="https://img.shields.io/badge/language-Go-00ADD8?logo=go&logoColor=white">
  <img alt="Architecture" src="https://img.shields.io/badge/target-ARMv6%20%7C%20ARMv7%20%7C%20ARM64-success">
  <img alt="Capture" src="https://img.shields.io/badge/capture-Wi--Fi%20%2B%20Ethernet-blue">
  <img alt="License" src="https://img.shields.io/badge/license-MIT-blue.svg">
  <img alt="Release" src="https://img.shields.io/badge/release-0.0.0.3-orange">
</p>

Trufflerr turns a small Linux device into a self-contained, passively operated packet-capture appliance. It supports **802.11 monitor-mode capture** from compatible Wi-Fi adapters and **Ethernet frame capture** from wired network interfaces. Captures are saved as **PCAPNG**, while the compact LCD interface provides capture controls, interface settings, packet inspection, and storage management.

The project is designed for small systems such as the **Raspberry Pi Zero (ARMv6)**, while remaining buildable for other Linux architectures.

> **Authorized use only:** Trufflerr is a passive capture and inspection tool. Use it only on networks and radio environments you own or are explicitly authorized to monitor. Captures may contain sensitive or personal information. Handle, retain, and share capture files accordingly.

---

## Highlights

- **Dual capture modes** — select a Wi-Fi monitor interface or a standard Ethernet interface at startup.
- **Explicit capture start** — booting the service does not start a recording. The device waits in an idle/ready state until the operator starts capture.
- **Safe file lifecycle** — pause and resume, flush and close the current PCAPNG, then start a separate file without overwriting earlier recordings.
- **Wi-Fi support** — monitor-mode setup, radiotap capture, channel hopping, and optional kernel-side 802.11 frame-class filters.
- **Ethernet support** — Linux `AF_PACKET` raw-socket capture, socket-level promiscuous membership request, Ethernet PCAPNG link type, and Ethernet II/VLAN-aware packet inspection.
- **Protocol inspection** — best-effort classification for TCP, UDP, DNS, HTTP-by-port, TLS-by-port, ICMP, ARP, EAPOL, LLDP, DHCP, and NTP.
- **Ethernet device index** — rate-limited MAC/IP/vendor observations are stored in SQLite and associated with capture files; the PCAPNG remains the lossless record.
- **Live analyzer** — protocol counters, recent packet list, latest-packet details, MAC/IP/port information, VLAN ID, and HEX/ASCII preview.
- **Network overview** — Wi-Fi mode summarizes observed access points; Ethernet mode summarizes unique unicast MAC addresses and the latest decoded frame.
- **Rotatable LCD and controls** — persistent 0°/90°/180°/270° software display rotation with matching directional joystick navigation on both the startup selector and main menu.
- **Startup splash** — show the Trufflerr Gopher artwork for 1.5 seconds, followed by a 0.5-second black screen before interface selection; this can be disabled under **System → Startup splash**.
- **Service/process restart** — use **System → Restart** with double confirmation, or double-press KEY3 within three seconds. When this process is managed by `trufflerr.service`, systemd performs the restart. Otherwise, Trufflerr starts a replacement process and gracefully exits the current one after flushing and closing the capture.
- **Confirmed interface restart** — change the selected interface under **Network → Interface**, then press the joystick center twice within three seconds. Trufflerr uses systemd when this process is managed by the unit, or performs a graceful self-restart otherwise. This restart consumes a one-time selector bypass; the next normal boot shows the selector again.
- **Color themes** — Teal, Green, Amber, and Blue palettes, applied consistently to the startup interface selector and main menu.
- **PCAPNG output** — uniquely named captures include the timestamp and active interface (for example, `261211_2115_wlan0.pcapng`) and are stored under `pcapng/`; exports preserve the original filename in `pcapng/exports/`.
- **Vendor indexing** — OUI lookups and flat per-vendor `.conf` capture indexes help organize collected data.
- **Unattended boot** — an optional systemd service restores saved preferences without automatically starting a recording.
- **ARMv6 cross-build** — build on a regular Linux PC for Raspberry Pi Zero-class hardware.

## Release status

**Version:** `0.0.0.3`  
**Release type:** `Feature update`  
**Release date:** `December 11, 2026`  
**Author:** `3b1rd`

Version `0.0.0.3` adds selectable LCD rotation, orientation-aware joystick navigation, confirmed restart controls with a systemd/self-relaunch fallback, and the first integrated Ethernet capture path alongside the existing Wi-Fi monitor-mode workflow. Ethernet support is an initial implementation: it captures raw frames and adds best-effort L2/L3/L4 inspection, but it does not attempt to decode encrypted payloads or replay saved captures.

Hardware-specific behavior (ST7789 orientation, rotated joystick navigation, GPIO/SPI, systemd restart, raw sockets, Ethernet adapter drivers, and switch visibility) must be validated on the target device.

## Hardware and software

### Hardware

- Raspberry Pi or another Linux SBC/PC.
- For Wi-Fi capture: a Wi-Fi adapter and driver that support monitor mode and radiotap capture.
- For Ethernet capture: a wired NIC exposed as an Ethernet (`ARPHRD_ETHER`) interface by Linux.
- Optional Waveshare 1.3-inch LCD HAT (ST7789-class display with GPIO joystick/buttons).
- A suitable power supply and storage medium.

A USB Wi-Fi adapter is preferred by default when both Wi-Fi and Ethernet interfaces are available. An explicitly saved interface always takes precedence. For switched Ethernet networks, a normal access port generally exposes traffic delivered to or sent by that port plus broadcast/multicast traffic. To observe other hosts' unicast traffic, use a configured SPAN/mirror port or another authorized network tap; promiscuous mode on the device cannot override switch forwarding decisions.

### Operating system

- Linux with access to `/sys/class/net` and `AF_PACKET` raw sockets.
- `ip` from **iproute2** and `iw` from **iw** for Wi-Fi monitor-mode setup. Ethernet mode does not put the wired interface into monitor mode or use `iw`.
- Root privileges, or carefully configured equivalent capabilities, for raw packet capture and Wi-Fi monitor-mode changes. GPIO/SPI access is required for the LCD HAT.
- Go `1.27.4` or newer for building from source, as declared in `go.mod`.

The executable is statically linked when built with the ARMv6 target below (`CGO_ENABLED=0`). Runtime system tools `ip` and `iw` are needed for Wi-Fi capture setup; Ethernet mode does not use them.

## Build

### Native Linux build

From the repository root:

```sh
make test
make vet
make build
```

The executable is written to:

```text
build/trufflerr
```

### Raspberry Pi Zero / ARMv6 build

Build on an x86-64 Linux PC for a 32-bit ARMv6 Raspberry Pi:

```sh
make test
make build-armv6
```

Equivalent explicit command:

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=6 \
  go build -trimpath -ldflags="-s -w" \
  -o build/trufflerr ./cmd/trufflerr
```

Verify the output before copying it to the Pi:

```sh
file build/trufflerr
```

The result should be an **ELF 32-bit LSB executable, ARM**. Do not use an `amd64` or `arm64` binary on an `armv6l` device.

Other common targets can be built with the Go environment variables:

| Target | Go settings |
|---|---|
| Linux x86-64 | `GOOS=linux GOARCH=amd64` |
| Raspberry Pi Zero / Pi 1 | `GOOS=linux GOARCH=arm GOARM=6` |
| 32-bit ARMv7 | `GOOS=linux GOARCH=arm GOARM=7` |
| 64-bit ARM | `GOOS=linux GOARCH=arm64` |

## Install on the device

Copy the ARMv6 executable to the Raspberry Pi, then run:

```sh
chmod +x build/trufflerr
sudo install -m 0755 build/trufflerr /usr/local/bin/trufflerr
sudo /usr/local/bin/trufflerr
```

For a managed, automatically started installation on a device where you build natively, run:

```sh
make build
sudo make install
```

When you cross-build on a PC, copy the resulting executable to the device as `build/trufflerr`, then install that existing binary without rebuilding it:

```sh
sudo make install-prebuilt
```

The installer places the application in `/opt/trufflerr`, creates `/var/lib/trufflerr` for runtime data, and enables `trufflerr.service`. Installing the unit is recommended for automatic boot startup, but it is no longer required for the in-app Restart actions: a manually launched binary can gracefully restart itself.

Useful service commands:

```sh
sudo systemctl status trufflerr
sudo systemctl restart trufflerr
sudo journalctl -u trufflerr -f
```

Remove the service while keeping capture files and settings:

```sh
sudo ./deploy/uninstall-service.sh
```

## First boot and interface selection

When the LCD HAT is enabled, Trufflerr displays the optional startup splash, then a **Select Interface** screen. Each entry is marked as Wi-Fi or Ethernet. A saved Wi-Fi interface is highlighted first. A saved Ethernet interface is deliberately ignored for the automatic timeout choice when Wi-Fi is available; Trufflerr then prefers a USB Wi-Fi adapter, another Wi-Fi adapter, and finally Ethernet. The operator can still manually select Ethernet in the startup menu.

- **UP / DOWN** — move through the available Wi-Fi and Ethernet interfaces.
- **RIGHT / joystick press / KEY1** — confirm the highlighted interface.
- If no input is received, the highlighted interface is automatically selected after the startup timeout. When the previously saved interface is Ethernet and Wi-Fi is available, the timeout default is the system-preferred Wi-Fi interface; Ethernet remains available for manual selection.

LCD rotation supports 0°, 90°, 180°, and 270°. The framebuffer is rotated in software while the ST7789 controller stays at the panel’s known-good native mapping. Directional joystick inputs are remapped to the same logical orientation, including on the startup interface selector; center press and KEY1/KEY2/KEY3 remain physical-button actions. In **System**, **Restart** requires a second confirmation. KEY3 is also a restart shortcut and requires two presses within the confirmation window. When this process is the main process of the active `trufflerr.service` unit, a restart uses systemd’s normal stop path. When the binary is launched manually (or the unit is not managing this process), it starts a replacement process that waits until the current process has flushed and closed the active PCAPNG file before opening the capture socket. Unlike an interface-change restart, a normal restart does not skip the next interface selector.

The selected interface and type are saved in `trufflerr.json`. The saved color theme and LCD rotation are applied before the startup sequence and selector are drawn, so the selector and main menu use the same appearance settings. A one-time selector bypass is used only for a confirmed in-app restart after an interface change, whether it is handled by systemd or the self-restart fallback; it is cleared as soon as the restarted process reads it. The next ordinary boot shows the interface selector as usual. On a headless boot, Trufflerr selects the same recommended default unless an explicit `-iface` is supplied.

Use `-mode=wifi` or `-mode=ethernet` to restrict the startup list to one capture type. Passing `-iface` explicitly skips the selector.

## Capture workflow

Trufflerr deliberately starts in an **idle** state; no PCAPNG recording begins until the operator starts capture.

1. The service discovers capture interfaces and uses the selected mode.
2. In Wi-Fi mode, Trufflerr configures the selected adapter for monitor mode and starts the channel hopper. In Ethernet mode, it binds an `AF_PACKET` socket to the selected wired interface and requests socket-level promiscuous membership.
3. The packet receiver is initialized. Wi-Fi socket BPF filters, when available, apply only to Wi-Fi monitor frames. Ethernet capture is not passed through those 802.11-specific filters.
4. The operator starts a recording from the LCD menu or by pressing **KEY1**.
5. Trufflerr creates a new uniquely named PCAPNG file and writes complete raw frames. Wi-Fi files use the radiotap link type; Ethernet files use the standard Ethernet link type.
6. The operator can pause/resume, or choose **Save & Stop** to flush and close the file. **New File** starts a separate recording.

A periodic flush and filesystem sync reduce the amount of data at risk during an unexpected power loss. A final flush and close are performed when the application receives SIGINT or SIGTERM.

## LCD controls

The main screen is organized into application-like folders:

| Folder | Contents |
|---|---|
| **Capture** | Start/pause/resume, Save Capture, New File, packet count and current-file start time |
| **Network** | Selected Wi-Fi/Ethernet interface; Wi-Fi channel preset and dwell time (not applicable to Ethernet) |
| **Filters** | 802.11 socket BPF filter settings; unavailable for Ethernet mode |
| **Analyzer** | ALL/TCP/UDP/DNS/HTTP/ICMP/ARP/EAPOL/LLDP/DHCP/NTP view filters, matched counts, recent Packet List, Latest Packet details, and Network Overview |
| **Appearance** | Color palette (Teal, Green, Amber, Blue) and LCD rotation (0°, 90°, 180°, 270°) |
| **Files** | Mini file manager: Save As export, PCAP files browser, clear current capture, storage usage and export directory |
| **System** | Startup splash toggle, confirmed application restart (also available through KEY3), Exit, and power-off actions |

Joystick and key behavior:

| Input | Action |
|---|---|
| UP / DOWN | Move through menu items |
| LEFT | Go back; on adjustable settings, decrease the value |
| RIGHT | Confirm/open; on adjustable settings, increase the value |
| Joystick press | Confirm/open selected item; press twice on **Network → Interface** to confirm an application restart after changing the selection |
| KEY1 | Start a new capture when idle; otherwise pause/resume capture |
| KEY3 | Press twice within three seconds to restart Trufflerr (systemd service when active, otherwise self-restart) |

Destructive or file-closing actions require a second confirmation. Changing the selected interface is saved immediately but does not change the active capture socket. To apply it, close the current capture file, change the selection in **Network → Interface**, then press the joystick center twice within three seconds. When this process is the main process of `trufflerr.service`, this requests `systemctl restart trufflerr.service`. Otherwise, Trufflerr starts a replacement instance and gracefully exits the current process. The restart skips the selector once and uses the newly saved interface; the next normal boot returns to the regular selector.

The **Files** tab acts as a small file manager. `Save As` copies a closed capture into `pcapng/exports/`; `PCAP files` browses captures in both `pcapng/` and `pcapng/exports/`; `Clear Capture` deletes only the current saved capture. `PCAP usage` includes files in both locations.

The Analyzer's protocol filter is a display/inspection filter only: it never removes packets from the PCAPNG file. Protocol identification is best-effort and based on available headers and common port numbers; it is not full application-payload dissection. Ethernet mode understands Ethernet II, up to four stacked VLAN tags, ARP, IPv4/IPv6, common IPv6 extension headers, TCP/UDP, ICMP/ICMPv6, EAPOL, LLDP, PPPoE, and MPLS EtherTypes. Common UDP ports are labelled as DNS, DHCP, or NTP. TCP ports 80/8080 are labelled HTTP and port 443 is labelled TLS; payloads are not decrypted or fully parsed. Original frame bytes remain in PCAPNG for later inspection in Wireshark.

## Command-line options

Run the executable with `-h` to list all available flags. Use `-version` to print the release version. Common examples:

```sh
./build/trufflerr -version
```

```sh
# Select a Wi-Fi or Ethernet interface explicitly
sudo ./build/trufflerr -iface wlan1
sudo ./build/trufflerr -iface eth0 -mode=ethernet

# Restrict interface discovery to Ethernet
sudo ./build/trufflerr -mode=ethernet

# Configure Wi-Fi channel hopping and dwell time
sudo ./build/trufflerr -mode=wifi -channels 1,6,11 -dwell 300ms

# Choose a custom settings file and enable the LCD
sudo ./build/trufflerr -config /var/lib/trufflerr/trufflerr.json -lcd=1

# Choose the output path for the first recording started from the UI
sudo ./build/trufflerr -out /data/session.pcapng
```

Explicit CLI flags take precedence over saved settings. `-out` is used for the first recording started during that process; later recordings use unique timestamped paths under `pcapng/`. Channel and dwell settings apply to Wi-Fi mode only.

## Data layout

By default, runtime data is stored relative to the process working directory. The systemd unit uses `/var/lib/trufflerr` as its working directory.

```text
/var/lib/trufflerr/
├── pcapng/                 # Timestamped PCAPNG capture files
├── pcapng/exports/         # Exported copies of closed captures
├── by-vendor/              # Flat per-vendor .conf capture indexes
├── trufflerr.db            # SQLite Wi-Fi and Ethernet metadata history
└── trufflerr.json          # Saved interface, radio/filter, appearance, and one-time restart settings
```

`by-vendor/` stores one flat `<Vendor>.conf` index file per vendor. These files list the PCAPNG filenames containing traffic for that vendor and the last recorded capture size; they do not contain duplicate packet data. Ethernet device observations are stored in the SQLite `devices` table with MAC address, best-known IP, OUI vendor, sighting count, timestamps, and associated capture path. Metadata sampling is rate-limited per MAC; PCAPNG remains the complete record. Older `by-vendor/<Vendor>/index.txt` folders are migrated to the flat `.conf` layout when Trufflerr starts.

Source tree:

```text
cmd/trufflerr/              # Application entry point
internal/app/               # Capture runtime, Ethernet/Wi-Fi parsing, LCD UI, settings
internal/storage/           # SQLite, OUI lookup, vendor indexes
  oui_data.tsv              # Embedded OUI vendor database
tools/fetch_oui/            # OUI data update utility
tools/genfont.py            # Bitmap font generator
deploy/                     # systemd unit and install/uninstall scripts
internal/app/assets/        # embedded startup splash artwork
```

Generated capture filenames include a compact start date/time and the active network interface, for example `261211_2115_wlan0.pcapng` or `261211_2115_eth0.pcapng`. Interface names are sanitized for safe filenames. If a name already exists, a numeric suffix is added. An explicit `-out` path is kept unchanged. The LCD shows only the capture start time to keep the interface readable.

## Known limitations

- Ethernet capture sees only frames made visible to the selected NIC by the network. A switched network may require a configured mirror/SPAN port or network tap to observe other hosts' unicast traffic.
- Promiscuous membership is requested for the capture socket only; Trufflerr does not change persistent interface flags or switch configuration.
- Ethernet and Wi-Fi decoding is best-effort. Encrypted payloads are not decrypted, and standard-port labels do not imply full application-protocol parsing.
- The current file browser shows a capture summary and latest decodable frame; full PCAPNG replay and packet-by-packet offline browsing are not implemented yet.
- Wi-Fi monitor mode, channel availability, and packet visibility depend on the adapter, driver, regulatory domain, and Linux kernel.
- LCD rotation is applied in software against the Waveshare HAT’s known-good native panel mapping. Directional joystick inputs and the startup interface selector follow the selected orientation; the four positions should still be verified on the target HAT.
- ARMv6 builds and all hardware-facing behavior should be tested on the target Raspberry Pi hardware.

## Development

```sh
gofmt -w ./cmd ./internal ./tools
go test ./...
go test -race ./...
go vet ./...
```

Hardware-specific behavior (monitor mode, raw packet sockets, Ethernet switch visibility, LCD GPIO/SPI/rotation, and channel hopping) should also be checked on the actual target device. Unit tests cannot fully emulate driver, socket-permission, switch, and panel behavior.

## Responsible use and privacy

Trufflerr is intended for authorized passive monitoring, troubleshooting, and network research. It does not transmit deauthentication frames or inject packets. Nevertheless, passive captures can expose device identifiers, network names, IP addresses, and other sensitive metadata. Obtain permission before monitoring, restrict access to capture files and the SQLite database, and define a retention policy appropriate to your environment.

## Artwork attribution

The Go Gopher character featured in the Trufflerr startup splash was created by **Renee French** and is licensed under the [**Creative Commons Attribution 4.0 International (CC BY 4.0)**](https://creativecommons.org/licenses/by/4.0/) license. The splash artwork supplied for Trufflerr incorporates the character and is not an official Go project asset. See the [Go Gopher history and attribution](https://go.dev/blog/gopher) and the [Go brand guidelines](https://go.dev/brand).

Trufflerr itself is authored by **3b1rd**. The Go Gopher artwork attribution is separate from the Trufflerr project authorship and MIT software license.

## License

Trufflerr is distributed under the **MIT License**. See [`LICENSE`](LICENSE) for the complete text. The embedded Go Gopher artwork retains its separate CC BY 4.0 attribution and license.

Third-party Go modules retain their respective licenses; see their upstream project repositories for details.

