# Trufflerr

<p align="center">
  <strong>A compact, button-driven passive 802.11 capture appliance for Linux and Raspberry Pi.</strong>
</p>

<p align="center">
  <img alt="Platform" src="https://img.shields.io/badge/platform-Linux-informational?logo=linux&logoColor=white">
  <img alt="Language" src="https://img.shields.io/badge/language-Go-00ADD8?logo=go&logoColor=white">
  <img alt="Architecture" src="https://img.shields.io/badge/target-ARMv6%20%7C%20ARMv7%20%7C%20ARM64-success">
  <img alt="License" src="https://img.shields.io/badge/license-MIT-blue.svg">
  <img alt="Release" src="https://img.shields.io/badge/release-0.0.0.2%20HOT--FIX-orange">
</p>

Trufflerr turns a small Linux device and a supported Wi-Fi adapter into a self-contained, passively operated 802.11 capture appliance. It configures a wireless interface for monitor mode, captures frames into **PCAPNG**, and provides a compact LCD interface for capture control, radio settings, filters, and storage status.

The project is designed for small systems such as the **Raspberry Pi Zero (ARMv6)**, while remaining buildable for other Linux architectures.

> **Important:** Trufflerr is a passive capture and inspection tool. Use it only on networks and radio environments you own or are explicitly authorized to monitor. Captures may contain sensitive or personal information. Handle, retain, and share capture files accordingly.

---

## Highlights

- **Hardware-first interface** — operate the appliance using a 5-way joystick and LCD HAT; no keyboard or desktop session is required.
- **Explicit capture start** — booting the service does not start a recording. The device waits in an idle/ready state until the operator starts capture.
- **Safe file lifecycle** — pause and resume, flush and close the current PCAPNG, then start a separate file without overwriting earlier recordings.
- **Monitor-mode setup** — discover wireless interfaces and configure the selected adapter using `ip` and `iw`.
- **Channel hopping** — configure a channel set and dwell time, or lock the radio to a single channel.
- **Kernel-side filtering** — optional socket BPF filters reduce unwanted 802.11 frame classes before they reach the userspace packet loop.
- **Live analyzer** — protocol counters and a latest-packet inspector for supported cleartext TCP, UDP, DNS, HTTP, and ICMP traffic.
- **Network overview** — live count of observed access points and the strongest beacon/probe-response signal.
- **Color themes** — Teal, Green, Amber, and Blue LCD palettes; the saved palette is applied on the startup radio selector as well as the main menu.
- **PCAPNG output** — timestamped, uniquely named files are stored under `pcapng/`; exports are copied to `pcapng/exports/`.
- **Vendor indexing** — OUI lookups and per-vendor capture indexes help organize collected data.
- **Local history** — SQLite stores observed network metadata.
- **Unattended boot** — an optional systemd service starts the application and restores the saved radio preferences without automatically recording.
- **ARMv6 cross-build** — build on a regular Linux PC for Raspberry Pi Zero-class hardware.

## Release status

**Version:** `0.0.0.2`  
**Release type:** `HOT-FIX`  
**Release date:** `December 11, 2026`  
**Author:** `3b1rd`


## Hardware and software

### Hardware

- Raspberry Pi or another Linux SBC/PC.
- A Wi-Fi adapter and driver that support monitor mode and radiotap capture.
- Optional Waveshare 1.3-inch LCD HAT (ST7789-class display with GPIO joystick/buttons).
- A suitable power supply and storage medium.

A USB Wi-Fi adapter is preferred on Raspberry Pi because onboard radios and their drivers may have platform-specific monitor-mode limitations. The application recommends a detected USB adapter when no saved preference is available.

### Operating system

- Linux with access to `/sys/class/net`.
- `ip` from **iproute2**.
- `iw` from **iw**.
- Root privileges (or equivalent capabilities) for monitor-mode configuration, raw packet sockets, and GPIO/SPI access.
- Go `1.27.4` or newer for building from source, as declared in `go.mod`.

The prebuilt executable is statically linked when built with the ARMv6 target below (`CGO_ENABLED=0`). Runtime system tools `ip` and `iw` are still required.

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

The installer places the application in `/opt/trufflerr`, creates `/var/lib/trufflerr` for runtime data, and enables `trufflerr.service`.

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

When the LCD HAT is enabled, Trufflerr displays a **Select Radio** screen. The preferred saved interface (or the recommended USB adapter) is highlighted.

- **UP / DOWN** — move through the available wireless interfaces.
- **RIGHT / joystick press / KEY1** — confirm the highlighted interface.
- If no input is received, the highlighted interface is automatically selected after the startup timeout.

The selected interface is saved in `trufflerr.json`. The saved color theme is applied before the LCD selector is drawn, so the startup screen and the main menu share the same palette. On a headless boot, Trufflerr reuses the saved interface; if no preference exists, it selects a recommended USB adapter or the first available wireless interface.

Passing `-iface` explicitly skips the selector.

## Capture workflow

Trufflerr deliberately starts in an **idle** state:

1. The service starts and configures the selected radio.
2. The packet receiver is initialized with a drop-all filter. No frames are written and no PCAPNG file is created yet.
3. The operator starts a recording from the LCD menu or by pressing **KEY1**.
4. Trufflerr creates a new uniquely named PCAPNG file and enables packet capture.
5. The operator can pause/resume, or choose **Save & Stop** to flush and close the file.
6. **New File** starts a separate recording. The previous file remains closed and unchanged.

A periodic flush and filesystem sync reduce the amount of data at risk during an unexpected power loss. A final flush and close are performed when the application receives SIGINT or SIGTERM.

## LCD controls

The main screen is organized into application-like folders:

| Folder | Contents |
|---|---|
| **Capture** | Start/pause/resume, Save Capture, New File, packet count and current-file start time |
| **Radio** | Selected interface, channel preset, channel dwell time |
| **Filters** | Socket BPF filter settings for 802.11 frame classes |
| **Analyzer** | ALL/TCP/UDP/DNS/HTTP/ICMP view filter, matched count, filtered recent Packet List, Latest Packet details, Network Overview |
| **Appearance** | LCD color palette only: Teal, Green, Amber, or Blue; shown with a dedicated palette icon |
| **Files** | Mini file manager: Save As export, one PCAP files browser for opening capture summaries, clear current capture, storage usage and export directory |
| **System** | Exit and power-off actions |

Joystick and key behavior:

| Input | Action |
|---|---|
| UP / DOWN | Move through menu items |
| LEFT | Go back; on adjustable settings, decrease the value |
| RIGHT | Confirm/open; on adjustable settings, increase the value |
| Joystick press | Confirm/open selected item |
| KEY1 | Start a new capture when idle; otherwise pause/resume capture |

Destructive or file-closing actions require a second confirmation. The **Files** tab acts as a small file manager. `Save As` copies the last closed capture into `pcapng/exports/` with its timestamped name; no keyboard text entry is required. `PCAP files` is the single browser for captures in both `pcapng/` and `pcapng/exports/`: select any listed file to view its summary and last decodable frame. This inspection does not replay packets into a live session. `Clear Capture` deletes only the current saved capture, never the entire capture directory. `PCAP usage` includes files in both locations; the underlying capture directory is not exposed as a menu item. Horizontal joystick movement does not auto-repeat, preventing an accidental repeated confirmation while the control is held.

The Analyzer's protocol filter is a display/inspection filter only: it never removes packets from the PCAPNG file. Protocol decoding is best-effort for unencrypted 802.11 data frames carrying supported LLC/SNAP IPv4/IPv6 payloads. Encrypted frames and unsupported IPv6 extension-header chains are not decrypted or fully decoded; their original bytes remain in the capture file for later inspection in Wireshark.

## Command-line options

Run the executable with `-h` to list all available flags. Use `-version` to print the release version. Common examples:

```sh
./build/trufflerr -version
```



```sh
# Select an interface explicitly
sudo ./build/trufflerr -iface wlan1

# Configure channel hopping and dwell time
sudo ./build/trufflerr -channels 1,6,11 -dwell 300ms

# Choose a custom settings file and enable the LCD
sudo ./build/trufflerr -config /var/lib/trufflerr/trufflerr.json -lcd=1

# Choose the output path for the first recording started from the UI
sudo ./build/trufflerr -out /data/session.pcapng
```

Explicit CLI flags take precedence over saved settings. `-out` is used for the first recording started during that process; later recordings use unique timestamped names under `pcapng/`.

## Data layout

By default, runtime data is stored relative to the process working directory. The systemd unit uses `/var/lib/trufflerr` as its working directory.

```text
/var/lib/trufflerr/
├── pcapng/                 # Timestamped PCAPNG capture files
├── by-vendor/              # Flat per-vendor .conf capture indexes
├── trufflerr.db            # SQLite network history
└── trufflerr.json          # Saved interface, radio/filter, and color theme settings
```

`by-vendor/` stores one flat `<Vendor>.conf` index file per vendor. These files
list the PCAPNG filenames containing traffic for that vendor and the last
recorded capture size; they do not contain duplicate packet data. Older
`by-vendor/<Vendor>/index.txt` folders are migrated to the flat `.conf` layout
when Trufflerr starts.

Source tree:

```text
cmd/trufflerr/              # Application entry point
internal/app/               # Capture runtime, radio setup, LCD UI, settings
internal/storage/           # SQLite, OUI lookup, vendor indexes
  oui_data.tsv              # Embedded OUI vendor database
tools/fetch_oui/            # OUI data update utility
tools/genfont.py             # Bitmap font generator
deploy/                     # systemd unit and install/uninstall scripts
```

Capture filenames use a timestamp, for example `20261211_152712.pcapng`. If a file with that name already exists, a numeric suffix is added. The LCD shows only the capture start time to keep the interface readable.

## Development

```sh
gofmt -w ./cmd ./internal ./tools
go test ./...
go test -race ./...
go vet ./...
```

Hardware-specific behavior (monitor mode, raw packet sockets, LCD GPIO/SPI, and channel hopping) should also be checked on the actual target device. Unit tests cannot fully emulate driver and radio behavior.

## Responsible use and privacy

Trufflerr is intended for authorized passive monitoring, troubleshooting, and wireless research. It does not transmit deauthentication frames or inject packets. Nevertheless, passive captures can expose device identifiers, network names, and other sensitive metadata. Obtain permission before monitoring, restrict access to capture files, and define a retention policy appropriate to your environment.

## License

Trufflerr is distributed under the **MIT License**. See [`LICENSE`](LICENSE) for the complete text.

Third-party Go modules retain their respective licenses; see their upstream project repositories for details.

