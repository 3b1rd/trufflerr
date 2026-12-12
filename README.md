# Trufflerr

<p align="center">
  <img src="assets/trufflerr-logo.jpg" alt="Trufflerr project logo: Go Gopher with a yellow megaphone" width="220">
</p>

<p align="center">
  <strong>A compact, button-driven passive Wi-Fi and Ethernet packet capture appliance for Linux and Raspberry Pi.</strong>
</p>

<p align="center">
  <img alt="Platform" src="https://img.shields.io/badge/platform-Linux-informational?logo=linux&logoColor=white">
  <img alt="Language" src="https://img.shields.io/badge/language-Go-00ADD8?logo=go&logoColor=white">
  <img alt="Target" src="https://img.shields.io/badge/target-ARMv6-success">
  <img alt="Capture" src="https://img.shields.io/badge/capture-Wi--Fi%20%2B%20Ethernet-blue">
  <img alt="License" src="https://img.shields.io/badge/license-MIT-blue.svg">
  <img alt="Release" src="https://img.shields.io/badge/release-0.0.0.5-orange">
</p>

Trufflerr turns a small Linux device into a self-contained, passively operated packet-capture appliance. It supports 802.11 monitor-mode capture from compatible Wi-Fi adapters and Ethernet frame capture from wired network interfaces. Captures are saved as PCAPNG and managed through a compact LCD interface with joystick and hardware-button controls.

## Highlights

- Wi-Fi monitor-mode capture with radiotap and channel hopping.
- Ethernet capture through Linux `AF_PACKET` sockets.
- Live packet analyzer with protocol filters, packet details, and HEX/ASCII preview.
- Network Intelligence: DHCPv4/v6, DNS, ARP and IPv6 Neighbor Discovery, device discovery, OUI vendor lookup, and TCP/UDP conversations.
- Persistent network observations and per-interface history stored in SQLite.
- Capture diagnostics for kernel packet/drop/freeze counters, received and saved frames, malformed ring data, write errors, and storage health.
- PCAPNG file manager, exports, automatic size-based segment rollover, and compact timestamp/interface-based filenames.
- Rotatable LCD with adjustable backlight brightness (10–100%) using kernel-timed PWM, orientation-aware joystick controls, selectable color themes with optional inversion, and optional startup splash.
- systemd service support and standalone application restart.
- Raspberry Pi Zero / ARMv6 cross-compilation support.

## Documentation

- **[Install on a Raspberry Pi with one command](https://github.com/3b1rd/trufflerr/wiki/Installation)** — installs Go, builds Trufflerr on the device, installs the systemd service, and starts it.
- **[Build for Raspberry Pi ARMv6](https://github.com/3b1rd/trufflerr/wiki/Build-for-Raspberry-Pi-ARMv6)** — cross-compile on another Linux computer and transfer the binary to the Pi.
- **[Network Intelligence](https://github.com/3b1rd/trufflerr/wiki/Network-Intelligence)** — DHCP, DNS, ARP, device discovery, and connection analysis.
- **[Project Wiki](https://github.com/3b1rd/trufflerr/wiki)** — setup, build, and network-analysis documentation.

## Hardware Requirements

- Linux.
- Go 1.27.4 or newer for building from source.
- For Wi-Fi capture: a compatible adapter and driver that support monitor mode.
- For Ethernet capture: a Linux Ethernet interface.
- For the LCD interface: the supported LCD HAT with SPI enabled and a Raspberry Pi OS kernel with the `pwm-gpio` overlay and `CONFIG_PWM_GPIO` driver (Bookworm 6.6.62+ or mainline 6.11+). The installer configures kernel-timed backlight PWM on GPIO24 at 1 kHz.
- Root privileges for raw packet capture, Wi-Fi monitor-mode setup, and LCD GPIO/SPI/PWM access.

Trufflerr starts in an idle state. It does not begin recording until capture is explicitly started by the operator. Ethernet visibility is limited by the network topology; observing other hosts' switched unicast traffic generally requires a configured SPAN/mirror port or an authorized network TAP.

## Wi-Fi adapter selection

Trufflerr does not use a fixed chipset whitelist. It discovers wireless interfaces through Linux sysfs (`/sys/class/net/<interface>/phy80211`) and reads the driver name when available. A compatible adapter must be exposed by the Linux wireless stack and its driver must support **monitor mode**.

- A USB Wi-Fi adapter is preferred for the automatic startup selection when one is available.
- If no USB Wi-Fi adapter is found, Trufflerr falls back to another discovered Wi-Fi interface, including an onboard radio when supported.
- A previously saved Wi-Fi selection is retained as the startup default.
- Ethernet interfaces are also listed, but an automatically selected Wi-Fi interface takes priority when Wi-Fi is available.
- The LCD selector lets you choose an interface manually. `-mode=wifi` restricts discovery to Wi-Fi; `-mode=ethernet` restricts it to Ethernet. `-iface=wlan1` selects a specific interface and skips the startup selector.

Before choosing an adapter, check that its Linux driver advertises monitor mode (for example, inspect `iw list` under **Supported interface modes**). USB connectivity alone does not guarantee monitor-mode support. Actual channel and band support also depend on the adapter and driver.

## LCD HAT key mapping

The supported Waveshare 1.3-inch LCD HAT uses active-low buttons connected through the Raspberry Pi BCM GPIO lines:

| HAT control | BCM GPIO | Action |
|---|---:|---|
| UP | 6 | Move selection up; auto-repeat while held |
| DOWN | 19 | Move selection down; auto-repeat while held |
| LEFT | 5 | Go back; decrease an adjustable setting |
| RIGHT | 26 | Open/confirm; increase an adjustable setting |
| Center / PRESS | 13 | Open or confirm the selected item |
| KEY1 | 21 | Start a new capture, or toggle capture run/pause when a file is open |
| KEY2 | 20 | Open **Diagnostics**; press again to return |
| KEY3 | 16 | Double-press within three seconds to restart Trufflerr |

On the startup interface selector, UP/DOWN change the highlighted interface; RIGHT, Center/PRESS, or KEY1 confirms it. Directional joystick inputs are remapped to follow the selected LCD rotation (0°, 90°, 180°, or 270°). The center button and KEY1/KEY2/KEY3 keep their physical functions regardless of screen rotation. KEY2 opens a live diagnostics page from the UI; press KEY2 again or LEFT to return.

## LCD menu map

Every setting or readout lives in exactly one place:

| Menu | Contents |
|---|---|
| **Capture** | Start/pause, **Save Capture**, packet counter, start time, **Source** (interface, channels, dwell), **Drop filters** (ACK/RTS/CTS/BlockAck/Null, minimum length) |
| **Analyzer** | Protocol filter, matched count, **Latest Packet**, **Packet List** |
| **Network** | Interface filter, **Overview**, **Devices**, **IP Protocols** (DHCP, DNS, ARP, IPv6), **Connections** |
| **Files** | **PCAP files** browser, **Last capture** folder with **Export Last** (copy to `exports/`) and **Delete Last**, followed by **Disk used** and **Free disk** storage readouts |
| **Diagnostics** | Capture, packet-socket, ring-buffer, and write/storage-guard health information |
| **Display** | Brightness (10–100%), color, invert colors, rotation, startup splash |
| **System** | Restart, Exit, Power off |

The header shows the capture state (`IDLE`, `REC CHn`, `PAUSE`, `LOW DISK`, `ERROR`, `SAVED`). Network lists show at most 100 entries; a folder count of `100+` means the list is truncated. Destructive or disruptive rows (Save Capture, Export Last, Delete Last, Restart, Exit, Power off, interface change) require pressing OK twice within three seconds.

## Capture health and storage controls

The **Diagnostics** page is a separate item in the root menu and is also available at any time with **KEY2**. It reports capture health, cumulative packet-socket counters, frames delivered to the application, packets saved, write errors, malformed TPACKET_V3 frames, file rollovers, current segment size, and the active storage limits. The **Files** page shows total PCAP storage usage (**Disk used**) and available filesystem space (**Free disk**). The Linux `PACKET_STATISTICS` counters are sampled periodically; reading this socket option resets the kernel-side counters, so Trufflerr accumulates each sample in its own session totals.

Two command-line flags protect long-running captures:

| Flag | Default | Description |
|---|---:|---|
| `-max-file-mib` | `128` | Start a new PCAPNG segment before the next packet would exceed this size. Set to `0` to disable splitting. |
| `-min-free-mib` | `256` | Pause capture when available storage falls below this threshold. Set to `0` to disable the free-space guard. |

The application never automatically deletes older captures. When the free-space threshold is crossed, recording pauses; after space is made available, recording can be resumed with **KEY1**. A PCAPNG write error also pauses capture; use **Save Capture** before starting a fresh file. Each segment remains a standard PCAPNG file.

IPv6 observations are shown under **Network → IP Protocols → IPv6** and include Neighbor Solicitation/Advertisement, Router Solicitation/Advertisement, Redirect, and DHCPv6 activity. The DHCPv6 decoder extracts common client/server identifiers, DUID-based Ethernet addresses, FQDNs, and assigned addresses carried in IA_NA/IA_TA options.

## Architecture

Trufflerr is a small Go application organized around the device UI, packet-capture runtime, and storage layer:

```text
cmd/trufflerr/       Application entry point
internal/app/        Capture runtime, protocol decoding, network intelligence, PCAPNG, LCD UI, GPIO, settings
internal/storage/    Capture directories, SQLite records, vendor indexes, and OUI data
deploy/              On-device installer and systemd service files
tools/fetch_oui/     Generator for the embedded Wireshark OUI snapshot
assets/              Project artwork used by the README
```

`cmd/trufflerr` delegates to `internal/app`. The application discovers network interfaces, configures Wi-Fi monitor mode when needed, opens a Linux packet socket, and routes received frames through the Wi-Fi or Ethernet parser. Raw frames are written to PCAPNG before best-effort inspection. The network-intelligence layer derives device, DHCP, DNS, ARP, and connection summaries from those frames and persists indexed metadata through `internal/storage` without filtering or rewriting the capture.

Wi-Fi capture uses radiotap/802.11 frames and can hop across configured channels. Ethernet capture uses ordinary Ethernet frames and supports Ethernet II, stacked VLAN tags, ARP, IPv4/IPv6, TCP/UDP, DHCPv4, DNS, and selected control protocols. `internal/app/protocol_decode.go` handles bounded protocol parsing, `internal/app/network_intel.go` correlates live observations, and `internal/storage/network_records.go` stores searchable records in SQLite. The LCD exposes the results under **Network**.

## OUI vendor lookup

Device vendor names are resolved through an embedded snapshot of Wireshark's [`manuf` database](https://www.wireshark.org/download/automated/data/manuf). The generated `internal/storage/oui_data.tsv` table is bundled into the application with Go's `embed` support and loaded into an in-memory lookup map at startup, so the device does not need an Internet connection for vendor lookup. Matching uses the first 24 bits (MA-L OUI) of a MAC address. The generator intentionally skips smaller MA-M (/28) and MA-S (/36) assignments because the current lookup key contains only the first three MAC bytes; including those subranges at that granularity could attribute an address to the wrong organization. Locally administered and randomized MAC addresses are not assigned a globally unique OUI and therefore do not resolve to a vendor.

Maintainers can refresh the checked-in snapshot from a development machine with Internet access by running `go run ./tools/fetch_oui` from the repository root, then rebuilding Trufflerr. The running application does not fetch or update the vendor database automatically.

## Project details

**Version:** `0.0.0.5`  
**Author:** 3b1rd  
**License:** MIT

The Go Gopher character in the startup artwork was created by **Renee French** and is licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). This artwork attribution is separate from Trufflerr's authorship and software license.

See [`LICENSE`](LICENSE) for the complete MIT License. See [`SECURITY.md`](SECURITY.md) for security reporting guidance.
