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
  <img alt="Release" src="https://img.shields.io/badge/release-0.0.0.4-orange">
</p>

Trufflerr turns a small Linux device into a self-contained, passively operated packet-capture appliance. It supports 802.11 monitor-mode capture from compatible Wi-Fi adapters and Ethernet frame capture from wired network interfaces. Captures are saved as PCAPNG and managed through a compact LCD interface with joystick and hardware-button controls.

## Highlights

- Wi-Fi monitor-mode capture with radiotap and channel hopping.
- Ethernet capture through Linux `AF_PACKET` sockets.
- Live packet analyzer with protocol filters, packet details, and HEX/ASCII preview.
- Network Intelligence: DHCPv4, DNS, ARP monitoring, device discovery, OUI vendor lookup, and TCP/UDP conversations.
- Persistent network observations and per-interface history stored in SQLite.
- PCAPNG file manager, exports, and compact timestamp/interface-based filenames.
- Rotatable LCD, orientation-aware joystick controls, selectable color themes with optional inversion, and optional startup splash.
- systemd service support and standalone application restart.
- Raspberry Pi Zero / ARMv6 cross-compilation support.

## Documentation

- **[Install on a Raspberry Pi with one command](https://github.com/3b1rd/trufflerr/wiki/Installation)** — installs Go, builds Trufflerr on the device, installs the systemd service, and starts it.
- **[Build for Raspberry Pi ARMv6](https://github.com/3b1rd/trufflerr/wiki/Build-for-Raspberry-Pi-ARMv6)** — cross-compile on another Linux computer and transfer the binary to the Pi.
- **[Network Intelligence](https://github.com/3b1rd/trufflerr/wiki/Network-Intelligence)** — DHCP, DNS, ARP, device discovery, and connection analysis.
- **[Project Wiki](https://github.com/3b1rd/trufflerr/wiki)** — setup, build, and network-analysis documentation.

## Hardware Requirements & Wi-Fi Adapter Selection

- Linux.
- Go 1.27.4 or newer for building from source.
- For Wi-Fi capture: a compatible adapter and driver that support monitor mode.
- For Ethernet capture: a Linux Ethernet interface.
- For the LCD interface: the supported LCD HAT with SPI enabled.
- Root privileges for raw packet capture, Wi-Fi monitor-mode setup, and LCD GPIO/SPI access.

Trufflerr starts in an idle state. It does not begin recording until capture is explicitly started by the operator. Ethernet visibility is limited by the network topology; observing other hosts' switched unicast traffic generally requires a configured SPAN/mirror port or an authorized network TAP.

### Wi-Fi adapter selection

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
| KEY2 | 20 | Reserved; no action is assigned in this release |
| KEY3 | 16 | Double-press within three seconds to restart Trufflerr |

On the startup interface selector, UP/DOWN change the highlighted interface; RIGHT, Center/PRESS, or KEY1 confirms it. Directional joystick inputs are remapped to follow the selected LCD rotation (0°, 90°, 180°, or 270°). The center button and KEY1/KEY2/KEY3 keep their physical functions regardless of screen rotation.

## Architecture

Trufflerr is a small Go application organized around the device UI, packet-capture runtime, and storage layer:

```text
cmd/trufflerr/       Application entry point
internal/app/        Capture runtime, protocol decoding, network intelligence, PCAPNG, LCD UI, GPIO, settings
internal/storage/    Capture directories, SQLite records, vendor indexes, and OUI data
deploy/              On-device installer and systemd service files
assets/              Project artwork used by the README
wiki/                Installation and ARMv6 build documentation
```

`cmd/trufflerr` delegates to `internal/app`. The application discovers network interfaces, configures Wi-Fi monitor mode when needed, opens a Linux packet socket, and routes received frames through the Wi-Fi or Ethernet parser. Raw frames are written to PCAPNG before best-effort inspection. The network-intelligence layer derives device, DHCP, DNS, ARP, and connection summaries from those frames and persists indexed metadata through `internal/storage` without filtering or rewriting the capture.

Wi-Fi capture uses radiotap/802.11 frames and can hop across configured channels. Ethernet capture uses ordinary Ethernet frames and supports Ethernet II, stacked VLAN tags, ARP, IPv4/IPv6, TCP/UDP, DHCPv4, DNS, and selected control protocols. `internal/app/protocol_decode.go` handles bounded protocol parsing, `internal/app/network_intel.go` correlates live observations, and `internal/storage/network_records.go` stores searchable records in SQLite. The LCD exposes the results under **Network**.

## Network Intelligence

The **Network** menu provides a shared interface filter and groups its passive tools into compact folders:

- **Overview** and **Devices** — the compact Devices list shows MAC addresses only. Select a device to inspect its IP address, OUI vendor, DHCP hostname when available, interface, observation count, and first/last seen times. Devices first observed in the current capture session show a `NEW` status in their details for one minute.
- **IP & Ethernet** — groups **DHCP**, **DNS**, and **ARP**. DHCP shows DHCPv4 Discover, Offer, Request, ACK, client MAC, assigned/current IP, separately shown requested IP, server, hostname, and lease duration. DNS shows queries and responses on UDP 53, mDNS 5353, LLMNR 5355, and complete length-prefixed DNS messages visible in TCP port 53 segments. ARP shows observed IPv4-to-MAC mappings and flags changed mappings for review.
- **Traffic** — **Connections** shows TCP/UDP endpoint pairs with packet and byte totals in both directions. TCP state is inferred from observed flags and is not a full connection tracker or stream reassembly engine.
- **Radio** — selects the capture interface and configures Wi-Fi channel hopping where supported.

The embedded OUI lookup is based on MA-L (24-bit) assignments from the Wireshark `manuf` data. Randomized or locally administered MAC addresses do not resolve to a vendor. DHCPv6 is not decoded in this release. DNS-over-HTTPS and DNS-over-TLS payloads are not decoded. Visibility is limited to packets received by the selected interface; a switched Ethernet network may require a configured SPAN/mirror port or network TAP to expose other hosts' unicast traffic.

Network filters affect only the LCD views and indexed summaries. They never discard packets from the PCAPNG file. Indexed device, DHCP, DNS, ARP, and conversation summaries are periodically pruned to the latest 5,000 records per category; original PCAPNG files are not affected. Trufflerr does not perform active network scans, spoofing, or packet injection.

## Project details

**Version:** `0.0.0.4`  
**Author:** 3b1rd  
**License:** MIT

The Go Gopher character in the startup artwork was created by **Renee French** and is licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). This artwork attribution is separate from Trufflerr's authorship and software license.

See [`LICENSE`](LICENSE) for the complete MIT License. See [`SECURITY.md`](SECURITY.md) for security reporting guidance.
