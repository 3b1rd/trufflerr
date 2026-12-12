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
  <img alt="Release" src="https://img.shields.io/badge/release-0.0.0.3-orange">
</p>

Trufflerr turns a small Linux device into a self-contained, passively operated packet-capture appliance. It supports 802.11 monitor-mode capture from compatible Wi-Fi adapters and Ethernet frame capture from wired network interfaces. Captures are saved as PCAPNG and managed through a compact LCD interface with joystick and hardware-button controls.

## Highlights

- Wi-Fi monitor-mode capture with radiotap and channel hopping.
- Ethernet capture through Linux `AF_PACKET` sockets.
- Live packet analyzer with protocol filters, packet details, and HEX/ASCII preview.
- Network overview and observed-device metadata stored in SQLite.
- PCAPNG file manager, exports, and compact timestamp/interface-based filenames.
- Rotatable LCD, orientation-aware joystick controls, color themes, and optional startup splash.
- systemd service support and standalone application restart.
- Raspberry Pi Zero / ARMv6 cross-compilation support.

## Documentation

- **[Install on a Raspberry Pi with one command](https://github.com/3b1rd/trufflerr/wiki/Installation)** — installs Go, builds Trufflerr on the device, installs the systemd service, and starts it.
- **[Build for Raspberry Pi ARMv6](https://github.com/3b1rd/trufflerr/wiki/Build-for-Raspberry-Pi-ARMv6)** — cross-compile on another Linux computer and transfer the binary to the Pi.
- **[Project Wiki](https://github.com/3b1rd/trufflerr/wiki)** — setup and build documentation.

## Requirements

- Linux.
- Go 1.27.4 or newer for building from source.
- For Wi-Fi capture: a compatible adapter and driver that support monitor mode.
- For Ethernet capture: a Linux Ethernet interface.
- For the LCD interface: the supported LCD HAT with SPI enabled.
- Root privileges for raw packet capture, Wi-Fi monitor-mode setup, and LCD GPIO/SPI access.

Trufflerr starts in an idle state. It does not begin recording until capture is explicitly started by the operator. Ethernet visibility is limited by the network topology; observing other hosts' switched unicast traffic generally requires a configured SPAN/mirror port or an authorized network TAP.

## Architecture

Trufflerr is a small Go application organized around the device UI, packet-capture runtime, and storage layer:

```text
cmd/trufflerr/       Application entry point
internal/app/        Capture setup, packet handling, PCAPNG, LCD UI, GPIO, settings
internal/storage/    Capture directories, SQLite index, and vendor/OUI data
deploy/              On-device installer and systemd service files
assets/              Project artwork used by the README
wiki/                Installation and ARMv6 build documentation
```

`cmd/trufflerr` delegates to `internal/app`. The application discovers network interfaces, configures Wi-Fi monitor mode when needed, opens a Linux packet socket, and routes received frames through the Wi-Fi or Ethernet parser. Captures are written as PCAPNG; the LCD interface controls recording and exposes packet and network summaries. `internal/storage` maintains the device/vendor index and storage layout.

Wi-Fi capture uses radiotap/802.11 frames and can hop across the configured channels. Ethernet capture uses ordinary Ethernet frames and supports best-effort Ethernet II, VLAN, ARP, IPv4/IPv6, TCP/UDP, and selected control-protocol decoding. Protocol labels are for inspection; the recorded PCAPNG retains the captured frame data.

## Choosing a Wi-Fi adapter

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

## Project details

**Version:** `0.0.0.3`  
**Author:** 3b1rd  
**License:** MIT

The Go Gopher character in the startup artwork was created by **Renee French** and is licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). This artwork attribution is separate from Trufflerr's authorship and software license.

See [`LICENSE`](LICENSE) for the complete MIT License. See [`SECURITY.md`](SECURITY.md) for security reporting guidance.
