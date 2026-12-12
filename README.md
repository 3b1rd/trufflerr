# Trufflerr

<p align="center">
  <img src="assets/trufflerr-logo.jpg" alt="Trufflerr project logo: Go Gopher with a yellow megaphone" width="360">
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

Trufflerr starts in an idle state. It does not begin recording until capture is explicitly started by the operator. Ethernet visibility is limited by the network topology; observing other hosts' switched unicast traffic generally requires a configured SPAN/mirror port or an authorized network TAP.

## Project details

**Version:** `0.0.0.3`  
**Author:** 3b1rd  
**License:** MIT

The Go Gopher character in the startup artwork was created by **Renee French** and is licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). This artwork attribution is separate from Trufflerr's authorship and software license.

See [`LICENSE`](LICENSE) for the complete MIT License. See [`SECURITY.md`](SECURITY.md) for security reporting guidance.
