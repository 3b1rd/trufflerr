# Trufflerr

<p align="center">
  <img src="assets/logo.jpg" alt="Trufflerr project logo: Go Gopher with a yellow megaphone" width="220">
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
  <img alt="Release" src="https://img.shields.io/badge/release-0.0.1.3-orange">
</p>

Trufflerr turns a small Linux device into a self-contained packet-capture appliance. Capture 802.11 traffic through a compatible Wi-Fi adapter in monitor mode, or collect Ethernet frames from a wired interface. Review packets and network activity on the device, and save recordings as standard PCAPNG files.

## What Trufflerr includes

- **Wi-Fi and Ethernet capture** — monitor-mode Wi-Fi capture with radiotap and channel hopping, alongside wired network capture.
- **Live packet analyzer** — filter by protocol, inspect packet details, and view HEX/ASCII data.
- **Network Intelligence** — discover devices and explore DHCPv4/v6, DNS, ARP, IPv6 Neighbor Discovery, and TCP/UDP conversations.
- **Live and file analysis** — session statistics and full per-file reports with text/JSON export; works while idle and on any saved capture. See [Capture Analysis](https://github.com/3b1rd/trufflerr/wiki/Capture-Analysis).
- **Passive wardriving** — survey nearby Wi-Fi access points and optionally record the receiver's GPS position with observations for local mapping.
- **Security** — passively count deauthentication, disassociation, failed-authentication and probe-request management frames; detect per-BSSID deauthentication bursts and per-station probe bursts; review same-SSID security/PMF profile differences, per-BSSID security-profile changes, vendor-diverse duplicate SSIDs, open networks, WEP/TKIP ciphers and protected APs that do not advertise PMF. Findings are review leads rather than proof of an attack. Counters and events are bounded, held in memory and reset with the live session.
- **File management** — browse PCAPNG captures, open captures directly from per-vendor `.conf` indexes, then save and export captures from the device.
- **Capture diagnostics** — monitor packet counters, drops, write errors, recording status, and storage health.
- **Local network history** — retain observed devices and protocol activity locally, with MAC vendor lookup from an embedded OUI database.
- **Standalone LCD interface** — operate capture, analysis, files, and settings using the display, joystick, and hardware buttons; the home menu also provides a compact GPS status and position page when a receiver is connected, plus a passive Security page for disconnect-frame activity and access-point security-profile consistency checks.
- **Clock** — Clock is first on Home and opens by default in the WebUI. Select it on the LCD to see the device's local date, time with seconds and UTC offset. Press LEFT or OK to return on the LCD. The browser uses the existing status updates and clears the time after 15 seconds without a fresh sample.
- **Plugins** — open Management → Plugins on the LCD or Plugins in the WebUI. PiSugar, Temperature, Memory and Uptime run locally on demand. PiSugar reads battery percentage and the model reported by PiSugar Power Manager. WiGLE and the example plugin remain available. See [plugin setup](plugins/README.md).
- **WebUI** — toggle the browser server on or off from the LCD; it automatically binds to the default-route IPv4 interface. The browser exposes capture, full-screen live analysis, a grouped Security dashboard, network intelligence, PCAPNG management, display preferences, diagnostics, system actions, and a live GPS receiver panel with Leaflet maps for the device position and geotagged passive observations. The authenticated `/api/security` endpoint provides the rolling frame counters, burst state, recent events and access-point review groups.

The [Trufflerr Wiki](https://github.com/3b1rd/trufflerr/wiki) contains the full user and technical documentation.
Start with the [Installation guide](https://github.com/3b1rd/trufflerr/wiki/Installation) to set up Trufflerr on a Raspberry Pi.

## Hardware and requirements

Trufflerr runs on Linux and is designed for compact Raspberry Pi devices, including ARMv6 systems. Building from source requires Go 1.27.4 or newer.

- **Wi-Fi capture:** requires an adapter and Linux driver that support monitor mode. An Atheros AR9271-based USB adapter was used for project testing; it is a tested reference, not a hardware requirement. Available bands and channels depend on the adapter and driver.
- **Ethernet capture:** requires a Linux-supported network interface. For Raspberry Pi builds, the **Waveshare ETH/USB HUB HAT** is a recommended expansion, combining an RJ45 Ethernet port with three USB ports. It is optional; other supported Ethernet interfaces work as well. On switched networks, traffic between other hosts generally requires an authorized SPAN/mirror port or network TAP to be visible.
- **LCD interface:** uses the supported Waveshare 1.3-inch LCD HAT. The LCD setup requires SPI and the Raspberry Pi OS `pwm-gpio` overlay with `CONFIG_PWM_GPIO` support.
- **USB GPS (optional):** a serial NMEA receiver (including u-blox 7 / VK-172) provides live position and status in the LCD and WebUI, with optional GPS tagging for passive wardriving observations; serial-device access is required.
- **Permissions:** root privileges are required for packet capture, Wi-Fi monitor-mode setup, and LCD GPIO/SPI/PWM access.

Trufflerr starts idle and does not record until capture is explicitly started by the operator. The LCD is optional when using a deployment that does not require the on-device controls.

## Updating to 0.0.1.3

For an existing Linux ARMv6 installation, unpack the release, run `chmod +x build/trufflerr` and then run `sudo sh deploy/install-service.sh` from its root with Python 3 installed. The installer restarts the service, so save any open recording first. It copies missing plugin directories and preserves existing ones, including local settings. For a source build, use `make build-armv6` before installing.

## GPS and recording reliability

The receiver accepts GGA, RMC and GLL sentences from different NMEA talkers. The default serial speed is 9600 baud (8N1). Set `TRUFFLERR_GPS_DEVICE` to a specific receiver when multiple serial devices are attached. A stable path under `/dev/serial/by-id/` is preferable. The optional `TRUFFLERR_GPS_BAUD` setting accepts 4800, 9600, 19200, 38400, 57600, 115200 or `auto`. Auto tries each speed on the selected port and waits four seconds for a sentence. Choose a fixed rate for slower receivers. Binary-only receivers need NMEA output enabled.

For systemd, use `sudo systemctl edit trufflerr` and add the following lines, substituting the actual port. Restart the service after saving any open capture.

```ini
[Service]
Environment=TRUFFLERR_GPS_DEVICE=/dev/ttyACM0
Environment=TRUFFLERR_GPS_BAUD=auto
```

A position expires after ten seconds even if other sentences are still arriving. A silent stream is reopened after fifteen seconds. In GPS JSONL tracks, `fixAt` records when the device received a position and `timestamp` records when it sampled that position. Both use UTC. Automatically generated filenames skip existing tracks. A failed PCAPNG flush stops recording and sets the write error flag in Diagnostics.

## Code layout

- `internal/plugin` owns manifest validation, discovery, execution limits, process environment and result state. It has no dependency on the LCD, HTTP or application state.
- `internal/app/plugins.go` prepares application inputs. The LCD and WebUI share one plugin manager.
- `internal/app/ui.go` stores navigation state in a stack of menu pages. A page may draw its own content while keeping the shared header, footer and navigation. See `internal/app/clock.go` for an example.

Run `python3 -B tests/test_pisugar.py` for the battery plugin, `go test ./...` on Linux and `node --test tests/clock.cjs` for the WebUI clock. The interface discovery test needs access to Linux Netlink.

## Credits

The Go Gopher character featured in the Trufflerr logo and startup artwork was created by **Renee French** and is licensed under [Creative Commons Attribution 4.0 International (CC BY 4.0)](https://creativecommons.org/licenses/by/4.0/). This attribution applies to the artwork and is separate from Trufflerr's software license.
