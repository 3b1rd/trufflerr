# Install on Raspberry Pi (one command)

This page describes a direct on-device installation for a **Raspberry Pi Zero / Zero W running 32-bit Raspberry Pi OS on ARMv6**. It builds Trufflerr on the Pi, installs the application, installs the systemd unit, enables it at boot, and starts the service.

The installer pins Go **1.27.5** and verifies the official ARMv6 archive SHA-256 before extracting it. Go 1.27.5 is the current stable release listed by the official Go downloads page; the module declares Go 1.27.4. See [Go downloads](https://go.dev/dl/) and [Go release history](https://go.dev/doc/devel/release).

## Before installing

1. Use 32-bit Raspberry Pi OS on an ARMv6 board. Run `uname -m`; the result must be `armv6l` for the one-command installer below.
2. Connect the LCD HAT and enable SPI. Run `sudo raspi-config`, open **Interface Options → SPI**, enable it, then reboot if SPI was just enabled.
3. Make sure the Pi has working internet access.

The included systemd unit starts Trufflerr with `-lcd=1`, so this installation expects the supported LCD HAT to be connected and SPI to be enabled. Trufflerr starts in an idle state; it does not begin packet recording automatically. Keep at least 1 GB of free storage for the Go toolchain, module cache, temporary source checkout, and build output. On a Pi Zero, close memory-heavy programs before starting the build; the installer limits the Go build to one worker.

## One-command installation

Copy and paste this command into a terminal on the Raspberry Pi:

```sh
bash -o pipefail -c 'curl -fsSL https://raw.githubusercontent.com/3b1rd/trufflerr/main/deploy/install-on-device.sh | sudo sh'
```

The script is part of the Trufflerr repository at [`deploy/install-on-device.sh`](https://github.com/3b1rd/trufflerr/blob/main/deploy/install-on-device.sh). Review it before running a privileged installer. The command above assumes the repository is publicly readable and its default branch is `main`.

If the repository is private, or you prefer to review and clone the source first, use your existing SSH-authenticated checkout instead:

```sh
git clone git@github.com:3b1rd/trufflerr.git
cd trufflerr
sudo sh deploy/install-on-device.sh
```

When run from a Trufflerr checkout, the script builds that local checkout and does not try to clone the repository a second time.

## What the installer does

- Installs `ca-certificates`, `curl`, `git`, `iproute2`, and `iw` through APT.
- Downloads the official `go1.27.5.linux-armv6l.tar.gz` archive from `go.dev`.
- Verifies the archive against the published SHA-256 checksum before installing Go under `/usr/local/go`.
- Adds `/usr/local/go/bin` to the login-shell PATH through `/etc/profile.d/go.sh`.
- Clones the selected Trufflerr branch (default: `main`) into a temporary directory.
- Builds a pure-Go ARMv6 Linux binary with `CGO_ENABLED=0` and a single build worker to reduce memory pressure on small boards.
- Installs the binary to `/opt/trufflerr/trufflerr`.
- Creates `/var/lib/trufflerr` for configuration, capture files, indexes, and the SQLite database.
- Installs `trufflerr.service`, enables it at boot, and restarts it.
- Removes its temporary source checkout after installation.

To install a different branch or tag, download the script first and set `TRUFFLERR_REF` when running it:

```sh
curl -fsSLo /tmp/trufflerr-install.sh https://raw.githubusercontent.com/3b1rd/trufflerr/main/deploy/install-on-device.sh
sudo env TRUFFLERR_REF=<branch-or-tag> sh /tmp/trufflerr-install.sh
rm -f /tmp/trufflerr-install.sh
```

Replace `<branch-or-tag>` with a branch or tag that exists in the repository.

## Check the service

```sh
sudo systemctl status trufflerr.service
```

Follow the live logs:

```sh
sudo journalctl -u trufflerr.service -f
```

Restart the application:

```sh
sudo systemctl restart trufflerr.service
```

The systemd service runs as root because Wi-Fi monitor-mode setup, raw packet sockets, and LCD GPIO/SPI access require elevated privileges on the supported configuration.

## Data and configuration locations

The service uses `/var/lib/trufflerr` as its working directory:

```text
/var/lib/trufflerr/
├── pcapng/                 # Capture files
├── pcapng/exports/         # Exported capture files
├── by-vendor/              # Flat per-vendor .conf indexes
├── trufflerr.db            # SQLite device metadata
└── trufflerr.json          # Saved interface and appearance settings
```

The executable is installed at `/opt/trufflerr/trufflerr`. The systemd unit is installed at `/etc/systemd/system/trufflerr.service`.

## Upgrade

Run the one-command installer again. It rebuilds and replaces the binary, refreshes the unit file, and restarts the service. Existing settings, PCAPNG files, exports, and the SQLite database in `/var/lib/trufflerr` are kept.

## Uninstall the service

From a Trufflerr source checkout:

```sh
sudo ./deploy/uninstall-service.sh
```

The uninstall script removes and disables the systemd unit but deliberately keeps `/opt/trufflerr` and `/var/lib/trufflerr` so the binary and captured data are not deleted. Remove those directories manually only when you are certain you no longer need them.

## Troubleshooting

### `uname -m` is not `armv6l`

The one-command installer is intentionally limited to the ARMv6 Raspberry Pi OS target. Use [Build for Raspberry Pi ARMv6](Build-for-Raspberry-Pi-ARMv6) to build the binary on another Linux computer and transfer it to the device. If the device is ARMv7 or ARM64, use a matching Go target rather than the ARMv6 installer.

### The service fails to start

Check the journal:

```sh
sudo journalctl -u trufflerr.service -b --no-pager
```

Confirm that the LCD HAT is connected and SPI is enabled. Also check the selected network adapter and its Linux driver. Wi-Fi monitor mode depends on adapter and driver support; Ethernet visibility depends on the selected interface and network topology.

### No other hosts' Ethernet unicast traffic appears

Promiscuous mode does not bypass a switch's forwarding decisions. Use a configured SPAN/mirror port or an authorized network TAP when other hosts' unicast frames must be visible.
