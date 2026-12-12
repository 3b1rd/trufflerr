# Build for Raspberry Pi ARMv6

This page explains how to cross-compile Trufflerr on a regular Linux computer and install the resulting binary on a Raspberry Pi Zero / Zero W running 32-bit ARMv6 Linux.

## Requirements

- Linux build host (x86-64 is the common choice).
- Go **1.27.4 or newer**. Use Go 1.27.5, the current stable patch release listed on the [official Go downloads page](https://go.dev/dl/).
- Git and Make.
- SSH access to the Raspberry Pi for transfer and installation.

Install Go from the [official Go downloads page](https://go.dev/dl/). On a Debian/Ubuntu build host, install the other tools with:

```sh
sudo apt-get update
sudo apt-get install -y git make openssh-client
```

## Get the source

```sh
git clone https://github.com/3b1rd/trufflerr.git
cd trufflerr
```

The examples build the repository's `main` branch. To build a specific release, list the available tags and check out the required one before continuing:

```sh
git fetch --tags
git tag --list
git checkout <tag-name>
```

## Run tests on the build host

```sh
go test ./...
go test -race ./...
go vet ./...
```

These host tests do not replace testing on the target Raspberry Pi. Wi-Fi monitor mode, raw packet capture, Ethernet adapter behavior, LCD rotation, GPIO, and SPI require target hardware.

## Cross-compile the ARMv6 binary

The Makefile contains a dedicated target:

```sh
make build-armv6
```

Equivalent explicit Go command:

```sh
mkdir -p build
CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=6 \
  go build -trimpath -ldflags='-s -w' \
  -o build/trufflerr ./cmd/trufflerr
```

The binary is written to `build/trufflerr`. `CGO_ENABLED=0` keeps this build independent of a target-side C toolchain; `GOARM=6` selects the ARMv6 instruction level used by Raspberry Pi Zero-class hardware.

Verify the result:

```sh
file build/trufflerr
```

It should report an ELF 32-bit LSB executable for ARM. Do not copy an `amd64`, `arm64`, or ARMv7 binary to an ARMv6 device.

## Install the binary and systemd unit on the Pi

The installer script expects three items in a source-like directory layout: the compiled binary at `build/trufflerr`, plus `deploy/install-service.sh` and `deploy/trufflerr.service`. Transfer only these files to the Pi:

```sh
PI=pi@raspberrypi.local
ssh "$PI" 'mkdir -p /tmp/trufflerr-stage/build /tmp/trufflerr-stage/deploy'
scp build/trufflerr "$PI:/tmp/trufflerr-stage/build/trufflerr"
scp deploy/install-service.sh deploy/trufflerr.service \
  "$PI:/tmp/trufflerr-stage/deploy/"
ssh "$PI" 'chmod 755 /tmp/trufflerr-stage/build/trufflerr /tmp/trufflerr-stage/deploy/install-service.sh && cd /tmp/trufflerr-stage && sudo env BINARY=build/trufflerr ./deploy/install-service.sh'
```

Replace `pi@raspberrypi.local` with the SSH username and hostname or IP address of your Raspberry Pi in each command.

The installer places the binary in `/opt/trufflerr`, creates `/var/lib/trufflerr`, installs the service unit, and enables and starts `trufflerr.service`. It does not delete existing capture files or settings.

Check the service on the Pi:

```sh
ssh pi@raspberrypi.local 'sudo systemctl status trufflerr.service'
```

For subsequent binary updates, repeat the transfer and installation steps, then restart the service:

```sh
ssh pi@raspberrypi.local 'sudo systemctl restart trufflerr.service'
```

## Build targets

| Device / system | Go environment |
|---|---|
| Raspberry Pi Zero / Pi Zero W | `GOOS=linux GOARCH=arm GOARM=6` |
| 32-bit ARMv7 Linux | `GOOS=linux GOARCH=arm GOARM=7` |
| 64-bit ARM Linux | `GOOS=linux GOARCH=arm64` |
| Linux x86-64 | `GOOS=linux GOARCH=amd64` |

For ARMv7 or ARM64, use a matching output target and do not use the ARMv6 installer script. The systemd deployment files are otherwise the same, provided the target runs a compatible Linux distribution and systemd.
