#!/bin/sh
set -eu

GO_VERSION=1.27.5
GO_SHA256=405cb7f96e3be002c3751cff0ee4ac18a64358e3bb7c4a33321e91efbaca8b66
GO_ARCHIVE="go${GO_VERSION}.linux-armv6l.tar.gz"
GO_URL="https://go.dev/dl/${GO_ARCHIVE}"
REPO_URL=${TRUFFLERR_REPO_URL:-https://github.com/3b1rd/trufflerr.git}
REPO_REF=${TRUFFLERR_REF:-main}

fail() {
  printf 'Error: %s\n' "$1" >&2
  exit 1
}

if [ "$(id -u)" -ne 0 ]; then
  fail "Run this installer as root: sudo sh install-on-device.sh"
fi

[ "$(uname -m)" = "armv6l" ] || fail "This one-command installer targets 32-bit ARMv6 Raspberry Pi OS (uname -m must report armv6l). Use the ARMv6 cross-build wiki page for other build hosts or architectures."
command -v apt-get >/dev/null 2>&1 || fail "apt-get was not found. This installer targets Raspberry Pi OS / Debian."
command -v systemctl >/dev/null 2>&1 || fail "systemd is required to install and start trufflerr.service."

WORK_DIR=$(mktemp -d /tmp/trufflerr-install.XXXXXX)
cleanup() {
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends ca-certificates curl git iproute2 iw python3

printf 'Downloading Go %s for Linux ARMv6...\n' "$GO_VERSION"
curl -fL --retry 3 --connect-timeout 20 "$GO_URL" -o "$WORK_DIR/$GO_ARCHIVE"
printf '%s  %s\n' "$GO_SHA256" "$WORK_DIR/$GO_ARCHIVE" | sha256sum -c -

rm -rf /usr/local/go
tar -C /usr/local -xzf "$WORK_DIR/$GO_ARCHIVE"
printf '%s\n' 'export PATH="/usr/local/go/bin:$PATH"' > /etc/profile.d/go.sh
export PATH="/usr/local/go/bin:$PATH"

if [ -f "$(pwd)/go.mod" ] && [ -f "$(pwd)/deploy/trufflerr.service" ] && [ -f "$(pwd)/deploy/install-service.sh" ]; then
  SOURCE_DIR=$(pwd)
  printf 'Using the existing Trufflerr checkout at %s...\n' "$SOURCE_DIR"
else
  printf 'Cloning Trufflerr (%s)...\n' "$REPO_REF"
  git clone --depth 1 --branch "$REPO_REF" "$REPO_URL" "$WORK_DIR/src"
  SOURCE_DIR="$WORK_DIR/src"
fi
cd "$SOURCE_DIR"

printf 'Building Trufflerr for Linux ARMv6...\n'
mkdir -p build
GOMAXPROCS=1 CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=6 GOTOOLCHAIN=local \
  /usr/local/go/bin/go build -p 1 -trimpath -ldflags='-s -w' \
  -o build/trufflerr ./cmd/trufflerr

printf 'Installing binary and systemd service...\n'
BINARY=build/trufflerr sh ./deploy/install-service.sh
systemctl restart trufflerr.service
if ! systemctl is-active --quiet trufflerr.service; then
  journalctl -u trufflerr.service -n 40 --no-pager || true
  fail "trufflerr.service did not stay active. Check the LCD HAT, SPI, and adapter driver."
fi

printf '\nTrufflerr is installed and running.\n'
printf 'Status:  sudo systemctl status trufflerr.service\n'
printf 'Logs:    sudo journalctl -u trufflerr.service -f\n'
printf 'Data:    /var/lib/trufflerr\n'
printf 'Go:      %s\n' "$(/usr/local/go/bin/go version)"
