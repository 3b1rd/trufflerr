#!/bin/sh
set -eu

service=pisugar-server.service
if systemctl is-active --quiet "$service"; then
  exit 0
fi

if ! systemctl cat "$service" >/dev/null 2>&1; then
  arch=$(dpkg --print-architecture)
  case "$arch" in
    armhf|arm64|armel) ;;
    *) echo "Skipping PiSugar on unsupported architecture: $arch" >&2; exit 0 ;;
  esac

  # Only the server is needed for battery queries. Leave shutdown hooks alone.
  package="pisugar-server_2.4.1-1_${arch}.deb"
  work=$(mktemp -d /tmp/trufflerr-pisugar.XXXXXX)
  trap 'rm -rf "$work"' EXIT
  trap 'exit 1' HUP INT TERM
  echo "Installing PiSugar Power Manager ($arch)..."
  export DEBIAN_FRONTEND=noninteractive
  apt-get install -y --no-install-recommends ca-certificates curl jq debconf-utils python3
  curl -fsSL --proto '=https' --retry 3 --connect-timeout 20 --max-time 120 \
    "https://cdn.pisugar.com/release/$package" -o "$work/$package"

  if command -v raspi-config >/dev/null 2>&1; then
    raspi-config nonint do_i2c 0
  elif [ ! -e /dev/i2c-1 ]; then
    echo "Warning: enable I2C manually for PiSugar." >&2
  fi
  # Allow _apt to traverse the private directory and read the finished package.
  chmod 0644 "$work/$package"
  chmod 0711 "$work"
  apt-get install -y "$work/$package"
  systemctl daemon-reload
fi

systemctl enable --now "$service"
systemctl is-active --quiet "$service"
