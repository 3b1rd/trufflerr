#!/bin/sh
set -eu

APP_HOME=/opt/trufflerr
DATA_HOME=/var/lib/trufflerr
BINARY=${BINARY:-build/trufflerr}

if [ "$(id -u)" -ne 0 ]; then
  echo "Run with sudo: make install" >&2
  exit 1
fi
if [ ! -x "$BINARY" ]; then
  echo "Build first: make build" >&2
  exit 1
fi

install -d -m 0755 "$APP_HOME" "$DATA_HOME"
install -m 0755 "$BINARY" "$APP_HOME/trufflerr"
install -m 0644 deploy/trufflerr.service /etc/systemd/system/trufflerr.service
systemctl daemon-reload
systemctl enable --now trufflerr.service

echo "Installed. Logs: journalctl -u trufflerr -f"
