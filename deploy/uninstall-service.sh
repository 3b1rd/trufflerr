#!/bin/sh
set -eu
if [ "$(id -u)" -ne 0 ]; then
  echo "Run with sudo." >&2
  exit 1
fi
systemctl disable --now trufflerr.service || true
rm -f /etc/systemd/system/trufflerr.service
systemctl daemon-reload
# Deliberately keep /var/lib/trufflerr and /opt/trufflerr so captures,
# database and settings are not deleted by an uninstall.
echo "Service removed; data and binary were kept."
