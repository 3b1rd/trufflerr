#!/bin/sh
set -eu

APP_HOME=/opt/trufflerr
DATA_HOME=/var/lib/trufflerr
BINARY=${BINARY:-build/trufflerr}
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
SERVICE_FILE="$SCRIPT_DIR/trufflerr.service"
PWM_SETUP="$SCRIPT_DIR/configure-backlight-pwm.sh"

if [ "$(id -u)" -ne 0 ]; then
  echo "Run with sudo: make install" >&2
  exit 1
fi
if [ ! -x "$BINARY" ]; then
  echo "Build first: make build" >&2
  exit 1
fi

# Keep the existing application running while fetching optional dependencies.
if [ -d "$SCRIPT_DIR/../plugins/pisugar" ] && [ "${TRUFFLERR_INSTALL_PISUGAR:-1}" != 0 ]; then
  if ! sh "$SCRIPT_DIR/install-pisugar.sh"; then
    echo "Warning: PiSugar setup failed. Check pisugar-server.service and rerun the installer to retry." >&2
  fi
fi

if systemctl is-active --quiet trufflerr.service; then
  systemctl stop trufflerr.service
  SERVICE_WAS_ACTIVE=1
else
  SERVICE_WAS_ACTIVE=0
fi

if ! sh "$PWM_SETUP"; then
  if [ "$SERVICE_WAS_ACTIVE" -eq 1 ]; then
    systemctl start trufflerr.service || true
  fi
  exit 1
fi

install -d -m 0755 "$APP_HOME" "$DATA_HOME" "$DATA_HOME/plugins"
# Seed the built-in plugins once without overwriting local plugin edits or
# credentials on subsequent application upgrades.
for plugin in "$SCRIPT_DIR/../plugins/"*; do
  [ -d "$plugin" ] || continue
  plugin_name=$(basename "$plugin")
  if [ ! -e "$DATA_HOME/plugins/$plugin_name" ]; then
    cp -R "$plugin" "$DATA_HOME/plugins/$plugin_name"
  fi
done
install -m 0755 "$BINARY" "$APP_HOME/trufflerr"
install -m 0644 "$SERVICE_FILE" /etc/systemd/system/trufflerr.service
systemctl daemon-reload
systemctl enable --now trufflerr.service

echo "Installed. Logs: journalctl -u trufflerr -f"
