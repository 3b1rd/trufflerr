#!/bin/sh
set -eu

GPIO=24
CONFIG_LINE="dtoverlay=pwm-gpio,gpio=$GPIO"

fail() {
  printf 'Error: %s\n' "$1" >&2
  exit 1
}

if [ "$(id -u)" -ne 0 ]; then
  fail "Run this script as root."
fi

if [ -f /boot/firmware/config.txt ]; then
  BOOT_CONFIG=/boot/firmware/config.txt
elif [ -f /boot/config.txt ]; then
  BOOT_CONFIG=/boot/config.txt
else
  fail "Could not find Raspberry Pi boot config.txt."
fi

find_backlight_pwm() {
  for chip in /sys/class/pwm/pwmchip*; do
    [ -r "$chip/device/of_node/compatible" ] || continue
    compatible=$(tr '\000' ' ' < "$chip/device/of_node/compatible")
    case "$compatible" in
      *pwm-gpio*) ;;
      *) continue ;;
    esac
    [ -r "$chip/device/of_node/gpios" ] || continue
    gpio_cells=$(od -An -tx1 "$chip/device/of_node/gpios" | tr -d ' \n')
    case "$gpio_cells" in
      ????????00000018*) return 0 ;;
    esac
  done
  return 1
}

if ! grep -Fqx "$CONFIG_LINE" "$BOOT_CONFIG"; then
  printf '\n%s\n' "$CONFIG_LINE" >> "$BOOT_CONFIG"
fi

if ! find_backlight_pwm; then
  command -v dtoverlay >/dev/null 2>&1 || fail "dtoverlay is unavailable; update Raspberry Pi OS firmware."
  dtoverlay pwm-gpio "gpio=$GPIO" || fail "Could not load the pwm-gpio overlay. The running kernel must include CONFIG_PWM_GPIO and the pwm-gpio overlay."
  if command -v modprobe >/dev/null 2>&1; then
    modprobe pwm-gpio 2>/dev/null || true
  fi
fi

attempt=0
while [ "$attempt" -lt 20 ]; do
  if find_backlight_pwm; then
    printf 'Kernel PWM for LCD backlight is ready on GPIO%s.\n' "$GPIO"
    exit 0
  fi
  attempt=$((attempt + 1))
  sleep 0.1
done

fail "The kernel did not expose a PWM controller for GPIO$GPIO. Update Raspberry Pi OS to a kernel with pwm-gpio support, then run this installer again."

printf 'Kernel PWM for LCD backlight is ready on GPIO%s.\n' "$GPIO"
