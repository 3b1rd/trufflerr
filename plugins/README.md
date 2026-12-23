# Plugins

Each folder in the plugin directory contains a `manifest.json` and the executable files for that plugin. Copy `template/` to get started. Plugins receive one JSON object on stdin (`action` and `input`) and must write one JSON object to stdout (`ok`, `message`, and optional `items`). Keep stdout reserved for that response; send logs to stderr. The bundled examples use Python 3 and its standard library; no third-party packages are required.

Plugins run only when an action is selected. When Trufflerr runs as root, plugin processes are started as the unprivileged `nobody` user; keep plugin files readable and executable by that user. A plugin still has outbound network access, so install only code you trust.

For WiGLE, copy `wigle/.env.example` to `wigle/.env`, fill in the API Name and API Token, then run `chmod 600 wigle/.env`. Only environment names listed by a plugin in its manifest are passed to it.

## Local device plugins

Choose **Read** in the selected plugin and then **Run plugin** on the LCD. Run it again to refresh the snapshot. All three actions use Python 3, require no credentials and make no network requests.

| Plugin | Data source | Result |
| --- | --- | --- |
| Temperature | Linux thermal zones under `/sys/class/thermal` | Up to eight readings in Celsius. **No sensor** means there was no readable zone. |
| Memory | `/proc/meminfo` | Total and available RAM, percentage in use and used swap. |
| Uptime | `/proc/uptime` and `/proc/loadavg` | Days and time since boot, plus load averages over 1, 5 and 15 minutes. |

## PiSugar

On Raspberry Pi OS, installation and upgrades through `deploy/install-service.sh` install the PiSugar Power Manager server if missing and start it if stopped. A fresh setup enables I²C via `raspi-config` when available and uses the package default (PiSugar 3). For PiSugar 2, run `sudo dpkg-reconfigure pisugar-server` and select the board. Existing settings are preserved. The manager can expose network services, including its web interface on port 8421. Restrict access to trusted devices.

To skip setup on a device without PiSugar, run `sudo TRUFFLERR_INSTALL_PISUGAR=0 sh deploy/install-on-device.sh` from the checkout. If setup fails, Trufflerr installation continues. Retry with `sudo sh deploy/install-pisugar.sh`.

Requires Python 3.9+ and [PiSugar Power Manager](https://docs.pisugar.com/docs/product-wiki/battery/pisugar-power-manager) configured for the attached board. Select **Management → Plugins → PiSugar → Battery level → Run plugin** or run the action in WebUI. Run again for a new snapshot.

The plugin requests only `get battery` and `get model`. It tries the local Unix socket at `/tmp/pisugar-server.sock` and then TCP at `127.0.0.1:8423`. If neither is accessible, check the local service and its socket permissions. No external connection or direct I²C access is needed.

Both 2 LED variants map to PiSugar 2. PiSugar 2 Pro is shown as 2+. The official manager groups 3 and 3+ together. If it reports only PiSugar 3, the display reads **3 / 3+**. To identify a known board, put `PISUGAR_3_VARIANT=3+` or `PISUGAR_3_VARIANT=3` in the installed plugin's `.env` file under `/var/lib/trufflerr/plugins/pisugar/` with mode 0600. This optional label only applies to the shared model name.
