# Plugins

Each folder in the plugin directory contains a `manifest.json` and the executable files for that plugin. Copy `template/` to get started. Plugins receive one JSON object on stdin (`action` and `input`) and must write one JSON object to stdout (`ok`, `message`, and optional `items`). Keep stdout reserved for that response; send logs to stderr. The bundled examples use Python 3 and its standard library; no third-party packages are required.

Plugins run only when an action is selected. When Trufflerr runs as root, plugin processes are started as the unprivileged `nobody` user; keep plugin files readable and executable by that user. A plugin still has outbound network access, so install only code you trust.

For WiGLE, copy `wigle/.env.example` to `wigle/.env`, fill in the API Name and API Token, then run `chmod 600 wigle/.env`. Only environment names listed by a plugin in its manifest are passed to it.
