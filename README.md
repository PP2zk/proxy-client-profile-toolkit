# Proxy Client Profile Toolkit

This toolkit captures decrypted Clash/Mihomo profiles from Windows clients that
use a vendor UI plus embedded-core proxy architecture. It is intentionally
vendor-neutral: client executable names, install paths, output labels, and
target app paths live in YAML config files.

Do not publish generated profiles, captured IPC logs, or Shadowrocket exports.
They usually contain proxy credentials.

## Supported Client Shape

This project targets Windows clients with this general shape:

- A vendor-branded UI executable starts an embedded Clash/Mihomo-compatible core.
- The UI passes a local IPC socket or port argument to the core.
- The core answers a `getConfig` request with the decrypted runtime profile.

It will not work for every custom client. If the vendor changed the core IPC
protocol or does not pass the full decrypted profile through `getConfig`, the
proxy may capture logs but the exporter will not find a usable config.

## Files

```text
proxy-client-profile-toolkit/
  config.yaml
  capture_profile.py
  validate_config.py
  export_config_from_ipc.py
  install_flclash_profile.py
  install_clash_verge_profile.py
  convert_clash_profile_to_shadowrocket.py
  toolkit_config.py
  LICENSE
  tools/
    core_ipc_proxy.c
```

`config.yaml` is the tracked generic template. Create a client-specific config
when you do not want to edit it directly. Local YAML configs such as
`flashfox.yaml` are ignored by the included `.gitignore` by default.

## Requirements

- Windows
- Python package: `pyyaml`
- A supported proxy client installed
- `gcc`, used to build the IPC proxy helper from `tools/core_ipc_proxy.c`

Install the Python dependency before running the scripts:

```shell
python -m pip install pyyaml
```

On Windows builds where Python does not expose `socket.AF_UNIX`, the validation
helper falls back to Winsock AF_UNIX directly.

## Configure

Edit `config.yaml`, or create/pass a client-specific config:

```shell
python .\capture_profile.py --config .\<client>.yaml
```

Important keys:

- `client_install_dir`: client program directory containing the UI executable
  and embedded core executable.
- `client_exe_name`: UI executable name.
- `client_core_exe_name`: embedded core executable name.
- `client_process_name` / `client_core_process_name`: optional process names to
  stop during capture. Leave empty to derive them from the executable names.
- `profile_path`: output path for the generated usable profile. Relative paths
  are resolved from this toolkit directory.
- `ipc_log_dir`: temporary directory for captured IPC logs. Relative paths are
  resolved from this toolkit directory. Capture cleans these logs at startup and
  again when it exits, including after `Ctrl+C`.
- `capture_wait_seconds`: maximum time to capture IPC traffic. Capture checks
  every 5 seconds and stops early once a usable `getConfig` response appears.
- `capture_hide_client_ui`: hide the client UI window while capture is running.
  Defaults to `true`; pass `--show-client-ui` to override for one run.
- `gcc_path`: optional path to `gcc` for building the IPC proxy helper.
- `export_keep_controller`: keep local controller and secret fields in exports.
- `flclash_data_dir`: FlClash user data directory.
- `flclash_label` / `flclash_create_missing`: FlClash profile row matching and
  creation behavior.
- `clash_verge_data_dir`: Clash Verge user data directory.
- `clash_verge_uid` / `clash_verge_name`: Clash Verge local profile identity.
- `shadowrocket_*`: Shadowrocket output paths and temporary HTTP serving
  behavior.
- `*_set_current`, `*_runtime_config`, `*_disable_system_proxy`: default install
  behavior for each target client.
- `*_cleanup_backups`: after installing, validate the installed profile with the
  configured Clash/Mihomo core and delete only the backups created by that
  install run if validation succeeds.

## Capture Profile

Run from this toolkit directory:

```shell
python .\capture_profile.py
```

With a client-specific config:

```shell
python .\capture_profile.py --config .\<client>.yaml
```

What it does:

1. Stops the configured client and core processes.
2. Temporarily renames the configured core executable to `*.real.exe`.
3. Builds `tools\core_ipc_proxy.exe` if needed, then copies it in place of the
   configured core executable.
4. Starts the configured client and captures the UI/core IPC traffic into the
   toolkit `ipc_logs` directory, checking every 5 seconds and stopping early
   once the decrypted profile is present. By default, the client window is
   hidden while capture is running.
5. Restores the original core.
6. Exports and validates `extracted_profile.yaml`, then removes the temporary
   IPC logs.

During export, legacy `rule` entries are converted into standard `rules`
entries. If neither field contains any rules, the exporter adds a fallback
`MATCH,<main proxy group>` rule so the profile still routes traffic.

## Install Into FlClash

```shell
python .\install_flclash_profile.py
```

With a client-specific config:

```shell
python .\install_flclash_profile.py --config .\<client>.yaml
```

By default this reads the selected YAML config, copies the configured profile
(`profile_path`, default `extracted_profile.yaml`) into FlClash, creates a
profile DB row if needed, updates FlClash `config.yaml`, validates the
installed profile with the configured Clash/Mihomo core, then deletes only the
backups created by that install run if validation succeeds.

The generic `config.yaml` does not set the imported profile as current and does
not disable FlClash system proxy/TUN by default. To enable those actions for one
run:

```shell
python .\install_flclash_profile.py --current --disable-system-proxy
```

Temporary overrides are also available:

```shell
python .\install_flclash_profile.py --no-runtime-config --no-disable-system-proxy
```

To keep per-run backups:

```shell
python .\install_flclash_profile.py --no-cleanup-backups
```

## Install Into Clash Verge

```shell
python .\install_clash_verge_profile.py
```

With a client-specific config:

```shell
python .\install_clash_verge_profile.py --config .\<client>.yaml
```

By default this registers a local profile in `profiles.yaml`, updates
`clash-verge.yaml` and `clash-verge-check.yaml`, validates the installed profile
with the configured Clash/Mihomo core, then deletes only the backups created by
that install run if validation succeeds.

The generic `config.yaml` does not set the imported profile as current and does
not disable Verge system proxy/proxy guard/TUN by default. To enable those
actions for one run:

```shell
python .\install_clash_verge_profile.py --current --disable-system-proxy
```

The installer also registers Clash Verge enhancement files for `Edit Rules`,
`Edit Proxies`, and `Edit Proxy Groups`. On later installs with the same
`clash_verge_uid`, existing enhancement files are kept so manual rule changes
survive subscription/profile updates.

```shell
python .\install_clash_verge_profile.py --no-cleanup-backups
```

Both installers use `client_install_dir` and `client_core_exe_name` from the
selected config to run the same Clash/Mihomo validation helper used during
capture. If validation fails, the backups from that run are kept.

## Export From Existing Logs Only

`capture_profile.py` removes its temporary IPC logs when it exits. If you saved
logs separately:

```shell
python .\export_config_from_ipc.py
```

With a client-specific config:

```shell
python .\export_config_from_ipc.py --config .\<client>.yaml
```

Legacy `rule` entries are converted into standard `rules` entries during export.

## Convert For Shadowrocket

Shadowrocket does not use the full Clash/Mihomo YAML model in the same way as
FlClash or Clash Verge. Convert the proxies into a Shadowrocket subscription
instead:

```shell
python .\convert_clash_profile_to_shadowrocket.py
```

With a client-specific config:

```shell
python .\convert_clash_profile_to_shadowrocket.py --config .\<client>.yaml
```

By default this writes temporary files:

```text
shadowrocket_links.txt
shadowrocket_subscription_base64.txt
```

`shadowrocket_links.txt` is the plain intermediate list: one proxy URI per
line. `shadowrocket_subscription_base64.txt` is the file to use as a
Shadowrocket subscription body; it is the plain URI list encoded as base64.

By default, when `shadowrocket_serve` is true, the script starts a temporary HTTP
server bound to `shadowrocket_serve_host` and prints the subscription URL to add
in Shadowrocket. After Shadowrocket finishes adding/updating the subscription,
press `Enter` in the terminal; the script stops the server and deletes both
temporary Shadowrocket output files.

To generate the subscription file without serving it:

```shell
python .\convert_clash_profile_to_shadowrocket.py --no-serve
```

In non-serving mode the script keeps `shadowrocket_subscription_base64.txt` and
deletes `shadowrocket_links.txt`. The URL contains proxy credentials, so only
run the temporary server on a trusted LAN.

Best-effort supported proxy types:

```text
ss, ssr, trojan, vmess, vless, http, socks/socks5, hysteria, hysteria2/hy2, tuic, snell
```

Import support depends on the Shadowrocket version and server-side
compatibility. If a node imports but cannot connect, test a single generated
link first.

## What The Rule Fix Does

Some proxy clients can return a profile with working proxies, proxy groups, and
usable routing rules under a legacy singular key:

```yaml
mode: rule
rule:
  - DOMAIN-SUFFIX,example.com,DIRECT
rules: []
```

Clash-compatible clients expect the plural `rules` key, so the exporter moves
the legacy entries into `rules` and removes the legacy `rule` key. If no rules
exist at all, it adds a fallback `MATCH,<main proxy group>` rule.

## Open Source Hygiene

Before publishing:

- Keep generated profiles out of git.
- Keep `ipc_logs` out of git.
- Keep Shadowrocket link/subscription outputs out of git.
- Client-specific YAML configs are ignored by default; review them before
  unignoring or publishing.
- Do not commit helper `.exe` files; build them locally from `tools/core_ipc_proxy.c`.

The included `.gitignore` covers local YAML profiles/configs, IPC logs,
Shadowrocket outputs, helper `.exe` builds, and Python cache files.

## Helper Builds

`capture_profile.py` builds `tools/core_ipc_proxy.exe` when the `.exe` is
missing or older than `tools/core_ipc_proxy.c`. The helper binary is a local
build artifact and should not be committed. If `gcc` is not on `PATH`, set
`gcc_path` in the selected YAML config to the full path of your local `gcc.exe`.

## License

MIT. See `LICENSE`.
