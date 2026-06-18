#!/usr/bin/env python3
"""
Export a decrypted Clash/Mihomo profile from captured core IPC logs.

The companion IPC proxy writes line-delimited JSON messages. The embedded core's
getConfig response contains the decrypted profile as a JSON object, which can be
written back out as a Clash/Mihomo-readable config.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from toolkit_config import bool_value, default_config_path, load_config, path_value, safe_dump, value


PROJECT_DIR = Path(__file__).resolve().parent


def safe_print(message: str) -> None:
    encoding = sys.stdout.encoding or "utf-8"
    print(message.encode(encoding, errors="backslashreplace").decode(encoding, errors="replace"))


def latest_core_to_ui(log_dir: Path) -> Path | None:
    files = sorted(log_dir.glob("*_core_to_ui.bin"), key=lambda p: p.stat().st_mtime, reverse=True)
    return files[0] if files else None


def configured_log_dir(config: dict[str, Any]) -> Path:
    if value(config, "ipc_log_dir", "") not in (None, ""):
        return path_value(config, "ipc_log_dir", "ipc_logs")

    return PROJECT_DIR / "ipc_logs"


def load_configs(path: Path) -> list[dict[str, Any]]:
    configs: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        if msg.get("method") == "getConfig" and isinstance(msg.get("data"), dict):
            data = msg["data"]
            if isinstance(data.get("proxies"), list) and isinstance(data.get("proxy-groups"), list):
                configs.append(data)
    return configs


def sort_config(config: dict[str, Any]) -> dict[str, Any]:
    preferred = [
        "mixed-port",
        "port",
        "socks-port",
        "redir-port",
        "tproxy-port",
        "allow-lan",
        "bind-address",
        "mode",
        "log-level",
        "ipv6",
        "unified-delay",
        "tcp-concurrent",
        "find-process-mode",
        "global-ua",
        "external-controller",
        "secret",
        "dns",
        "proxy-providers",
        "rule-providers",
        "proxies",
        "proxy-groups",
        "rules",
    ]
    out: dict[str, Any] = {}
    for key in preferred:
        if key in config:
            out[key] = config[key]
    for key, value in config.items():
        if key not in out:
            out[key] = value
    return out


def pick_main_group(config: dict[str, Any]) -> str:
    groups = config.get("proxy-groups") or []
    if not groups:
        raise SystemExit("profile has no proxy-groups")
    for group in groups:
        if group.get("type") == "select" and group.get("name"):
            return str(group["name"])
    return str(groups[0]["name"])


def normalize_rules(config: dict[str, Any]) -> tuple[dict[str, Any], int, bool]:
    config = dict(config)
    rules = config.get("rules")
    legacy_rules = config.get("rule")
    removed_legacy_key = "rule" in config

    if isinstance(rules, list) and rules:
        config.pop("rule", None)
        return config, 0, removed_legacy_key

    if isinstance(legacy_rules, list) and legacy_rules:
        config["rules"] = list(legacy_rules)
        config.pop("rule", None)
        return config, len(legacy_rules), removed_legacy_key

    config.pop("rule", None)
    return config, 0, removed_legacy_key


def ensure_usable_rules(config: dict[str, Any]) -> tuple[dict[str, Any], str | None]:
    config = dict(config)
    if isinstance(config.get("rules"), list) and config["rules"]:
        return config, None

    match_group = pick_main_group(config)
    config["mode"] = "rule"
    config["rules"] = [f"MATCH,{match_group}"]
    return config, match_group


def sanitize_for_import(config: dict[str, Any], keep_controller: bool) -> dict[str, Any]:
    config = dict(config)
    if not keep_controller:
        for key in [
            "external-controller",
            "external-controller-pipe",
            "external-controller-unix",
            "external-controller-tls",
            "external-controller-cors",
            "external-ui",
            "external-ui-url",
            "external-ui-name",
            "external-doh-server",
            "secret",
        ]:
            config.pop(key, None)
    return config


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Export decrypted Clash/Mihomo config from captured core IPC logs.")
    parser.add_argument("--config", type=Path, default=default_config_path())
    parser.add_argument("--log", type=Path, help="specific *_core_to_ui.bin log file")
    parser.add_argument("--log-dir", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--index", type=int, default=-1, help="which getConfig response to export; default last")
    parser.add_argument("--json", action="store_true", help="write JSON instead of YAML")
    parser.add_argument(
        "--keep-controller",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="keep external-controller and secret fields",
    )
    args = parser.parse_args(argv)
    config_data = load_config(args.config)

    log_dir = args.log_dir or configured_log_dir(config_data)
    output = args.output or path_value(config_data, "profile_path", "extracted_profile.yaml")
    keep_controller = (
        args.keep_controller
        if args.keep_controller is not None
        else bool_value(config_data, "export_keep_controller", False)
    )

    log = args.log or latest_core_to_ui(log_dir)
    if not log or not log.is_file():
        print(f"No core_to_ui IPC log found under {log_dir}", file=sys.stderr)
        return 2

    configs = load_configs(log)
    if not configs:
        print(f"No getConfig response with proxies/proxy-groups found in {log}", file=sys.stderr)
        return 1

    config = configs[args.index]
    config = sanitize_for_import(config, keep_controller)
    config, imported_legacy_rules, removed_legacy_key = normalize_rules(config)
    config, match_group = ensure_usable_rules(config)
    config = sort_config(config)

    output.parent.mkdir(parents=True, exist_ok=True)
    if args.json:
        output.write_text(json.dumps(config, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    else:
        output.write_text(
            safe_dump(config, allow_unicode=True, sort_keys=False, default_flow_style=False),
            encoding="utf-8",
        )

    safe_print(f"exported: {output}")
    safe_print(
        f"source: {log} | proxies={len(config.get('proxies') or [])} "
        f"groups={len(config.get('proxy-groups') or [])} rules={len(config.get('rules') or [])}"
    )
    if imported_legacy_rules:
        safe_print(f"converted legacy rule entries to rules: {imported_legacy_rules}")
    elif removed_legacy_key:
        safe_print("removed legacy rule key")
    if match_group:
        safe_print(f"added fallback final rule: MATCH,{match_group}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
