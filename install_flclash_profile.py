#!/usr/bin/env python3
"""Install an extracted Clash/Mihomo profile into FlClash only."""

from __future__ import annotations

import argparse
import json
import shutil
import sqlite3
import time
from pathlib import Path
from typing import Any

from toolkit_config import bool_value, default_config_path, load_config, path_value, safe_load, value
from validate_config import ValidationTransportError, run_validation


def clean_text(raw: Any) -> str:
    return "" if raw in (None, "") else str(raw)


def backup_file(path: Path, backups: list[Path]) -> Path:
    timestamp = int(time.time())
    backup = path.with_suffix(path.suffix + f".bak-{timestamp}")
    counter = 1
    while backup.exists():
        backup = path.with_suffix(path.suffix + f".bak-{timestamp}-{counter}")
        counter += 1
    shutil.copy2(path, backup)
    backups.append(backup)
    return backup


def pick_default_group(profile: Path) -> str:
    config = safe_load(profile.read_text(encoding="utf-8")) or {}
    groups = config.get("proxy-groups") or []
    for group in groups:
        if group.get("type") == "select" and group.get("name"):
            return str(group["name"])
    if groups and groups[0].get("name"):
        return str(groups[0]["name"])
    return ""


def pick_default_selection(profile: Path, group_name: str) -> str:
    config = safe_load(profile.read_text(encoding="utf-8")) or {}
    group_names = {str(group.get("name")) for group in config.get("proxy-groups") or [] if group.get("name")}
    for group in config.get("proxy-groups") or []:
        if group.get("name") == group_name:
            proxies = group.get("proxies") or []
            for proxy in proxies:
                if str(proxy) not in group_names and proxy not in {"DIRECT", "REJECT"}:
                    return str(proxy)
            if proxies:
                return str(proxies[0])
    return ""


def create_flclash_profile_row(db_path: Path, label: str, current_group_name: str, selected_proxy: str) -> int:
    now = int(time.time())
    profile_id = int(time.time() * 1000000)
    selected_map = json.dumps({current_group_name: selected_proxy}, ensure_ascii=False) if current_group_name else "{}"

    con = sqlite3.connect(str(db_path))
    try:
        max_order = con.execute("select coalesce(max([order]), -1) from profiles").fetchone()[0]
        con.execute(
            """
            insert into profiles (
                id, label, current_group_name, url, last_update_date, overwrite_type,
                script_id, auto_update_duration_millis, subscription_info, auto_update,
                selected_map, unfold_set, [order]
            ) values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                profile_id,
                label,
                current_group_name,
                "",
                now,
                "standard",
                None,
                86400000,
                None,
                0,
                selected_map,
                "[]",
                int(max_order) + 1,
            ),
        )
        con.commit()
    finally:
        con.close()
    return profile_id


def find_or_create_profile_id(db_path: Path, profile: Path, label: str, create_missing: bool, backups: list[Path]) -> int:
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        rows = con.execute("select id,label from profiles order by [order], id").fetchall()
    finally:
        con.close()

    label_text = label.lower()
    matches = [row for row in rows if label_text and label_text in str(row[1]).lower()]
    if matches:
        return int(matches[-1][0])
    if not create_missing:
        raise SystemExit(f"Could not find a FlClash profile row containing {label!r}; pass --id or use --create.")

    current_group_name = pick_default_group(profile)
    selected_proxy = pick_default_selection(profile, current_group_name)
    backup_file(db_path, backups)
    return create_flclash_profile_row(db_path, label, current_group_name, selected_proxy)


def update_preferences(
    prefs_path: Path,
    profile_id: int,
    make_current: bool,
    disable_system_proxy: bool,
    backups: list[Path],
) -> None:
    if not make_current and not disable_system_proxy:
        return

    backup_file(prefs_path, backups)
    prefs = json.loads(prefs_path.read_text(encoding="utf-8"))
    config = json.loads(prefs.get("flutter.config", "{}"))

    if make_current:
        config["currentProfileId"] = profile_id

    if disable_system_proxy:
        network_props = config.setdefault("networkProps", {})
        network_props["systemProxy"] = False

        vpn_props = config.setdefault("vpnProps", {})
        vpn_props["enable"] = False
        vpn_props["systemProxy"] = False

        patch = config.setdefault("patchClashConfig", {})
        patch_tun = patch.setdefault("tun", {})
        patch_tun["enable"] = False

    prefs["flutter.config"] = json.dumps(config, ensure_ascii=False, separators=(",", ":"))
    prefs_path.write_text(json.dumps(prefs, ensure_ascii=False), encoding="utf-8")


def resolve_validation_core(config: dict[str, Any], core: Path | None) -> Path:
    if core is not None:
        return core.resolve()

    install_dir = path_value(config, "client_install_dir", "")
    core_name = clean_text(value(config, "client_core_exe_name", ""))
    if not str(install_dir) or not core_name:
        raise SystemExit("client_install_dir and client_core_exe_name are required for backup cleanup validation")
    return (install_dir / core_name).resolve()


def validate_profile(core: Path, profile: Path) -> None:
    if not core.is_file():
        raise SystemExit(f"core not found for backup cleanup validation: {core}")

    try:
        response = run_validation(core, profile)
    except ValidationTransportError as exc:
        raise SystemExit(f"{exc}; keeping backups") from exc
    if response:
        print(response, end="" if response.endswith("\n") else "\n")
    if '"code":0' not in response:
        raise SystemExit("core validation did not return code 0; keeping backups")


def cleanup_backup_files(backups: list[Path]) -> int:
    deleted = 0
    for backup in backups:
        try:
            backup.unlink()
        except FileNotFoundError:
            continue
        deleted += 1
    return deleted


def install_profile(
    profile: Path,
    flclash_dir: Path,
    profile_id: int | None,
    label: str,
    create_missing: bool,
    make_current: bool,
    disable_system_proxy: bool,
    write_runtime_config: bool,
) -> tuple[Path, int, list[Path]]:
    backups: list[Path] = []
    profiles_dir = flclash_dir / "profiles"
    db_path = flclash_dir / "database.sqlite"
    prefs_path = flclash_dir / "shared_preferences.json"

    if profile_id is None:
        profile_id = find_or_create_profile_id(db_path, profile, label, create_missing, backups)

    profiles_dir.mkdir(parents=True, exist_ok=True)
    dst = profiles_dir / f"{profile_id}.yaml"
    if dst.exists():
        backup_file(dst, backups)
    shutil.copy2(profile, dst)

    update_preferences(prefs_path, profile_id, make_current, disable_system_proxy, backups)

    if write_runtime_config:
        runtime_config = flclash_dir / "config.yaml"
        if runtime_config.exists():
            backup_file(runtime_config, backups)
        shutil.copy2(profile, runtime_config)

    return dst, profile_id, backups


def main() -> int:
    parser = argparse.ArgumentParser(description="Install an extracted Clash/Mihomo profile into FlClash.")
    parser.add_argument("--config", type=Path, default=default_config_path())
    parser.add_argument("--profile", type=Path)
    parser.add_argument("--dir", type=Path)
    parser.add_argument("--id", type=int, help="FlClash profile id. Defaults to the last DB row matching --label.")
    parser.add_argument("--label")
    parser.add_argument(
        "--create",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Create a FlClash profile DB row if no matching row exists. Enabled by default.",
    )
    parser.add_argument(
        "--current",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Set FlClash currentProfileId to this profile.",
    )
    parser.add_argument(
        "--disable-system-proxy",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Disable FlClash automatic system proxy and TUN toggles.",
    )
    parser.add_argument(
        "--runtime-config",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Also overwrite FlClash config.yaml with this profile.",
    )
    parser.add_argument(
        "--cleanup-backups",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Validate the installed profile with a Clash/Mihomo core, then delete backups created by this run.",
    )
    parser.add_argument(
        "--core",
        type=Path,
        help="Core executable used for --cleanup-backups validation. Defaults to client_install_dir/client_core_exe_name.",
    )
    args = parser.parse_args()
    config_data = load_config(args.config)

    profile = (args.profile or path_value(config_data, "profile_path", "extracted_profile.yaml")).resolve()
    if not profile.is_file():
        raise SystemExit(f"profile not found: {profile}")
    flclash_dir = (args.dir or path_value(config_data, "flclash_data_dir", Path.home() / "AppData/Roaming/com.follow/clash")).resolve()
    label = args.label or str(value(config_data, "flclash_label", "Extracted Profile"))
    create_missing = args.create if args.create is not None else bool_value(config_data, "flclash_create_missing", True)
    make_current = args.current if args.current is not None else bool_value(config_data, "flclash_set_current", False)
    disable_system_proxy = (
        args.disable_system_proxy
        if args.disable_system_proxy is not None
        else bool_value(config_data, "flclash_disable_system_proxy", False)
    )
    write_runtime_config = (
        args.runtime_config
        if args.runtime_config is not None
        else bool_value(config_data, "flclash_runtime_config", True)
    )
    cleanup_backups = (
        args.cleanup_backups
        if args.cleanup_backups is not None
        else bool_value(config_data, "flclash_cleanup_backups", True)
    )

    dst, profile_id, backups = install_profile(
        profile,
        flclash_dir,
        args.id,
        label,
        create_missing,
        make_current,
        disable_system_proxy,
        write_runtime_config,
    )

    deleted_backups = 0
    if cleanup_backups:
        core = resolve_validation_core(config_data, args.core)
        validate_profile(core, dst)
        deleted_backups = cleanup_backup_files(backups)

    print(f"FlClash profile written: {dst}")
    print(f"FlClash profile id: {profile_id}")
    if make_current:
        print("FlClash currentProfileId updated.")
    if disable_system_proxy:
        print("FlClash system proxy/TUN auto-enable disabled.")
    if write_runtime_config:
        print("FlClash runtime config.yaml updated.")
    if cleanup_backups:
        print(f"Clash/Mihomo core validation passed: {dst}")
        print(f"Backups created by this run deleted: {deleted_backups}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
