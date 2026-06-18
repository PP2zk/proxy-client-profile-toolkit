#!/usr/bin/env python3
"""Install an extracted Clash/Mihomo profile into Clash Verge Rev only."""

from __future__ import annotations

import argparse
import shutil
import time
from pathlib import Path
from typing import Any

from toolkit_config import bool_value, default_config_path, load_config, path_value, safe_dump, safe_load, value
from validate_config import ValidationTransportError, run_validation


YAML_ENHANCEMENT_TYPES = ("merge", "rules", "proxies", "groups")
OPTION_TYPES = (*YAML_ENHANCEMENT_TYPES, "script")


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


def companion_uid(uid: str, kind: str) -> str:
    return f"{uid}_{kind}"


def companion_file(uid: str, kind: str) -> str:
    suffix = ".js" if kind == "script" else ".yaml"
    return f"{companion_uid(uid, kind)}{suffix}"


def default_option_refs(uid: str) -> dict[str, str]:
    return {kind: companion_uid(uid, kind) for kind in OPTION_TYPES}


def existing_option_refs(uid: str, profile_item: dict[str, Any] | None) -> dict[str, str]:
    refs = default_option_refs(uid)
    option = profile_item.get("option") if isinstance(profile_item, dict) else None
    if not isinstance(option, dict):
        return refs

    for kind in OPTION_TYPES:
        option_uid = clean_text(option.get(kind)).strip()
        if option_uid:
            refs[kind] = option_uid
    return refs


def profile_options(profile_item: dict[str, Any] | None, option_refs: dict[str, str]) -> dict[str, Any]:
    option = profile_item.get("option") if isinstance(profile_item, dict) else None
    options = dict(option) if isinstance(option, dict) else {}
    options = {key: val for key, val in options.items() if val not in (None, "")}
    options.update(option_refs)
    return options


def safe_registry_file(raw: Any, fallback: str) -> str:
    text = clean_text(raw).strip()
    if not text:
        return fallback
    path = Path(text)
    if path.is_absolute() or ".." in path.parts:
        return fallback
    return text


def existing_companion_files(items: list[Any], option_refs: dict[str, str]) -> dict[str, str]:
    by_uid: dict[str, dict[str, Any]] = {
        str(item.get("uid")): item
        for item in items
        if isinstance(item, dict) and item.get("uid") is not None
    }
    files: dict[str, str] = {}
    for kind, option_uid in option_refs.items():
        fallback = f"{option_uid}.js" if kind == "script" else f"{option_uid}.yaml"
        files[kind] = safe_registry_file(by_uid.get(option_uid, {}).get("file"), fallback)
    return files


def companion_template(kind: str) -> str:
    if kind == "merge":
        return "# Profile Enhancement Merge Template for Clash Verge\n\nprofile:\n  store-selected: true\n"
    if kind == "script":
        return "// Define main function (script entry)\n\nfunction main(config, profileName) {\n  return config;\n}\n"

    title = {
        "rules": "Rules",
        "proxies": "Proxies",
        "groups": "Groups",
    }[kind]
    return (
        f"# Profile Enhancement {title} Template for Clash Verge\n\n"
        "prepend: []\n\n"
        "append: []\n\n"
        "delete: []\n"
    )


def install_companion_profiles(profiles_dir: Path, companion_files: dict[str, str], backups: list[Path]) -> None:
    for kind in OPTION_TYPES:
        path = profiles_dir / companion_files[kind]
        if path.exists():
            continue
        path.write_text(companion_template(kind), encoding="utf-8")


def ensure_companion_profile_items(
    items: list[Any],
    option_refs: dict[str, str],
    companion_files: dict[str, str],
    updated: int,
) -> None:
    companion_uids = set(option_refs.values())
    items[:] = [
        item
        for item in items
        if not (isinstance(item, dict) and item.get("uid") in companion_uids)
    ]
    for kind in OPTION_TYPES:
        items.append(
            {
                "uid": option_refs[kind],
                "type": kind,
                "name": None,
                "file": companion_files[kind],
                "updated": updated,
            }
        )


def update_profiles_yaml(
    profiles_yaml: Path,
    uid: str,
    name: str,
    make_current: bool,
    backups: list[Path],
) -> dict[str, str]:
    if profiles_yaml.exists():
        backup_file(profiles_yaml, backups)
        data = safe_load(profiles_yaml.read_text(encoding="utf-8")) or {}
        if not isinstance(data, dict):
            raise SystemExit(f"profiles registry must be a YAML mapping: {profiles_yaml}")
    else:
        data = {}

    items = data.get("items") or []
    if not isinstance(items, list):
        raise SystemExit(f"profiles registry items must be a list: {profiles_yaml}")

    updated = int(time.time())
    old_item = next(
        (item for item in items if isinstance(item, dict) and item.get("uid") == uid),
        None,
    )
    option_refs = existing_option_refs(uid, old_item)
    options = profile_options(old_item, option_refs)
    companion_files = existing_companion_files(items, option_refs)
    items = [item for item in items if not (isinstance(item, dict) and item.get("uid") == uid)]
    items.append(
        {
            "uid": uid,
            "type": "local",
            "name": name,
            "file": f"{uid}.yaml",
            "updated": updated,
            "option": options,
        }
    )
    ensure_companion_profile_items(items, option_refs, companion_files, updated)
    data["items"] = items

    if make_current:
        data["current"] = uid

    profiles_yaml.write_text(
        safe_dump(data, allow_unicode=True, sort_keys=False, default_flow_style=False),
        encoding="utf-8",
    )
    return companion_files


def disable_verge_system_proxy(verge_yaml: Path, backups: list[Path]) -> None:
    if not verge_yaml.exists():
        return

    backup_file(verge_yaml, backups)
    config = safe_load(verge_yaml.read_text(encoding="utf-8")) or {}
    config["enable_system_proxy"] = False
    config["enable_tun_mode"] = False
    config["enable_proxy_guard"] = False
    verge_yaml.write_text(
        safe_dump(config, allow_unicode=True, sort_keys=False, default_flow_style=False),
        encoding="utf-8",
    )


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
    verge_dir: Path,
    uid: str,
    name: str,
    make_current: bool,
    disable_system_proxy: bool,
    write_runtime_config: bool,
) -> tuple[Path, Path, list[Path]]:
    backups: list[Path] = []
    profiles_dir = verge_dir / "profiles"
    profiles_yaml = verge_dir / "profiles.yaml"
    verge_yaml = verge_dir / "verge.yaml"

    profiles_dir.mkdir(parents=True, exist_ok=True)
    dst = profiles_dir / f"{uid}.yaml"
    if profile.resolve() != dst.resolve() and dst.exists():
        backup_file(dst, backups)
    if profile.resolve() != dst.resolve():
        shutil.copy2(profile, dst)

    companion_files = update_profiles_yaml(profiles_yaml, uid, name, make_current, backups)
    install_companion_profiles(profiles_dir, companion_files, backups)

    if disable_system_proxy:
        disable_verge_system_proxy(verge_yaml, backups)

    if write_runtime_config:
        for runtime_name in ("clash-verge.yaml", "clash-verge-check.yaml"):
            runtime_config = verge_dir / runtime_name
            if runtime_config.exists():
                backup_file(runtime_config, backups)
            shutil.copy2(profile, runtime_config)

    return dst, profiles_yaml, backups


def main() -> int:
    parser = argparse.ArgumentParser(description="Install an extracted Clash/Mihomo profile into Clash Verge Rev.")
    parser.add_argument("--config", type=Path, default=default_config_path())
    parser.add_argument("--profile", type=Path)
    parser.add_argument("--dir", type=Path)
    parser.add_argument("--uid")
    parser.add_argument("--name")
    parser.add_argument(
        "--current",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Set this profile as the current Clash Verge profile.",
    )
    parser.add_argument(
        "--disable-system-proxy",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Disable Clash Verge automatic system proxy, proxy guard, and TUN toggles.",
    )
    parser.add_argument(
        "--runtime-config",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Also overwrite clash-verge.yaml and clash-verge-check.yaml with this profile.",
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
    verge_dir = (
        args.dir
        or path_value(
            config_data,
            "clash_verge_data_dir",
            Path.home() / "AppData/Roaming/io.github.clash-verge-rev.clash-verge-rev",
        )
    ).resolve()
    uid = args.uid or str(value(config_data, "clash_verge_uid", "ExtractedProfile"))
    name = args.name or str(value(config_data, "clash_verge_name", "Extracted Profile"))
    make_current = (
        args.current
        if args.current is not None
        else bool_value(config_data, "clash_verge_set_current", False)
    )
    disable_system_proxy = (
        args.disable_system_proxy
        if args.disable_system_proxy is not None
        else bool_value(config_data, "clash_verge_disable_system_proxy", False)
    )
    write_runtime_config = (
        args.runtime_config
        if args.runtime_config is not None
        else bool_value(config_data, "clash_verge_runtime_config", True)
    )
    cleanup_backups = (
        args.cleanup_backups
        if args.cleanup_backups is not None
        else bool_value(config_data, "clash_verge_cleanup_backups", True)
    )

    dst, profiles_yaml, backups = install_profile(
        profile,
        verge_dir,
        uid,
        name,
        make_current,
        disable_system_proxy,
        write_runtime_config,
    )

    deleted_backups = 0
    if cleanup_backups:
        core = resolve_validation_core(config_data, args.core)
        validate_profile(core, dst)
        deleted_backups = cleanup_backup_files(backups)

    print(f"Clash Verge profile written: {dst}")
    print(f"Clash Verge registry updated: {profiles_yaml}")
    if make_current:
        print("Clash Verge current profile updated.")
    if disable_system_proxy:
        print("Clash Verge system proxy/TUN auto-enable disabled.")
    if write_runtime_config:
        print("Clash Verge runtime clash-verge.yaml updated.")
    if cleanup_backups:
        print(f"Clash/Mihomo core validation passed: {dst}")
        print(f"Backups created by this run deleted: {deleted_backups}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
