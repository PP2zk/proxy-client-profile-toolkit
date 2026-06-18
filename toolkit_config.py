from __future__ import annotations

import os
from pathlib import Path
from typing import Any

PROJECT_DIR = Path(__file__).resolve().parent


def yaml_module() -> Any:
    try:
        import yaml
    except ModuleNotFoundError as exc:
        raise SystemExit("missing Python package: pyyaml") from exc
    return yaml


def safe_load(text: str) -> Any:
    return yaml_module().safe_load(text)


def safe_dump(data: Any, **kwargs: Any) -> str:
    return yaml_module().safe_dump(data, **kwargs)


def default_config_path() -> Path:
    return PROJECT_DIR / "config.yaml"


def load_config(path: Path | None = None) -> dict[str, Any]:
    config_path = path or default_config_path()
    if not config_path.is_file():
        raise SystemExit(f"config not found: {config_path}")
    data = safe_load(config_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise SystemExit(f"config must be a YAML mapping: {config_path}")
    return data


def value(config: dict[str, Any], key: str, default: Any = None) -> Any:
    return config.get(key, default)


def bool_value(config: dict[str, Any], key: str, default: bool) -> bool:
    raw = config.get(key, default)
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, int):
        return bool(raw)
    if isinstance(raw, str):
        normalized = raw.strip().lower()
        if normalized in {"1", "true", "yes", "on"}:
            return True
        if normalized in {"0", "false", "no", "off"}:
            return False
    raise SystemExit(f"config key {key!r} must be boolean")


def path_value(config: dict[str, Any], key: str, default: str | Path, base_dir: Path = PROJECT_DIR) -> Path:
    raw = config.get(key, default)
    path = Path(os.path.expandvars(str(raw))).expanduser()
    if not path.is_absolute():
        path = base_dir / path
    return path
