"""Small persisted PC preferences with compatibility-safe defaults."""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any

from YKACore import DATA_ROOT, atomic_write_json, read_json


SETTINGS_PATH = DATA_ROOT / "settings.json"
SETTINGS_SCHEMA_VERSION = 1
_DEFAULT_SETTINGS = {
    "compatibility_mode": True,
    "auto_update": True,
    "sound": True,
    "language": "system",
}
_LANGUAGES = ("system", "zh", "en")
_WRITE_LOCK = threading.Lock()


def _load_document(path: Path) -> dict[str, Any]:
    try:
        value: Any = read_json(path, {})
    except (OSError, TypeError, ValueError):
        return {}
    if (
        not isinstance(value, dict)
        or value.get("schema_version") != SETTINGS_SCHEMA_VERSION
    ):
        return {}
    return value


def _valid_value(key: str, value: Any) -> bool:
    if key == "language":
        return type(value) is str and value in _LANGUAGES
    return type(value) is bool


def load_settings(path: Path = SETTINGS_PATH) -> dict[str, Any]:
    document = _load_document(path)
    settings = dict(_DEFAULT_SETTINGS)
    for key in settings:
        if key in document and _valid_value(key, document[key]):
            settings[key] = document[key]
    return settings


def save_settings(settings: dict, path: Path = SETTINGS_PATH) -> None:
    changes = {key: settings[key] for key in _DEFAULT_SETTINGS if key in settings}
    for key, value in changes.items():
        if not _valid_value(key, value):
            raise ValueError(f"invalid setting: {key}")
    with _WRITE_LOCK:
        document = _load_document(path)
        document.update(changes, schema_version=SETTINGS_SCHEMA_VERSION)
        atomic_write_json(path, document)


def load_compatibility_mode(path: Path = SETTINGS_PATH) -> bool:
    return load_settings(path)["compatibility_mode"]


def save_compatibility_mode(
    enabled: bool,
    path: Path = SETTINGS_PATH,
) -> None:
    if type(enabled) is not bool:
        raise TypeError("compatibility mode must be boolean")
    save_settings({"compatibility_mode": enabled}, path)
