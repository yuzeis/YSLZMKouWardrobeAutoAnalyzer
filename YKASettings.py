"""Desktop preferences, local diagnostics, and audio."""

from __future__ import annotations

import ctypes
import re
import sys
import threading
from pathlib import Path
from typing import Any

from YKACore import DATA_ROOT, atomic_write_json, read_json


SETTINGS_PATH = DATA_ROOT / "settings.json"
SETTINGS_SCHEMA_VERSION = 1
BGM_VOLUMES = (5, 10, 20, 50, 75, 100)
_DEFAULT_SETTINGS = {
    "compatibility_mode": True,
    "auto_update": True,
    "sound": True,
    "bgm": True,
    "bgm_volume": 5,
    "language": "system",
}
_LANGUAGES = ("system", "zh", "en")
_SETTINGS_WRITE_LOCK = threading.Lock()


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
    if key == "bgm_volume":
        return type(value) is int and value in BGM_VOLUMES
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
    with _SETTINGS_WRITE_LOCK:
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


# Local diagnostics
DIAGNOSTICS_PATH = DATA_ROOT / "diagnostics.json"
HISTORY_LIMIT = 50
_STAGES = ("startup", "update", "capture", "analysis", "export", "offline", "import")
_OUTCOMES = (
    "ok", "failed", "activated", "current", "unchanged", "disabled", "partial", "cancelled",
)
_COUNTS = ("packets", "streams", "candidates", "rows", "errors", "retries", "bytes")
_VERSION_FIELDS = ("config_version", "dictionary_version", "catalog_id")
_MAX_INTEGER = 2**63 - 1
_DIAGNOSTICS_WRITE_LOCK = threading.Lock()


def _is_count(value: object) -> bool:
    return type(value) is int and 0 <= value <= _MAX_INTEGER


def _clean_event(value: object) -> dict | None:
    if not isinstance(value, dict):
        return None
    stage = value.get("stage")
    outcome = value.get("outcome")
    if type(stage) is not str or stage not in _STAGES:
        return None
    if type(outcome) is not str or outcome not in _OUTCOMES:
        return None

    elapsed_ms = value.get("elapsed_ms")
    event = {
        "stage": stage,
        "outcome": outcome,
        "elapsed_ms": elapsed_ms if _is_count(elapsed_ms) else 0,
    }
    counts = value.get("counts")
    if isinstance(counts, dict):
        clean_counts = {key: counts[key] for key in _COUNTS if _is_count(counts.get(key))}
        if clean_counts:
            event["counts"] = clean_counts

    for key in _VERSION_FIELDS:
        version = value.get(key)
        if _is_count(version):
            event[key] = version
        elif (
            key == "catalog_id"
            and type(version) is str
            and re.fullmatch(r"[0-9]{8}", version)
        ):
            event[key] = version
    return event


def diagnostic_history() -> list[dict]:
    try:
        values = read_json(DIAGNOSTICS_PATH, [])
    except (ValueError, RecursionError):
        return []
    if not isinstance(values, list):
        return []
    events = []
    for value in values[-HISTORY_LIMIT:]:
        event = _clean_event(value)
        if event is not None:
            events.append(event)
    return events


def record_diagnostic(
    stage: str,
    outcome: str,
    *,
    elapsed_ms: int = 0,
    counts: dict | None = None,
    snapshot=None,
) -> None:
    dictionary = getattr(snapshot, "dictionary", None)
    catalog = getattr(snapshot, "compact_catalog", None)
    event = _clean_event(
        {
            "stage": stage,
            "outcome": outcome,
            "elapsed_ms": elapsed_ms,
            "counts": counts,
            "config_version": getattr(snapshot, "config_version", None),
            "dictionary_version": getattr(dictionary, "dictionary_version", None),
            "catalog_id": catalog.get("catalog_id") if isinstance(catalog, dict) else None,
        }
    )
    if event is None:
        return

    with _DIAGNOSTICS_WRITE_LOCK:
        events = diagnostic_history()
        events.append(event)
        try:
            atomic_write_json(DIAGNOSTICS_PATH, events[-HISTORY_LIMIT:])
        except OSError:
            # A diagnostic write cannot make the recorded operation fail.
            pass


def diagnostic_summary() -> str:
    lines = []
    for event in diagnostic_history():
        details = [f"{event['stage']} {event['outcome']} ({event['elapsed_ms']} ms)"]
        details.extend(f"{key}={value}" for key, value in event.get("counts", {}).items())
        details.extend(f"{key}={event[key]}" for key in _VERSION_FIELDS if key in event)
        lines.append(" | ".join(details))
    return "\n".join(lines)


# Audio

class BackgroundMusic:
    """One Windows MCI player owned by the desktop window."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._opened = False

    @staticmethod
    def _send(command: str) -> None:
        if sys.platform != "win32":
            raise OSError("Windows audio is unavailable")
        code = ctypes.windll.winmm.mciSendStringW(command, None, 0, None)
        if code:
            raise OSError(code, "MCI playback failed")

    def play(self, volume: int) -> None:
        """Start looping, or adjust this player's volume without restarting."""
        starting = not self._opened
        if starting:
            self._send(f'open "{self.path}" type mpegvideo alias yka_bgm')
            self._opened = True
        try:
            self._send(f"setaudio yka_bgm volume to {volume * 10}")
            if starting:
                self._send("play yka_bgm repeat")
        except OSError:
            self.close()
            raise

    def close(self) -> None:
        if self._opened:
            self._send("close yka_bgm")
            self._opened = False


def play_completion_sound() -> None:
    try:
        import winsound
    except ImportError:
        return
    try:
        winsound.PlaySound("SystemAsterisk", winsound.SND_ALIAS | winsound.SND_ASYNC)
    except RuntimeError:
        pass
