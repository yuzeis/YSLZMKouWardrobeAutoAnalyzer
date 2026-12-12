"""Store a bounded local history of redacted operation outcomes."""

from __future__ import annotations

import re
import threading

from YKACore import DATA_ROOT, atomic_write_json, read_json


DIAGNOSTICS_PATH = DATA_ROOT / "diagnostics.json"
HISTORY_LIMIT = 50
_STAGES = ("startup", "update", "capture", "analysis", "export", "offline", "import")
_OUTCOMES = (
    "ok", "failed", "activated", "current", "unchanged", "disabled", "partial", "cancelled",
)
_COUNTS = ("packets", "streams", "candidates", "rows", "errors", "retries", "bytes")
_VERSION_FIELDS = ("config_version", "dictionary_version", "catalog_id")
_MAX_INTEGER = 2**63 - 1
_WRITE_LOCK = threading.Lock()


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


def history() -> list[dict]:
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


def record(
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

    with _WRITE_LOCK:
        events = history()
        events.append(event)
        try:
            atomic_write_json(DIAGNOSTICS_PATH, events[-HISTORY_LIMIT:])
        except OSError:
            # A diagnostic write cannot make the recorded operation fail.
            pass


def summary() -> str:
    lines = []
    for event in history():
        details = [f"{event['stage']} {event['outcome']} ({event['elapsed_ms']} ms)"]
        details.extend(f"{key}={value}" for key, value in event.get("counts", {}).items())
        details.extend(f"{key}={event[key]}" for key in _VERSION_FIELDS if key in event)
        lines.append(" | ".join(details))
    return "\n".join(lines)


def play_completion_sound() -> None:
    try:
        import winsound
    except ImportError:
        return
    try:
        winsound.PlaySound("SystemAsterisk", winsound.SND_ALIAS | winsound.SND_ASYNC)
    except RuntimeError:
        pass
