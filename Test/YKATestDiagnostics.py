from __future__ import annotations

import json
import sys
from types import SimpleNamespace

import pytest

import YKADiagnostics as diagnostics


@pytest.fixture
def diagnostics_path(tmp_path, monkeypatch):
    path = tmp_path / "diagnostics.json"
    monkeypatch.setattr(diagnostics, "DIAGNOSTICS_PATH", path)
    return path


def test_diagnostics_persists_only_approved_fields(diagnostics_path) -> None:
    snapshot = SimpleNamespace(
        config_version=13,
        config_id="account-name",
        dictionary=SimpleNamespace(dictionary_version=4),
        compact_catalog={"catalog_id": 7, "path": str(diagnostics_path.parent / "account.json")},
    )
    assert diagnostics.summary() == ""
    diagnostics.record(
        "analysis", "partial", elapsed_ms=21,
        counts={"packets": 42, "errors": True, "rows": -1, "url": "https://example.invalid/"},
        snapshot=snapshot,
    )
    diagnostics.record("https://example.invalid/", "ok")
    diagnostics.record("export", str(diagnostics_path.parent / "report.xlsx"))
    expected = [{
        "stage": "analysis",
        "outcome": "partial",
        "elapsed_ms": 21,
        "counts": {"packets": 42},
        "config_version": 13,
        "dictionary_version": 4,
        "catalog_id": 7,
    }]
    assert json.loads(diagnostics_path.read_text(encoding="utf-8")) == expected
    assert diagnostics.history() == expected
    assert diagnostics.summary() == (
        "analysis partial (21 ms) | packets=42 | config_version=13 | "
        "dictionary_version=4 | catalog_id=7"
    )


def test_diagnostics_keeps_50_latest_records(diagnostics_path) -> None:
    for elapsed_ms in range(52):
        diagnostics.record("capture", "ok", elapsed_ms=elapsed_ms)
    assert [event["elapsed_ms"] for event in diagnostics.history()] == list(range(2, 52))
    assert len(json.loads(diagnostics_path.read_text(encoding="utf-8"))) == 50


def test_diagnostics_filters_unexpected_fields_from_existing_history(diagnostics_path) -> None:
    diagnostics_path.write_text(
        json.dumps([{
            "stage": "import",
            "outcome": "failed",
            "elapsed_ms": "exception text",
            "counts": {"errors": 1, "bytes": "account-name"},
            "catalog_id": "https://example.invalid/",
            "config_version": str(diagnostics_path.parent),
            "exception": "exception text",
        }]),
        encoding="utf-8",
    )
    assert diagnostics.summary() == "import failed (0 ms) | errors=1"
    diagnostics_path.write_text("[", encoding="utf-8")
    assert diagnostics.history() == []
    diagnostics.record("startup", "ok")
    assert diagnostics.summary() == "startup ok (0 ms)"


def test_diagnostics_ignores_a_write_failure(diagnostics_path, monkeypatch) -> None:
    def fail_write(path, value):
        raise PermissionError("write denied")

    monkeypatch.setattr(diagnostics, "atomic_write_json", fail_write)
    diagnostics.record("startup", "ok")
    assert diagnostics.history() == []


def test_completion_sound_requests_windows_async_alias(monkeypatch) -> None:
    calls = []
    winsound = SimpleNamespace(
        SND_ALIAS=0x10000,
        SND_ASYNC=0x0001,
        PlaySound=lambda alias, flags: calls.append((alias, flags)),
    )
    monkeypatch.setitem(sys.modules, "winsound", winsound)
    diagnostics.play_completion_sound()
    assert calls == [("SystemAsterisk", 0x10001)]
