from __future__ import annotations

from collections import Counter
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from scapy.layers.inet import IP, UDP
from scapy.utils import PcapNgWriter, PcapWriter

import YKACompatibility
import YKAReport
from YKAConfigManager import load_config_snapshot_or_none
from YKAReport import (
    CAPTURE_CLEANUP_FILENAME,
    REPORT_FILENAME,
    WECHAT_EXPORT_FILENAME,
    analyze_session,
    build_live_coverage,
    build_offline_report,
    build_session_report,
    cleanup_session_capture_files,
    persist_wechat_export,
)


def _empty_session(path: Path) -> Path:
    path.mkdir(parents=True)
    (path / "pcap").mkdir()
    (path / "session.json").write_text("{}", encoding="utf-8")
    (path / "flows.json").write_text("[]", encoding="utf-8")
    (path / "events.jsonl").write_text("", encoding="utf-8")
    return path


def test_build_session_report_persists_final_report(tmp_path: Path) -> None:
    session = _empty_session(tmp_path / "session")
    (session / "status.json").write_text('{"state":"stopped"}', encoding="utf-8")
    report = build_session_report(session)
    assert isinstance(report, dict)
    assert report["persistence"]["state"] == "final"
    persisted = json.loads((session / REPORT_FILENAME).read_text(encoding="utf-8"))
    assert persisted == report


def test_analyze_session_persists_final_report(tmp_path: Path) -> None:
    session = _empty_session(tmp_path / "session")
    report = analyze_session(session)
    assert json.dumps(report, ensure_ascii=False)
    assert (session / REPORT_FILENAME).is_file()
    assert report["persistence"]["state"] == "final"


def test_analyze_session_forwards_frozen_config_snapshot(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    session = tmp_path / "session"
    snapshot = object()
    calls = []

    def build(path: Path, *, config_snapshot=None):
        calls.append((path, config_snapshot))
        return {"ok": True}

    monkeypatch.setattr(YKAReport, "build_session_report", build)

    assert analyze_session(session, config_snapshot=snapshot) == {"ok": True}
    assert calls == [(session, snapshot)]


def test_offline_report_persists_in_unique_sessions_without_touching_input(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    inbox = tmp_path / "incoming"
    inbox.mkdir()
    capture = inbox / "saved.pcap"
    original = b"synthetic capture input"
    capture.write_bytes(original)
    sessions = tmp_path / "sessions"
    snapshot = SimpleNamespace(pool_catalog={
        "game_catalog": {"sha256": "A" * 64, "fashion_catalog_count": 100},
    })
    decode_calls = []

    def decode(paths, config):
        decode_calls.append((paths, config))
        return {"status": "unobserved"}, {"wardrobe_presence": {}}, []

    monkeypatch.setattr(YKAReport, "SESSIONS_DIR", sessions)
    monkeypatch.setattr(YKAReport, "_protocol_counts", lambda *_: (Counter(), []))
    monkeypatch.setattr(YKAReport, "_decode_game_traffic", decode)

    first = build_offline_report(capture, snapshot)
    second = build_offline_report(capture, snapshot)

    assert decode_calls == [([capture], snapshot)] * 2
    assert first["persistence"]["path"] != second["persistence"]["path"]
    assert sorted(inbox.iterdir()) == [capture]
    assert capture.read_bytes() == original
    for report in (first, second):
        target = Path(report["persistence"]["path"])
        assert target.parent.parent == sessions
        assert target.parent.name.startswith("offline-")
        assert list(target.parent.iterdir()) == [target]
        assert json.loads(target.read_text(encoding="utf-8")) == report
        assert report["persistence"]["state"] == "final"
        assert report["data_coverage"]["wardrobe_presence"]["catalog"] == {
            "status": "loaded", "sha256": "A" * 64, "fashion_catalog_count": 100,
            "source": "signed_configuration", "installed_catalog_observed": False,
        }
        assert report["account_identity"]["status"] == "observed_absent"


@pytest.mark.parametrize(("suffix", "writer_type"), [("pcap", PcapWriter), ("pcapng", PcapNgWriter)])
def test_offline_report_reads_supported_capture_formats(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, suffix: str, writer_type,
) -> None:
    capture = tmp_path / f"packet.{suffix}"
    with writer_type(str(capture)) as writer:
        writer.write(IP(src="192.0.2.1", dst="203.0.113.1") / UDP(sport=20000, dport=20001))
    monkeypatch.setattr(YKAReport, "SESSIONS_DIR", tmp_path / "sessions")
    snapshot = load_config_snapshot_or_none()
    assert snapshot is not None

    report = build_offline_report(capture, snapshot)

    assert report["protocol_counts"] == {"UDP": 1}
    assert report["capture_parse_errors"] == []
    assert report["analysis_status"] == "not_triggered"
    assert report["export_allowed"] is False


def test_offline_report_exposes_invalid_capture_error(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    path = tmp_path / "broken.pcap"
    path.write_bytes(b"not a capture file")
    monkeypatch.setattr(YKAReport, "SESSIONS_DIR", tmp_path / "sessions")
    snapshot = load_config_snapshot_or_none()
    assert snapshot is not None

    with pytest.raises(ValueError, match="无法读取抓包文件 broken.pcap"):
        build_offline_report(path, snapshot)

    assert not (tmp_path / "sessions").exists()


def test_missing_signed_configuration_is_explicit_generic_fallback(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    session = _empty_session(tmp_path / "session")
    monkeypatch.setattr(
        YKACompatibility,
        "load_config_snapshot_or_none",
        lambda: None,
    )
    monkeypatch.setattr(
        YKAReport,
        "load_config_snapshot_or_none",
        lambda: None,
    )

    report = build_session_report(session)
    compatibility = report["protocol_decode"]["compatibility_profile"]

    assert compatibility["profile_id"] == "generic-content-fallback"
    assert compatibility["profile_mode"] == "generic_content_fallback"
    assert compatibility["resolution_mode"] == "generic_content_fallback"
    assert compatibility["configuration"]["source"] == "generic"
    assert (
        compatibility["configuration"]["status"]
        == "signed_configuration_unavailable"
    )


def test_live_coverage_is_lightweight_and_persisted(tmp_path: Path) -> None:
    session = _empty_session(tmp_path / "session")
    (session / "status.json").write_text(
        '{"state":"capturing"}', encoding="utf-8"
    )
    report = build_live_coverage(session)
    assert report["session_dir"] == str(session.resolve())
    assert isinstance(report["data_coverage"], dict)
    assert "capture_files" not in report
    assert report["persistence"]["state"] == "live"
    assert (session / REPORT_FILENAME).is_file()


def test_live_report_cannot_overwrite_final_report(tmp_path: Path) -> None:
    session = _empty_session(tmp_path / "session")
    final = build_session_report(session)
    live = build_live_coverage(session)
    assert live == final
    assert live["persistence"]["state"] == "final"


def test_final_report_persists_analysis_completion_to_session_and_runtime(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    session = _empty_session(tmp_path / "session")
    runtime = tmp_path / "runtime"
    runtime.mkdir()
    initial_status = {
        "state": "stopped",
        "session_dir": str(session),
        "analysis_pending": True,
        "capture_packets": 12,
    }
    (session / "status.json").write_text(
        json.dumps(initial_status), encoding="utf-8"
    )
    (runtime / "active.json").write_text(
        json.dumps(initial_status), encoding="utf-8"
    )
    monkeypatch.setattr(YKAReport, "RUNTIME_DIR", runtime)

    report = build_session_report(session)

    session_status = json.loads(
        (session / "status.json").read_text(encoding="utf-8")
    )
    active_status = json.loads(
        (runtime / "active.json").read_text(encoding="utf-8")
    )
    for status in (session_status, active_status, report["status"]):
        assert status["state"] == "stopped"
        assert status["analysis_pending"] is False
        assert status["report_persisted"] is True
        assert status["report_path"] == str(session / REPORT_FILENAME)
    assert session_status["capture_packets"] == 12
    assert active_status["capture_packets"] == 12


def test_final_report_rejects_an_active_capture(tmp_path: Path) -> None:
    session = _empty_session(tmp_path / "session")
    (session / "status.json").write_text(
        '{"state":"capturing","analysis_pending":false}', encoding="utf-8"
    )

    with pytest.raises(RuntimeError, match="尚未停止"):
        build_session_report(session)

    assert not (session / REPORT_FILENAME).exists()


@pytest.mark.parametrize(
    "status_text",
    [None, "not-json", '{"state":"unknown"}'],
)
def test_managed_session_requires_a_confirmed_terminal_status(
    tmp_path: Path,
    status_text: str | None,
) -> None:
    session = _empty_session(tmp_path / "session")
    (session / "session.json").write_text(
        '{"started_at":"verification","collector_pid":123}',
        encoding="utf-8",
    )
    if status_text is not None:
        (session / "status.json").write_text(status_text, encoding="utf-8")

    with pytest.raises(RuntimeError, match="状态无法确认"):
        build_session_report(session)

    assert not (session / REPORT_FILENAME).exists()


def test_stopped_capture_cannot_publish_a_live_report(tmp_path: Path) -> None:
    session = _empty_session(tmp_path / "session")
    (session / "status.json").write_text(
        '{"state":"stopped","analysis_pending":true}', encoding="utf-8"
    )

    with pytest.raises(YKAReport.LiveReportSuperseded, match="采集状态"):
        build_live_coverage(session)

    assert not (session / REPORT_FILENAME).exists()


def test_growing_capture_can_publish_live_snapshot(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    session = _empty_session(tmp_path / "session")
    (session / "status.json").write_text(
        '{"state":"capturing"}', encoding="utf-8"
    )
    capture = session / "pcap" / "game.pcapng"
    capture.write_bytes(b"first")
    expected_revision = YKAReport._capture_snapshot(session)[1]
    capture.write_bytes(b"first-second")

    def decode(*_args, **_kwargs):
        capture.write_bytes(b"first-second-third")
        return {}, {}, []

    monkeypatch.setattr(YKAReport, "_decode_game_traffic", decode)

    report = build_live_coverage(
        session,
        expected_revision=expected_revision,
    )

    assert report["persistence"]["state"] == "live"
    assert (session / REPORT_FILENAME).is_file()


def test_truncated_capture_cannot_publish_stale_live_report(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    session = _empty_session(tmp_path / "session")
    (session / "status.json").write_text(
        '{"state":"capturing"}', encoding="utf-8"
    )
    capture = session / "pcap" / "game.pcapng"
    capture.write_bytes(b"first-second")

    def decode(*_args, **_kwargs):
        capture.write_bytes(b"first")
        return {}, {}, []

    monkeypatch.setattr(YKAReport, "_decode_game_traffic", decode)

    with pytest.raises(YKAReport.LiveReportSuperseded, match="取代"):
        build_live_coverage(session)

    assert not (session / REPORT_FILENAME).exists()


def test_larger_replacement_cannot_publish_stale_live_report(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    session = _empty_session(tmp_path / "session")
    (session / "status.json").write_text(
        '{"state":"capturing"}', encoding="utf-8"
    )
    capture = session / "pcap" / "game.pcapng"
    capture.write_bytes(b"first")

    def decode(*_args, **_kwargs):
        replacement = capture.with_suffix(".replacement")
        replacement.write_bytes(b"first-second-third")
        replacement.replace(capture)
        return {}, {}, []

    monkeypatch.setattr(YKAReport, "_decode_game_traffic", decode)

    with pytest.raises(YKAReport.LiveReportSuperseded, match="取代"):
        build_live_coverage(session)

    assert not (session / REPORT_FILENAME).exists()


def test_capture_stop_during_decode_cannot_publish_stale_live_report(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    session = _empty_session(tmp_path / "session")
    status_path = session / "status.json"
    status_path.write_text('{"state":"capturing"}', encoding="utf-8")
    (session / "pcap" / "game.pcapng").write_bytes(b"stable-capture")

    def decode(*_args, **_kwargs):
        status_path.write_text(
            '{"state":"stopped","analysis_pending":true}', encoding="utf-8"
        )
        return {}, {}, []

    monkeypatch.setattr(YKAReport, "_decode_game_traffic", decode)

    with pytest.raises(YKAReport.LiveReportSuperseded, match="取代"):
        build_live_coverage(session)

    assert not (session / REPORT_FILENAME).exists()


def test_final_published_during_live_decode_is_never_overwritten(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    session = _empty_session(tmp_path / "session")
    (session / "status.json").write_text(
        '{"state":"capturing"}', encoding="utf-8"
    )
    (session / "pcap" / "game.pcapng").write_bytes(b"stable-capture")
    final = {
        "generated_at": "newer-final",
        "persistence": {"state": "final", "path": str(session / REPORT_FILENAME)},
    }

    def decode(*_args, **_kwargs):
        (session / REPORT_FILENAME).write_text(
            json.dumps(final), encoding="utf-8"
        )
        return {}, {}, []

    monkeypatch.setattr(YKAReport, "_decode_game_traffic", decode)

    with pytest.raises(YKAReport.LiveReportSuperseded, match="取代"):
        build_live_coverage(session)

    assert json.loads(
        (session / REPORT_FILENAME).read_text(encoding="utf-8")
    ) == final


def test_export_then_cleanup_removes_only_capture_files(tmp_path: Path) -> None:
    sessions_root = tmp_path / "sessions"
    session = _empty_session(sessions_root / "session")
    (session / "status.json").write_text('{"state":"stopped"}', encoding="utf-8")
    report = build_session_report(session)
    first = session / "pcap" / "first.pcapng"
    second = session / "pcap" / "second.pcap"
    first.write_bytes(b"first")
    second.write_bytes(b"second")
    export_path = persist_wechat_export(
        session,
        {
            "schema_version": 1,
            "report_generated_at": report["generated_at"],
            "transports": {"raw_json": "[]"},
        },
        sessions_root=sessions_root,
    )

    result = cleanup_session_capture_files(session, sessions_root=sessions_root)

    assert export_path == session / WECHAT_EXPORT_FILENAME
    assert result["removed_file_count"] == 2
    assert result["removed_bytes"] == 11
    assert not first.exists()
    assert not second.exists()
    assert (session / REPORT_FILENAME).is_file()
    assert (session / WECHAT_EXPORT_FILENAME).is_file()
    assert (session / CAPTURE_CLEANUP_FILENAME).is_file()


def test_cleanup_fails_closed_before_stop_or_matching_export(tmp_path: Path) -> None:
    sessions_root = tmp_path / "sessions"
    session = _empty_session(sessions_root / "session")
    (session / "status.json").write_text(
        '{"state":"stopped"}', encoding="utf-8"
    )
    report = build_session_report(session)
    capture_file = session / "pcap" / "game.pcapng"
    capture_file.write_bytes(b"capture")

    (session / "status.json").write_text(
        '{"state":"capturing"}', encoding="utf-8"
    )

    with pytest.raises(RuntimeError, match="尚未停止"):
        cleanup_session_capture_files(session, sessions_root=sessions_root)

    (session / "status.json").write_text('{"state":"stopped"}', encoding="utf-8")
    persist_wechat_export(
        session,
        {"report_generated_at": report["generated_at"] + "-mismatch"},
        sessions_root=sessions_root,
    )
    with pytest.raises(RuntimeError, match="不匹配"):
        cleanup_session_capture_files(session, sessions_root=sessions_root)
    assert capture_file.is_file()


def test_cleanup_rejects_reparse_capture_directory(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    sessions_root = tmp_path / "sessions"
    session = _empty_session(sessions_root / "session")
    (session / "status.json").write_text('{"state":"stopped"}', encoding="utf-8")
    report = build_session_report(session)
    capture_file = session / "pcap" / "game.pcapng"
    capture_file.write_bytes(b"capture")
    persist_wechat_export(
        session,
        {"report_generated_at": report["generated_at"]},
        sessions_root=sessions_root,
    )
    original_check = YKAReport._is_link_or_reparse_point
    monkeypatch.setattr(
        YKAReport,
        "_is_link_or_reparse_point",
        lambda path: path == session / "pcap" or original_check(path),
    )

    with pytest.raises(RuntimeError, match="重解析点"):
        cleanup_session_capture_files(session, sessions_root=sessions_root)
    assert capture_file.is_file()


def test_cleanup_retries_windows_file_lock(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    sessions_root = tmp_path / "sessions"
    session = _empty_session(sessions_root / "session")
    (session / "status.json").write_text('{"state":"stopped"}', encoding="utf-8")
    report = build_session_report(session)
    capture_file = session / "pcap" / "game.pcapng"
    capture_file.write_bytes(b"capture")
    persist_wechat_export(
        session,
        {"report_generated_at": report["generated_at"]},
        sessions_root=sessions_root,
    )
    original_unlink = Path.unlink
    attempts = 0

    def locked_then_available(path: Path, *args, **kwargs) -> None:
        nonlocal attempts
        if path == capture_file:
            attempts += 1
            if attempts < 3:
                raise PermissionError("file is temporarily locked")
        original_unlink(path, *args, **kwargs)

    monkeypatch.setattr(Path, "unlink", locked_then_available)
    monkeypatch.setattr(YKAReport.time, "sleep", lambda _seconds: None)

    result = cleanup_session_capture_files(session, sessions_root=sessions_root)

    assert attempts == 3
    assert result["removed_file_count"] == 1
    assert not capture_file.exists()
