from __future__ import annotations

import queue
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import YKAApp
from YKAExport import (
    QR_KIND_C2_BASE64,
    QRCapacityError,
    QRMetadata,
)
from YKAApp import (
    AUTO_FINALIZE_TASK_LABEL,
    APP_CODENAME,
    APP_NAME,
    APP_TITLE,
    APP_VERSION,
    COMPACT_CATALOG_PATH,
    COMPACT_REGISTRY_PATH,
    LICENSE_PATH,
    POOL_CATALOG_PATH,
    PROTOCOL_SPEC_PATH,
    ReporterApp,
    SOURCE_REPOSITORY_URL,
    STARTUP_NOTICES,
    show_startup_notices,
)


class _RootStub:
    def __init__(self) -> None:
        self.destroyed = False
        self.after_calls: list[tuple[int, object]] = []

    def destroy(self) -> None:
        self.destroyed = True

    def after(self, delay: int, callback) -> None:
        self.after_calls.append((delay, callback))


class _BadgeStub:
    def __init__(self) -> None:
        self.semantic = ""
        self.label = ""

    def set(self, semantic: str, label: str) -> None:
        self.semantic = semantic
        self.label = label


class _ImmediateThread:
    def __init__(self, *, target, name: str, daemon: bool) -> None:
        self.target = target

    def start(self) -> None:
        self.target()


def test_startup_schedules_environment_check() -> None:
    app = object.__new__(ReporterApp)
    app.root = _RootStub()
    app.run_preflight = mock.Mock()

    ReporterApp._schedule_startup_preflight(app)

    assert app.root.after_calls == [(700, app.run_preflight)]


def test_start_capture_freezes_signed_config_snapshot() -> None:
    app = object.__new__(ReporterApp)
    snapshot = object()
    events: list[str] = []
    app._current_report = {"old": True}
    app._active_session = Path("old-session")
    app._capture_config_snapshot = object()

    def reset() -> None:
        events.append("reset")
        app._current_report = None
        app._active_session = None
        app._capture_config_snapshot = None

    app._reset_report_state = mock.Mock(side_effect=reset)
    app._config_manager = mock.Mock()
    app._config_manager.load_snapshot.side_effect = lambda: (
        events.append("snapshot") or snapshot
    )
    app._submit = mock.Mock(side_effect=lambda *_args: events.append("submit"))

    app.start_capture()

    assert app._capture_config_snapshot is snapshot
    assert app._current_report is None
    assert app._active_session is None
    assert events == ["reset", "snapshot", "submit"]
    app._reset_report_state.assert_called_once_with()
    app._config_manager.load_snapshot.assert_called_once_with()
    app._submit.assert_called_once_with(
        "启动采集",
        YKAApp.start_background,
        app._show_started,
    )


def test_release_metadata_is_finalized() -> None:
    assert APP_NAME == "YSLZMKouWardrobeAutoAnalyzer"
    assert APP_VERSION == "Ver1.2 rc2"
    assert APP_CODENAME == "Glücksblätterteig"
    assert APP_TITLE == (
        "YSLZMKouWardrobeAutoAnalyzer Ver1.2 rc2 - Glücksblätterteig"
    )
    assert SOURCE_REPOSITORY_URL == "https://github.com/yuzeis/YSLZMKouWardrobeAutoAnalyzer"


def test_c2_png_uses_its_own_name_and_never_overwrites_capture(tmp_path) -> None:
    app = object.__new__(ReporterApp)
    capture = tmp_path / "original.pcapng"
    capture.write_bytes(b"fixture")
    app._current_report = {"capture_files": [{"path": str(capture)}]}
    app._artifact_value = mock.Mock(return_value=(YKAApp.QR_KIND_C2_BASE64, "payload"))
    app._qr_source_image = mock.Mock()
    app.busy_var = mock.Mock()
    target = tmp_path / "qr.png"
    with mock.patch.object(YKAApp.filedialog, "asksaveasfilename",
                           side_effect=[str(capture), str(target)]) as choose, \
            mock.patch.object(YKAApp.messagebox, "showerror") as error:
        app.save_qr_png()
        app._qr_source_image.save.assert_not_called()
        error.assert_called_once()
        app.save_qr_png()
    assert choose.call_args.kwargs["initialfile"] == "yka-c2-base64-qr.png"
    app._qr_source_image.save.assert_called_once_with(target, format="PNG")


def test_report_persistence_smoke_covers_cleanup() -> None:
    result = YKAApp._report_persistence_smoke()
    assert result == {
        "live_state": "live",
        "final_state": "final",
        "report_exists": True,
        "export_exists": True,
        "removed_capture_files": 1,
        "capture_removed": True,
    }


def test_qr_capacity_feedback_guides_to_c2_text() -> None:
    error = QRCapacityError("二维码容量不足")
    assert YKAApp.qr_error_text(error) == "二维码容量不足，请复制或保存 C2 文本"
    metadata = QRMetadata(
        kind=QR_KIND_C2_BASE64,
        version=23,
        error_correction="L",
        pixels=936,
        modules=109,
        box_size=8,
        border=4,
        characters=1000,
        utf8_bytes=1000,
        high_density=True,
    )
    message = YKAApp.qr_metadata_text(metadata)
    assert "高密度" in message
    assert "C2 Base64" in message


def test_startup_notices_cover_required_disclosures() -> None:
    assert len(STARTUP_NOTICES) == 3
    assert "封禁" in STARTUP_NOTICES[0].body
    assert "法律法规" in STARTUP_NOTICES[0].body
    assert "不承担" in STARTUP_NOTICES[0].body
    assert "AGPL-3.0-only" in STARTUP_NOTICES[1].body
    assert "AS IS" in STARTUP_NOTICES[1].body
    assert STARTUP_NOTICES[1].action == "license"
    assert "绝对免费" in STARTUP_NOTICES[2].body
    assert "正式向公众发布时" in STARTUP_NOTICES[2].body
    assert SOURCE_REPOSITORY_URL in STARTUP_NOTICES[2].body
    assert "12 小时内" in STARTUP_NOTICES[2].body
    assert STARTUP_NOTICES[2].action == "repository"


def test_startup_notice_sequence_stops_on_first_rejection() -> None:
    presented: list[tuple[int, str]] = []

    def presenter(_root, _theme, notice, index: int, total: int) -> bool:
        assert total == 3
        presented.append((index, notice.title))
        return index == 1

    assert show_startup_notices(
        object(),
        object(),
        presenter=presenter,
    ) is False
    assert presented == [
        (1, STARTUP_NOTICES[0].title),
        (2, STARTUP_NOTICES[1].title),
    ]


def test_rejecting_startup_notice_exits_before_app_initialization() -> None:
    args = SimpleNamespace(collector_watch=False, smoke_test=False)
    parser = mock.Mock()
    parser.parse_args.return_value = args
    root = mock.Mock()
    theme = object()
    with mock.patch.object(YKAApp, "build_parser", return_value=parser), mock.patch.object(
        YKAApp, "ensure_admin_or_restart", return_value=False
    ), mock.patch.object(
        YKAApp.tk, "Tk", return_value=root
    ), mock.patch.object(
        YKAApp.ui_theme, "Theme", return_value=theme
    ), mock.patch.object(
        YKAApp, "show_startup_notices", return_value=False
    ) as notices, mock.patch.object(YKAApp, "ReporterApp") as reporter:
        assert YKAApp.main() == 0

    root.withdraw.assert_called_once_with()
    notices.assert_called_once_with(root, theme)
    reporter.assert_not_called()
    root.destroy.assert_called_once_with()


def test_normal_start_relaunches_elevated_before_tk() -> None:
    args = SimpleNamespace(collector_watch=False, smoke_test=False)
    parser = mock.Mock()
    parser.parse_args.return_value = args
    with mock.patch.object(YKAApp, "build_parser", return_value=parser), mock.patch.object(
        YKAApp, "ensure_admin_or_restart", return_value=True
    ) as elevate, mock.patch.object(YKAApp.tk, "Tk") as tk_root:
        assert YKAApp.main() == 0

    elevate.assert_called_once_with()
    tk_root.assert_not_called()


def test_admin_restart_command_preserves_source_arguments() -> None:
    with mock.patch.object(YKAApp.sys, "argv", ["YKAApp.py", "--example", "a b"]), mock.patch.object(
        YKAApp.sys, "frozen", False, create=True
    ):
        executable, arguments = YKAApp._admin_restart_command()

    assert executable == YKAApp.sys.executable
    assert Path(arguments[0]).name == "YKAApp.py"
    assert arguments[1:] == ["--example", "a b"]


def test_launch_elevated_uses_pointer_sized_shell_result(tmp_path) -> None:
    executable = tmp_path / "app.exe"
    shell_execute = mock.Mock(return_value=33)
    with mock.patch.object(
        YKAApp.ctypes.windll.shell32,
        "ShellExecuteW",
        shell_execute,
    ), mock.patch.object(YKAApp.sys, "frozen", True, create=True):
        YKAApp._launch_elevated(str(executable), ["--value", "a b"])

    assert shell_execute.restype is YKAApp.ctypes.c_void_p
    assert shell_execute.argtypes[-1] is YKAApp.ctypes.c_int
    assert shell_execute.call_args.args[4] == str(tmp_path.resolve())
    assert '"a b"' in shell_execute.call_args.args[3]


def test_persist_wechat_export_then_cleans_capture(tmp_path) -> None:
    app = object.__new__(ReporterApp)
    app._active_session = tmp_path / "session"
    app._current_report = {
        "generated_at": "2026-07-21T10:00:00+08:00",
        "persistence": {"state": "final", "path": "report.json"},
    }
    artifacts = YKAApp.ImportArtifacts(
        catalog_id=7,
        codec_id=1,
        target_width=261,
        raw_json='[["a",1,0]]',
        c2_base64="example",
    )
    export_path = tmp_path / "session" / "wechat-export.json"
    cleanup = {"removed_file_count": 2}
    with mock.patch.object(
        YKAApp, "persist_wechat_export", return_value=export_path
    ) as persist, mock.patch.object(
        YKAApp, "cleanup_session_capture_files", return_value=cleanup
    ) as clean:
        result = app._persist_wechat_export_and_cleanup(artifacts)

    assert result == (export_path, cleanup)
    payload = persist.call_args.args[1]
    assert payload["report_generated_at"] == app._current_report["generated_at"]
    assert payload["transports"] == {"raw_json": '[["a",1,0]]', "c2_base64": "example"}
    assert payload["c2_format_version"] == 1
    clean.assert_called_once_with(app._active_session)


def test_raw_wechat_export_persists_without_compact_artifacts(tmp_path) -> None:
    app = object.__new__(ReporterApp)
    app._active_session = tmp_path / "session"
    app._current_report = {
        "generated_at": "2026-07-21T10:00:00+08:00",
        "persistence": {"state": "final", "path": "report.json"},
    }
    export_path = app._active_session / "wechat-export.json"
    with mock.patch.object(
        YKAApp, "persist_wechat_export", return_value=export_path
    ) as persist:
        result = app._persist_raw_wechat_export("[]", 261)

    assert result == export_path
    payload = persist.call_args.args[1]
    assert payload["catalog_id"] is None
    assert payload["codec_id"] is None
    assert payload["transports"] == {"raw_json": "[]"}


def test_raw_import_remains_available_when_compact_generation_fails(
    tmp_path: Path,
) -> None:
    app = object.__new__(ReporterApp)
    app._active_session = tmp_path / "session"
    app._current_report = {
        "generated_at": "2026-07-21T10:00:00+08:00",
        "persistence": {"state": "final", "path": "report.json"},
    }
    app._report_revision = 4
    app._capture_config_snapshot = SimpleNamespace(
        pool_catalog={},
        compact_catalog={},
        compact_registry={},
    )
    app.target_image_width_var = mock.Mock()
    app.target_image_width_var.get.return_value = "261"
    app.compatibility_mode_var = mock.Mock()
    app.compatibility_mode_var.get.return_value = True
    app.import_text = object()
    app.import_badge = _BadgeStub()
    app._clear_import_output = mock.Mock()
    app._replace_text = mock.Mock()
    app._append_log = mock.Mock()
    app._set_import_summary = mock.Mock()

    raw_json = '[["p1",0,0]]'
    import_result = SimpleNamespace(
        code=raw_json,
        records=(SimpleNamespace(pool_key="p1"),),
        warnings=("保守匹配",),
    )
    events: list[str] = []

    def persist_raw(_raw_json, _target_width):
        events.append("raw_persisted")
        return app._active_session / "wechat-export.json"

    def fail_compact(*_args, **_kwargs):
        events.append("compact_failed")
        raise ValueError("compact failure")

    app._persist_raw_wechat_export = mock.Mock(side_effect=persist_raw)
    with mock.patch.object(
        YKAApp, "generate_import_code_from_report", return_value=import_result
    ) as generate, mock.patch.object(
        YKAApp, "build_import_artifacts", side_effect=fail_compact
    ), mock.patch.object(
        YKAApp,
        "cleanup_session_capture_files",
        return_value={"removed_file_count": 1},
    ) as cleanup, mock.patch.object(YKAApp.messagebox, "showwarning") as warning:
        app.generate_wechat_code()

    assert events == ["raw_persisted", "compact_failed"]
    assert generate.call_args.kwargs["compatibility_mode"] is True
    app._replace_text.assert_called_once_with(
        app.import_text,
        raw_json,
        readonly=True,
    )
    assert app._artifact_value("raw") == ("原始 JSON", raw_json)
    assert app.import_badge.label == "原始 JSON 已生成"
    cleanup.assert_called_once_with(app._active_session)
    warning.assert_called_once()


def test_automatic_export_metadata_uses_frozen_compatibility_mode(
    tmp_path: Path,
) -> None:
    app = object.__new__(ReporterApp)
    app._active_session = tmp_path / "session"
    app._current_report = {
        "generated_at": "2026-08-05T14:00:00+08:00",
        "persistence": {"state": "final", "path": "report.json"},
    }
    app._report_revision = 9
    app._capture_config_snapshot = SimpleNamespace(
        pool_catalog={},
        compact_catalog={},
        compact_registry={},
    )
    app._auto_import_options = (261, True)
    app.target_image_width_var = mock.Mock()
    app.target_image_width_var.get.side_effect = AssertionError(
        "automatic export must not reread the width control"
    )
    app.compatibility_mode_var = mock.Mock()
    app.compatibility_mode_var.get.side_effect = AssertionError(
        "automatic export must not reread the compatibility control"
    )
    app.import_text = object()
    app.import_badge = _BadgeStub()
    app._clear_import_output = mock.Mock()
    app._replace_text = mock.Mock()
    app._append_log = mock.Mock()
    app._set_import_summary = mock.Mock()

    import_result = SimpleNamespace(
        code='[["p1",0,0]]',
        records=(SimpleNamespace(pool_key="p1"),),
        warnings=(),
        compatibility_mode_applied=True,
    )
    export_path = app._active_session / "wechat-export.json"
    with mock.patch.object(
        YKAApp, "generate_import_code_from_report", return_value=import_result
    ) as generate, mock.patch.object(
        YKAApp, "persist_wechat_export", return_value=export_path
    ) as persist, mock.patch.object(
        YKAApp, "build_import_artifacts", side_effect=ValueError("stop")
    ), mock.patch.object(
        YKAApp,
        "cleanup_session_capture_files",
        return_value={"removed_file_count": 1},
    ), mock.patch.object(YKAApp.messagebox, "showwarning"):
        app.generate_wechat_code(automatic=True)

    assert generate.call_args.kwargs["target_image_width_px"] == 261
    assert generate.call_args.kwargs["compatibility_mode"] is True
    payload = persist.call_args.args[1]
    assert payload["target_width"] == 261
    assert payload["compatibility_mode"] == {
        "enabled": True,
        "applied": True,
        "missing_value": 0,
    }


def test_generate_requires_capture_config_snapshot() -> None:
    app = object.__new__(ReporterApp)
    app._current_report = {"generated_at": "verification"}
    app._capture_config_snapshot = None
    app.target_image_width_var = mock.Mock()
    app.target_image_width_var.get.return_value = "261"
    app.import_badge = _BadgeStub()
    app._clear_import_output = mock.Mock()

    with mock.patch.object(
        YKAApp, "generate_import_code_from_report"
    ) as generate, mock.patch.object(YKAApp.messagebox, "showerror") as showerror:
        app.generate_wechat_code()

    generate.assert_not_called()
    assert app.import_badge.label == "生成失败"
    assert "签名配置快照" in showerror.call_args.args[1]


def test_gacha_history_shows_only_observed_draw_quantity() -> None:
    history = {
        "entries": [
            {"count": 1, "results": [{"id": 10}]},
            {"count": 10, "results": [{"id": 20}]},
            {"count": True},
            {"count": -1},
            "malformed",
        ]
    }
    assert ReporterApp._gacha_history_count(history) == 11


def test_browse_history_uses_cumulative_draw_snapshot_without_drawing() -> None:
    report = {
        "data_coverage": {
            "draw_count": {
                "status": "observed_present",
                "snapshot_complete": True,
                "completeness": True,
                "observed_pool_count": 77,
            },
            "gacha_history": {"status": "unobserved", "entries": []},
        }
    }
    snapshot = ReporterApp._browse_status_snapshot(report)
    assert snapshot["history_count"] == 0
    assert snapshot["draw_pool_count"] == 77
    assert snapshot["badges"]["history"] == {
        "semantic": "ok",
        "label": "已浏览 · 77 池抽数",
        "progress": (77, 0),
    }


def test_live_browse_status_is_monotonic_until_final_report() -> None:
    app = object.__new__(ReporterApp)
    app.browse_badges = {"history": _BadgeStub()}
    app._live_browse_badges = {}
    observed = {
        "badges": {
            "history": {
                "semantic": "ok",
                "label": "已浏览 · 77 池抽数",
                "progress": (77, 0),
            }
        }
    }
    empty = {
        "badges": {
            "history": {
                "semantic": "empty",
                "label": "未观测 · 0 池抽数",
                "progress": (0, 0),
            }
        }
    }
    app._apply_browse_snapshot(observed, monotonic=True)
    app._apply_browse_snapshot(empty, monotonic=True)
    assert app.browse_badges["history"].semantic == "ok"
    assert app.browse_badges["history"].label == "已浏览 · 77 池抽数"

    app._apply_browse_snapshot(empty, monotonic=False)
    assert app.browse_badges["history"].semantic == "empty"


def test_live_analysis_is_backgrounded_and_single_flight(tmp_path) -> None:
    session = tmp_path / "session"
    pcap = session / "pcap"
    pcap.mkdir(parents=True)
    (pcap / "game.pcapng").write_bytes(b"pcap-data")
    app = object.__new__(ReporterApp)
    app._events = queue.Queue()
    app._live_analysis_generation = 3
    app._live_analysis_inflight = False
    app._live_analysis_last_started = 0.0
    app._live_analysis_last_revision = None
    app._capture_config_snapshot = object()
    status = {
        "state": "capturing",
        "session_dir": str(session),
        "capture_has_packets": True,
        "capture_packets": 10,
    }
    with mock.patch.object(YKAApp.time, "monotonic", return_value=10.0), mock.patch.object(
        YKAApp, "build_live_coverage", return_value={"data_coverage": {}}
    ) as build, mock.patch.object(YKAApp.threading, "Thread", _ImmediateThread):
        app._maybe_start_live_analysis(status)
        app._maybe_start_live_analysis(status)
    build.assert_called_once_with(
        session.resolve(),
        config_snapshot=app._capture_config_snapshot,
        expected_revision=app._capture_revision(session.resolve()),
    )
    assert app._live_analysis_inflight is True
    assert app._events.qsize() == 1
    assert app._events.get_nowait()[0] == "live"


def test_persistent_live_decode_error_retries_before_diagnostic(tmp_path) -> None:
    session = tmp_path / "session"
    pcap = session / "pcap"
    pcap.mkdir(parents=True)
    (pcap / "game.pcapng").write_bytes(b"incomplete-pcap")
    app = object.__new__(ReporterApp)
    app._events = queue.Queue()
    app._live_analysis_generation = 4
    app._live_analysis_inflight = False
    app._live_analysis_last_started = 0.0
    app._live_analysis_last_revision = None
    app._live_analysis_retry_count = 0
    app._live_decode_warning = ""
    app.capture_traffic_badge = _BadgeStub()
    app.browse_badges = {"history": _BadgeStub()}
    app._append_log = mock.Mock()
    status = {
        "state": "capturing",
        "session_dir": str(session),
        "capture_has_packets": True,
    }
    with mock.patch.object(YKAApp.time, "monotonic", return_value=10.0), mock.patch.object(
        YKAApp,
        "build_live_coverage",
        return_value={"protocol_decode": {"status": "decode_error"}},
    ), mock.patch.object(YKAApp.threading, "Thread", _ImmediateThread):
        app._maybe_start_live_analysis(status)
    kind, _, payload, _ = app._events.get_nowait()
    assert kind == "live_retry"
    app._handle_live_analysis_event(kind, payload)
    assert app._live_analysis_inflight is False
    assert app._live_analysis_last_revision is None
    assert app.capture_traffic_badge.label == ""
    app._handle_live_analysis_event(kind, payload)
    app._handle_live_analysis_event(kind, payload)
    assert app.capture_traffic_badge.label == "无法解码 · 请重启游戏连接"
    assert app.browse_badges["history"].label == "等待可解码连接"


def test_partial_unresolved_live_report_uses_stable_revision_retry(
    tmp_path: Path,
) -> None:
    session = tmp_path / "session"
    pcap = session / "pcap"
    pcap.mkdir(parents=True)
    (pcap / "game.pcapng").write_bytes(b"partial-stream")
    app = object.__new__(ReporterApp)
    app._events = queue.Queue()
    app._live_analysis_generation = 5
    app._live_analysis_inflight = False
    app._live_analysis_last_started = 0.0
    app._live_analysis_last_revision = None
    app._capture_config_snapshot = object()
    status = {
        "state": "capturing",
        "session_dir": str(session),
        "capture_has_packets": True,
    }
    report = {
        "protocol_decode": {
            "status": "partial",
            "streams": [
                {
                    "transport_mode": "unresolved",
                    "tcp_payload_bytes": 128,
                    "complete_frames": 0,
                }
            ],
        }
    }
    with mock.patch.object(
        YKAApp.time, "monotonic", return_value=10.0
    ), mock.patch.object(
        YKAApp, "build_live_coverage", return_value=report
    ), mock.patch.object(YKAApp.threading, "Thread", _ImmediateThread):
        app._maybe_start_live_analysis(status)

    kind, _, payload, _ = app._events.get_nowait()
    assert kind == "live_retry"
    assert payload["revision"] == app._capture_revision(session.resolve())


def test_live_result_updates_badges_only_for_current_session() -> None:
    app = object.__new__(ReporterApp)
    app._live_analysis_generation = 5
    app._live_analysis_inflight = True
    app._live_analysis_last_error = ""
    app._last_state = "capturing"
    app._last_capture_session = "current-session"
    app._live_browse_badges = {}
    app.browse_badges = {"history": _BadgeStub()}
    report = {
        "data_coverage": {
            "draw_count": {
                "status": "observed_present",
                "snapshot_complete": True,
                "completeness": True,
                "observed_pool_count": 77,
            },
            "gacha_history": {"status": "unobserved", "entries": []},
        }
    }
    app._handle_live_analysis_event(
        "live",
        {
            "generation": 5,
            "session_dir": "other-session",
            "report": report,
        },
    )
    assert app.browse_badges["history"].label == ""

    app._live_analysis_inflight = True
    app._handle_live_analysis_event(
        "live",
        {
            "generation": 5,
            "session_dir": "current-session",
            "report": report,
        },
    )
    assert app.browse_badges["history"].label == "已浏览 · 77 池抽数"


def test_auto_export_requires_nonempty_direct_wardrobe_evidence() -> None:
    app = object.__new__(ReporterApp)
    app._auto_finalize_started = False
    app._capture_config_snapshot = SimpleNamespace(pool_catalog={})
    app._auto_import_options = None
    app.target_image_width_var = mock.Mock()
    app.target_image_width_var.get.return_value = "261"
    app.compatibility_mode_var = mock.Mock()
    app.compatibility_mode_var.get.return_value = True

    def report(level: str, count: int, sources: list[str]) -> dict:
        return {
            "protocol_decode": {"status": "partial"},
            "data_coverage": {
                "wardrobe_presence": {
                    "evidence_level": level,
                    "evidence_sources": sources,
                    "compatibility_fashion_count": count,
                }
            },
        }

    with mock.patch.object(
        YKAApp,
        "generate_import_code_from_report",
        return_value=SimpleNamespace(records=(object(),)),
    ) as generate:
        assert not app._auto_export_ready(report("candidate", 3, ["gamedata_candidate"]))
        assert not app._auto_export_ready(report("direct", 0, ["direct"]))
        assert app._auto_export_ready(report("direct", 3, ["direct"]))

    generate.assert_called_once()
    assert generate.call_args.kwargs == {
        "target_image_width_px": 261,
        "compatibility_mode": True,
    }
    assert app._auto_import_options == (261, True)


def test_live_wardrobe_result_begins_auto_finalize_once() -> None:
    app = object.__new__(ReporterApp)
    app._live_analysis_generation = 8
    app._live_analysis_inflight = True
    app._live_analysis_last_error = ""
    app._live_analysis_retry_count = 0
    app._live_analysis_retry_revision = None
    app._last_state = "capturing"
    app._last_capture_session = "session"
    app._set_live_decode_warning = mock.Mock()
    app._browse_status_snapshot = mock.Mock(return_value={"badges": {}})
    app._apply_browse_snapshot = mock.Mock()
    app._auto_export_ready = mock.Mock(return_value=True)
    app._begin_auto_finalize = mock.Mock()
    payload = {
        "generation": 8,
        "session_dir": "session",
        "report": {"data_coverage": {}},
    }

    app._handle_live_analysis_event("live", payload)

    app._auto_export_ready.assert_called_once_with(payload["report"])
    app._begin_auto_finalize.assert_called_once_with()


def test_auto_finalize_is_one_shot_and_invalidates_live_analysis() -> None:
    app = object.__new__(ReporterApp)
    app._auto_finalize_started = False
    app._busy_count = 0
    app._last_state = "capturing"
    events: list[str] = []
    app._invalidate_live_analysis = mock.Mock(
        side_effect=lambda: events.append("invalidate")
    )
    app._append_log = mock.Mock()
    app._submit = mock.Mock(side_effect=lambda *_args: events.append("submit"))

    app._begin_auto_finalize()
    app._begin_auto_finalize()

    assert app._auto_finalize_started is True
    assert events == ["invalidate", "submit"]
    app._submit.assert_called_once_with(
        AUTO_FINALIZE_TASK_LABEL,
        app._stop_and_build_report,
        app._show_auto_stopped,
    )


def test_auto_finalize_generates_export_only_after_final_report() -> None:
    app = object.__new__(ReporterApp)
    result = {"report": {"persistence": {"state": "final"}}}
    app._report_revision = 4
    app._last_import_report_revision = None
    app._last_raw_import_code = None
    events: list[str] = []
    app._show_stopped = mock.Mock(side_effect=lambda _value: events.append("final"))

    def generate(*, automatic: bool = False) -> None:
        assert automatic is True
        events.append("export")
        app._last_import_report_revision = app._report_revision
        app._last_raw_import_code = "[]"

    app.generate_wechat_code = mock.Mock(side_effect=generate)
    app._append_log = mock.Mock()

    app._show_auto_stopped(result)

    assert events == ["final", "export"]
    app.generate_wechat_code.assert_called_once_with(automatic=True)
    app._append_log.assert_called_once_with(
        "自动采集、最终分析和导出码生成已完成。"
    )


def test_auto_finalize_error_rearms_detection() -> None:
    app = object.__new__(ReporterApp)
    app.root = _RootStub()
    app._events = queue.Queue()
    app._events.put(
        ("error", AUTO_FINALIZE_TASK_LABEL, RuntimeError("stop failed"), None)
    )
    app._busy_count = 1
    app._auto_finalize_started = True
    app._auto_import_options = (261, True)
    app._append_log = mock.Mock()
    app._set_busy = mock.Mock()

    with mock.patch.object(YKAApp.messagebox, "showerror"):
        app._drain_events()

    assert app._auto_finalize_started is False
    assert app._auto_import_options is None
    assert app._busy_count == 0


def test_manual_stop_invalidates_live_analysis_before_submit() -> None:
    app = object.__new__(ReporterApp)
    events: list[str] = []
    app._invalidate_live_analysis = mock.Mock(
        side_effect=lambda: events.append("invalidate")
    )
    app._submit = mock.Mock(side_effect=lambda *_args: events.append("submit"))

    app.stop_capture()

    assert events == ["invalidate", "submit"]
    app._submit.assert_called_once_with(
        "停止采集并生成报告文件",
        app._stop_and_build_report,
        app._show_stopped,
    )


def test_unresolved_server_stream_shows_restart_diagnostic() -> None:
    report = {
        "protocol_decode": {
            "status": "partial",
            "streams": [
                {
                    "transport_mode": "unresolved",
                    "tcp_payload_bytes": 1296,
                    "complete_frames": 0,
                }
            ],
        },
        "data_coverage": {},
    }
    assert ReporterApp._decode_warning_for_report(report) == (
        "无法解码 · 请重启游戏连接"
    )
    app = object.__new__(ReporterApp)
    app._live_analysis_generation = 6
    app._live_analysis_inflight = True
    app._live_analysis_last_error = ""
    app._live_analysis_retry_count = 0
    app._live_analysis_retry_revision = None
    app._live_decode_warning = ""
    app._last_state = "capturing"
    app._last_capture_session = "session"
    app.capture_traffic_badge = _BadgeStub()
    app.browse_badges = {"history": _BadgeStub()}
    app._append_log = mock.Mock()
    payload = {
        "generation": 6,
        "session_dir": "session",
        "revision": (("game.pcapng", 12, 34, 56, 78),),
        "report": report,
    }
    app._handle_live_analysis_event("live_retry", payload)
    app._handle_live_analysis_event("live_retry", payload)
    assert app.capture_traffic_badge.label == ""
    app._handle_live_analysis_event("live_retry", payload)
    assert app.capture_traffic_badge.semantic == "warn"
    assert app.capture_traffic_badge.label == "无法解码 · 请重启游戏连接"
    assert app.browse_badges["history"].label == "等待可解码连接"
    app._append_log.assert_called_once()


def test_collector_disappearance_invalidates_live_result() -> None:
    app = object.__new__(ReporterApp)
    app.root = _RootStub()
    app._last_state = "capturing"
    app._last_capture_session = "session"
    app._apply_status = mock.Mock()
    app._maybe_start_live_analysis = mock.Mock()
    app._invalidate_live_analysis = mock.Mock()
    with mock.patch.object(
        YKAApp, "current_capture_status", return_value={"state": "not_started"}
    ):
        app._poll_collector_status()
    app._apply_status.assert_called_once()
    app._invalidate_live_analysis.assert_called_once()
    app._maybe_start_live_analysis.assert_not_called()


def test_invalidating_live_analysis_resets_retry_budget() -> None:
    app = object.__new__(ReporterApp)
    app._live_analysis_generation = 7
    app._live_analysis_inflight = True
    app._live_analysis_last_revision = (("game.pcapng", 10, 20, 30, 40),)
    app._live_analysis_retry_count = 3
    app._live_analysis_retry_revision = (("game.pcapng", 10, 20, 30, 40),)
    app._invalidate_live_analysis()
    assert app._live_analysis_generation == 8
    assert app._live_analysis_inflight is False
    assert app._live_analysis_last_revision is None
    assert app._live_analysis_retry_count == 0
    assert app._live_analysis_retry_revision is None


def test_resources_are_loaded_from_structured_source_folders() -> None:
    assert POOL_CATALOG_PATH.is_file()
    assert COMPACT_CATALOG_PATH.is_file()
    assert COMPACT_REGISTRY_PATH.is_file()
    assert PROTOCOL_SPEC_PATH.is_file()
    assert PROTOCOL_SPEC_PATH.name == "C2-WIRE-SPEC.md"
    assert LICENSE_PATH.is_file()
    license_text = LICENSE_PATH.read_text(encoding="utf-8")
    assert "GNU AFFERO GENERAL PUBLIC LICENSE" in license_text
    assert "15. Disclaimer of Warranty." in license_text
    assert POOL_CATALOG_PATH.parent.name == "DatAnDict"
    assert PROTOCOL_SPEC_PATH.parent.name == "Docs"


def test_closing_an_active_gui_stops_capture_before_destroying() -> None:
    root = _RootStub()
    app = object.__new__(ReporterApp)
    app.root = root
    app._last_state = "capturing"
    app._busy_count = 0
    result = {
        "status": {"state": "stopped", "analysis_pending": False},
        "report": {"persistence": {"state": "final", "path": "report.json"}},
    }
    app._invalidate_live_analysis = mock.Mock()
    app._stop_and_build_report = mock.Mock(return_value=result)
    app._show_stopped = mock.Mock()
    with mock.patch.object(
        YKAApp, "current_capture_status", return_value={"state": "not_started"}
    ), mock.patch.object(YKAApp.messagebox, "askyesno", return_value=True):
        app._on_close()
    app._invalidate_live_analysis.assert_called_once_with()
    app._stop_and_build_report.assert_called_once_with()
    app._show_stopped.assert_called_once_with(result)
    assert root.destroyed


def test_closing_an_active_gui_stays_open_when_final_report_fails() -> None:
    root = _RootStub()
    app = object.__new__(ReporterApp)
    app.root = root
    app._last_state = "capturing"
    app._busy_count = 0
    app._invalidate_live_analysis = mock.Mock()
    app._stop_and_build_report = mock.Mock(side_effect=RuntimeError("final failed"))
    app._show_stopped = mock.Mock()
    with mock.patch.object(
        YKAApp, "current_capture_status", return_value={"state": "not_started"}
    ), mock.patch.object(
        YKAApp.messagebox, "askyesno", return_value=True
    ), mock.patch.object(YKAApp.messagebox, "showerror") as showerror:
        app._on_close()
    app._show_stopped.assert_not_called()
    showerror.assert_called_once()
    assert not root.destroyed


def test_closing_checks_runtime_when_gui_state_is_stale() -> None:
    root = _RootStub()
    app = object.__new__(ReporterApp)
    app.root = root
    app._last_state = "not_started"
    app._busy_count = 0
    result = {
        "status": {"state": "stopped", "analysis_pending": False},
        "report": {"persistence": {"state": "final", "path": "report.json"}},
    }
    app._invalidate_live_analysis = mock.Mock()
    app._stop_and_build_report = mock.Mock(return_value=result)
    app._show_stopped = mock.Mock()
    with mock.patch.object(
        YKAApp, "current_capture_status", return_value={"state": "capturing"}
    ), mock.patch.object(YKAApp.messagebox, "askyesno", return_value=True):
        app._on_close()

    app._stop_and_build_report.assert_called_once_with()
    assert root.destroyed


def test_closing_stays_open_when_runtime_state_cannot_be_confirmed() -> None:
    root = _RootStub()
    app = object.__new__(ReporterApp)
    app.root = root
    app._last_state = "not_started"
    app._busy_count = 0

    with mock.patch.object(
        YKAApp, "current_capture_status", side_effect=OSError("status locked")
    ), mock.patch.object(YKAApp.messagebox, "showerror") as showerror:
        app._on_close()

    showerror.assert_called_once()
    assert "无法确认采集器" in showerror.call_args.args[1]
    assert not root.destroyed


def test_closing_is_blocked_while_start_or_analysis_task_is_busy() -> None:
    root = _RootStub()
    app = object.__new__(ReporterApp)
    app.root = root
    app._last_state = "not_started"
    app._busy_count = 1
    with mock.patch.object(YKAApp.messagebox, "showinfo") as notice, mock.patch.object(
        YKAApp, "request_stop"
    ) as stop:
        app._on_close()
    notice.assert_called_once()
    stop.assert_not_called()
    assert not root.destroyed


def test_music_only_starts_in_the_main_window_and_closes_on_exit() -> None:
    root = mock.Mock()
    app = mock.Mock()
    order = mock.Mock()
    order.attach_mock(root.deiconify, "show")
    order.attach_mock(app._apply_music, "music")
    order.attach_mock(root.mainloop, "run")
    order.attach_mock(app.music.close, "close")
    with mock.patch.object(YKAApp.sys, "argv", ["YKAApp.py"]), mock.patch.object(
        YKAApp, "ensure_admin_or_restart", return_value=False
    ), mock.patch.object(YKAApp.tk, "Tk", return_value=root), mock.patch.object(
        YKAApp.ui_theme, "Theme"
    ), mock.patch.object(YKAApp, "show_startup_notices", return_value=True), mock.patch.object(
        YKAApp, "ReporterApp", return_value=app
    ):
        assert YKAApp.main() == 0
    assert order.mock_calls == [mock.call.show(), mock.call.music(), mock.call.run(), mock.call.close()]


def test_music_toggle_does_not_change_completion_sound() -> None:
    app = object.__new__(ReporterApp)
    app.music = mock.Mock()
    app.bgm = mock.Mock()
    app.music_status = mock.Mock()
    app.bgm_volume = 5
    with mock.patch.object(YKAApp, "save_settings") as save:
        app.bgm.get.return_value = False
        app._set_preference("bgm", False)
        app.music.close.assert_called_once()
        app.music.play.assert_not_called()
        app.bgm.get.return_value = True
        app._set_preference("bgm", True)
        app._set_preference("bgm_volume", 50)
    assert app.music.play.call_args_list == [mock.call(5), mock.call(50)]
    assert save.call_args_list == [
        mock.call({"bgm": False}), mock.call({"bgm": True}), mock.call({"bgm_volume": 50})
    ]
