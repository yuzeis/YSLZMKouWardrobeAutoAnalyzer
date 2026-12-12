from __future__ import annotations

import tkinter as tk
from tkinter import ttk
from tkinter.scrolledtext import ScrolledText
from types import SimpleNamespace

import pytest

import YKALanguage
from YKALanguage import apply_language, resolve_language, translate
from YKATheme import StatusBadge


@pytest.mark.parametrize(
    ("ui_language", "expected"),
    ((0x0804, "zh"), (0x1004, "zh"), (0x0409, "en"), (0x0411, "en")),
)
def test_windows_ui_language_takes_priority(monkeypatch, ui_language, expected) -> None:
    monkeypatch.setattr(YKALanguage, "sys", SimpleNamespace(platform="win32"))
    monkeypatch.setattr(
        YKALanguage.ctypes,
        "windll",
        SimpleNamespace(kernel32=SimpleNamespace(GetUserDefaultUILanguage=lambda: ui_language)),
        raising=False,
    )

    def unexpected_locale():
        pytest.fail("A successful UI language query must take priority over locale")

    monkeypatch.setattr(YKALanguage.locale, "getlocale", unexpected_locale)
    assert resolve_language("system") == expected
    assert resolve_language("zh") == "zh"
    assert resolve_language("en") == "en"


@pytest.mark.parametrize(
    ("locale_name", "expected"),
    (("zh-Hans-SG", "zh"), ("Chinese (Simplified)_Singapore", "zh"), ("en_SG", "en"), (None, "en")),
)
def test_system_language_falls_back_to_locale(monkeypatch, locale_name, expected) -> None:
    monkeypatch.setattr(YKALanguage, "sys", SimpleNamespace(platform="win32"))
    monkeypatch.setattr(YKALanguage.ctypes, "windll", SimpleNamespace(), raising=False)
    monkeypatch.setattr(YKALanguage.locale, "getlocale", lambda: (locale_name, None))
    assert resolve_language("system") == expected


def test_translate_uses_exact_source_captions() -> None:
    assert translate("开始采集", "en") == "Start Capture"
    assert translate("打开抓包文件", "en") == "Open Capture"
    assert translate("词典与设置", "en") == "Dictionaries & Settings"
    assert translate("C2 导入码", "en") == "C2 Import Code"
    assert translate("开始采集", "zh") == "开始采集"
    assert translate("用户内容：开始采集", "en") == "用户内容：开始采集"


@pytest.fixture
def root():
    try:
        window = tk.Tk()
    except tk.TclError as error:
        pytest.skip(f"Tk windowing is unavailable: {error}")
    window.withdraw()
    try:
        yield window
    finally:
        window.destroy()


def test_switching_restores_each_static_caption_and_keeps_control_state(root) -> None:
    notebook = ttk.Notebook(root)
    capture = ttk.Frame(notebook)
    settings = ttk.Frame(notebook)
    notebook.add(capture, text="采集与报告")
    notebook.add(settings, text="词典与设置")
    notebook.select(settings)
    first_label = tk.Label(capture, text="查看压缩协议")
    second_label = ttk.Label(capture, text="压缩协议阅览")
    english_label = ttk.Label(capture, text="Compression Spec")
    button = ttk.Button(capture, text="开始采集", state="disabled")
    check_value = tk.BooleanVar(root, value=True)
    checkbox = ttk.Checkbutton(settings, text="自动检查更新", variable=check_value)
    dialog = tk.Toplevel(root)
    dialog.withdraw()
    dialog.title("压缩协议阅览")

    apply_language(root, "en")
    apply_language(root, "en")

    assert notebook.tab(capture, "text") == "Capture & Report"
    assert notebook.tab(settings, "text") == "Dictionaries & Settings"
    assert notebook.select() == str(settings)
    assert first_label.cget("text") == second_label.cget("text") == "Compression Spec"
    assert dialog.title() == "Compression Spec"
    assert button.cget("text") == "Start Capture"
    assert button.instate(["disabled"])
    assert checkbox.cget("text") == "Check for Updates Automatically"
    assert check_value.get() is True

    apply_language(root, "zh")

    assert notebook.tab(capture, "text") == "采集与报告"
    assert notebook.tab(settings, "text") == "词典与设置"
    assert notebook.select() == str(settings)
    assert first_label.cget("text") == "查看压缩协议"
    assert second_label.cget("text") == "压缩协议阅览"
    assert english_label.cget("text") == "Compression Spec"
    assert dialog.title() == "压缩协议阅览"
    assert button.cget("text") == "开始采集"
    assert button.instate(["disabled"])
    assert checkbox.cget("text") == "自动检查更新"
    assert check_value.get() is True


def test_switching_does_not_edit_user_or_runtime_content(root) -> None:
    value = tk.StringVar(root, value="复制")
    status_label = ttk.Label(root, textvariable=value)
    entry = ttk.Entry(root)
    entry.insert(0, "保存报告")
    report = ScrolledText(root)
    report.insert("1.0", "导入码")
    report.configure(state="disabled")
    combo = ttk.Combobox(root, values=("复制", "另存"), state="readonly")
    combo.current(0)
    runtime = ttk.Frame(root)
    runtime._yka_language_skip = True
    user_label = tk.Label(runtime, text="微信导入码")
    theme = SimpleNamespace(fonts={"badge": "TkDefaultFont"}, colors={"card_bg": "#ffffff"})
    badge = StatusBadge(root, theme, "idle", "运行日志")
    replaced_label = ttk.Label(root, text="证据明细")

    apply_language(root, "en")
    assert replaced_label.cget("text") == "Evidence Details"
    replaced_label.configure(text="自定义标题")
    late_button = ttk.Button(root, text="保存报告")
    apply_language(root, "en")

    assert late_button.cget("text") == "Save Report"
    assert status_label.cget("text") == value.get() == "复制"
    assert entry.get() == "保存报告"
    assert report.get("1.0", "end-1c") == "导入码"
    assert report.cget("state") == "disabled"
    assert combo.get() == "复制"
    assert combo.cget("values") == ("复制", "另存")
    assert user_label.cget("text") == "微信导入码"
    assert badge.winfo_children()[0].cget("text") == "运行日志"

    apply_language(root, "zh")
    assert late_button.cget("text") == "保存报告"
    assert replaced_label.cget("text") == "自定义标题"
