"""Language choice and static captions for the desktop UI."""

from __future__ import annotations

import ctypes
import locale
import sys
import tkinter as tk
from tkinter import ttk

from YKATheme import StatusBadge


_ENGLISH = {
    "采集与报告": "Capture & Report",
    "微信导入码": "WeChat Import Code",
    "词典与设置": "Dictionaries & Settings",
    "开源许可": "Open-Source License",
    "页面阅览状态": "Page Checks",
    "卡池页面": "Draw Pools",
    "抽卡记录": "Draw History",
    "衣柜全部服装": "Full Wardrobe",
    "背景页面": "Backgrounds",
    "采集状态": "Capture Status",
    "当前会话": "Current Session",
    "游戏流量": "Game Traffic",
    "环境检查": "System Check",
    "开始采集": "Start Capture",
    "停止并生成报告": "Stop & Report",
    "打开抓包文件": "Open Capture",
    "运行日志": "Activity Log",
    "证据明细": "Evidence Details",
    "保存报告": "Save Report",
    "详情图显示宽度": "Detail Image Width",
    "查看压缩协议": "Compression Spec",
    "压缩协议阅览": "Compression Spec",
    "兼容模式（缺失填 0）": "Compatibility Mode (Fill Missing with 0)",
    "生成导入码": "Generate Code",
    "打开导入码": "Open Code",
    "粘贴导入码": "Paste Code",
    "C2 导入码": "C2 Import Code",
    "历史格式": "Legacy Formats",
    "选择文件": "Choose File",
    "复制 C2": "Copy C2",
    "导入码": "Import Code",
    "历史结果": "Previous Results",
    "原始 JSON": "Raw JSON",
    "压缩原始 JSON": "Compressed JSON",
    "二维码": "QR Code",
    "复制数据": "Copy Data",
    "保存 PNG": "Save PNG",
    "全屏": "Full Screen",
    "C1 Base64 压缩": "C1 Base64",
    "C1 Base4096 压缩": "C1 Base4096",
    "复制": "Copy",
    "另存": "Save As",
    "检查更新": "Check for Updates",
    "配置与词典": "Config & Dictionaries",
    "自动检查更新": "Check for Updates Automatically",
    "完成时播放提示音": "Play Sound on Completion",
    "界面语言": "Display Language",
    "本地诊断": "Local Diagnostics",
    "复制诊断摘要": "Copy Diagnostics Summary",
    "刷新记录": "Refresh",
    "查看更新详情": "Update Details",
    "账号、封禁与法律风险提示": "Account, Ban, and Legal Risks",
    "AGPL-3.0-only 开源许可与无担保声明": "AGPL-3.0-only License and No Warranty",
    "永久免费、官方源码与侵权处理声明": "Free Access, Official Source, and Infringement",
    "查看完整许可证": "View Full License",
    "打开官方源码仓库": "Open Official Source Repository",
    "退出": "Exit",
    "同意": "Agree",
    (
        "本工具不执行导入。手动把原始 JSON 导入小程序时会覆盖当前账号；"
        "可匹配的普通池抽数会写入，未观测或无映射池保留 0，备注为空。"
        "DIY 定制服装没有小程序卡池槽位；紧凑文本与二维码仅在本机生成。"
    ): (
        "This tool does not import data. Manually importing raw JSON into the mini app "
        "overwrites the current account's data. Matched standard draw pools receive their "
        "draw counts. Unseen or unmapped pools stay at 0, and notes stay blank. The mini app "
        "has no pool slots for DIY outfits. Compact text and QR codes are generated locally."
    ),
}

_CAPTION_WIDGETS = (
    tk.Label, tk.Button, tk.Checkbutton, tk.Radiobutton, tk.LabelFrame,
    ttk.Label, ttk.Button, ttk.Checkbutton, ttk.Radiobutton, ttk.LabelFrame,
)


def resolve_language(choice: str) -> str:
    """Resolve a saved language choice against the current system UI language."""
    if choice in ("zh", "en"):
        return choice

    if sys.platform == "win32":
        try:
            language_id = ctypes.windll.kernel32.GetUserDefaultUILanguage()
        except (AttributeError, OSError):
            language_id = 0
        if language_id:
            # LANGID stores the primary language in the low ten bits.
            return "zh" if (language_id & 0x03FF) == 0x04 else "en"

    try:
        name, _encoding = locale.getlocale()
    except ValueError:
        name = None
    primary = (name or "").lower().replace("-", "_").split("_", 1)[0].split(" ", 1)[0]
    return "zh" if primary in ("zh", "chinese") else "en"


def translate(text: str, choice: str) -> str:
    """Translate a known Chinese source caption into the chosen language."""
    return _ENGLISH.get(text, text) if resolve_language(choice) == "en" else text


def _caption(owner: tk.Misc, attribute: str, text: str, language: str) -> str:
    # Remember the original on this widget so identical English captions remain reversible.
    original = getattr(owner, attribute, None)
    if original is not None and text == _ENGLISH[original]:
        text = original

    if language == "en" and text in _ENGLISH:
        setattr(owner, attribute, text)
        return _ENGLISH[text]
    if original is not None:
        delattr(owner, attribute)
    return text


def apply_language(root: tk.Misc, choice: str) -> None:
    """Update static Tk captions in place on the UI thread.

    Mark containers that display runtime content with ``_yka_language_skip``
    to exclude their entire subtree from caption translation.
    """
    language = resolve_language(choice)

    def visit(widget: tk.Misc) -> None:
        if isinstance(widget, StatusBadge) or getattr(widget, "_yka_language_skip", False):
            return

        if isinstance(widget, _CAPTION_WIDGETS):
            if "textvariable" not in widget.keys() or not widget.cget("textvariable"):
                text = str(widget.cget("text"))
                localized = _caption(widget, "_yka_original_caption", text, language)
                if localized != text:
                    widget.configure(text=localized)
        elif isinstance(widget, (tk.Tk, tk.Toplevel)):
            text = widget.title()
            localized = _caption(widget, "_yka_original_title", text, language)
            if localized != text:
                widget.title(localized)
        elif isinstance(widget, ttk.Notebook):
            for tab in widget.tabs():
                pane = widget.nametowidget(tab)
                text = str(widget.tab(tab, "text"))
                localized = _caption(pane, "_yka_original_tab_caption", text, language)
                if localized != text:
                    widget.tab(tab, text=localized)

        for child in widget.winfo_children():
            visit(child)

    visit(root)
