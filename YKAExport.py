"""Desktop exports, saved records and QR rendering for C2 and raw JSON."""

from __future__ import annotations

from dataclasses import asdict, dataclass, replace
import json

import qrcode
from qrcode import util as qrcode_util
from qrcode.constants import (
    ERROR_CORRECT_H,
    ERROR_CORRECT_L,
    ERROR_CORRECT_M,
    ERROR_CORRECT_Q,
)
from qrcode.exceptions import DataOverflowError

from YKAConfigManager import ConfigSnapshot
from YKAWechatImport import validate_import_code
from yka_c2 import MAX_JSON_BYTES, build_c2, decode_c2_details, project_rows, validate_c2_base64

QR_KIND_C2_BASE64 = "C2 Base64"
MAX_INPUT_BYTES = 32 * 1024 * 1024


@dataclass(frozen=True)
class ImportArtifacts:
    raw_json: str
    target_width: int
    c2_base64: str = ""
    catalog_id: int | None = None
    codec_id: int | None = None
    dictionary_id: str | None = None
    dictionary_version: int | None = None
    warning: str = ""

    def transports(self) -> dict[str, str]:
        values = {"raw_json": self.raw_json}
        if self.c2_base64:
            values["c2_base64"] = self.c2_base64
        return values


def _canonical(rows: list) -> str:
    return json.dumps(rows, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def _checked_json(text: str) -> str:
    if not isinstance(text, str) or len(text.encode("utf-8")) > MAX_JSON_BYTES:
        raise ValueError("原始 JSON 无效或超过长度限制")
    try:
        rows = json.loads(text)
    except RecursionError as error:
        raise ValueError("原始 JSON 嵌套过深") from error
    if not isinstance(rows, list) or not rows:
        raise ValueError("原始 JSON 必须是非空数组")
    raw = _canonical(rows)
    validate_import_code(raw)
    return raw


def build_import_artifacts(raw_json: str, *, snapshot: ConfigSnapshot | None,
                           target_width: int) -> ImportArtifacts:
    """Keep full rows even when the signed dictionary cannot encode them."""
    raw = _checked_json(raw_json)
    if snapshot is None or snapshot.dictionary is None:
        return ImportArtifacts(raw, target_width, warning="没有匹配的签名词典，已保留原始 JSON")
    dictionary = snapshot.dictionary
    catalog_id = snapshot.compact_catalog["catalog_id"]
    try:
        code = build_c2(raw, dictionary, catalog_id, target_width)
    except ValueError as exc:
        return ImportArtifacts(raw, target_width, warning=f"已保留原始 JSON，C2 不可用。{exc}")
    return ImportArtifacts(raw, target_width, c2_base64=code, catalog_id=catalog_id,
                           codec_id=dictionary.export_format_version,
                           dictionary_id=dictionary.dictionary_id,
                           dictionary_version=dictionary.dictionary_version)


def _read_c2(text: str, snapshot: ConfigSnapshot | None) -> ImportArtifacts:
    if snapshot is None or snapshot.dictionary is None:
        raise ValueError("无法加载已验签的 C2 词典")
    dictionary = snapshot.dictionary
    raw, width, version, catalog_id = decode_c2_details(text, dictionary)
    validate_import_code(raw)
    return ImportArtifacts(raw, width, c2_base64=text, catalog_id=catalog_id, codec_id=version,
                           dictionary_id=dictionary.dictionary_id,
                           dictionary_version=dictionary.dictionary_version)


def read_import(text: str, snapshot: ConfigSnapshot | None, width: int = 261) -> ImportArtifacts:
    """Reopen C2 without re-encoding. A history record may contain extra raw rows."""
    if type(width) is not int or not 120 <= width <= 1200:
        raise ValueError("详情图宽度必须在 120 到 1200 之间")
    if not isinstance(text, str) or len(text.encode("utf-8")) > MAX_INPUT_BYTES:
        raise ValueError("输入超过长度限制")
    text = text.lstrip("\ufeff \t\r\n").rstrip()
    if text.startswith("["):
        return build_import_artifacts(text, snapshot=snapshot, target_width=width)
    if not text.startswith("{"):
        return _read_c2(text, snapshot)

    try:
        envelope = json.loads(text)
    except RecursionError as error:
        raise ValueError("历史记录嵌套过深") from error
    transports = envelope.get("transports")
    if not isinstance(transports, dict) or not isinstance(transports.get("raw_json"), str):
        raise ValueError("请打开原始 JSON、C2 导入码或 YKA 导出记录")
    raw = _checked_json(transports["raw_json"])
    width = envelope.get("target_width", width)
    if type(width) is not int or not 120 <= width <= 1200:
        raise ValueError("历史记录的坐标宽度无效")
    if "c2_base64" not in transports:
        return ImportArtifacts(raw, width, warning="历史记录仅恢复原始 JSON")
    retained = _read_c2(transports["c2_base64"], snapshot)
    catalog = snapshot.dictionary.catalogs[retained.catalog_id]
    expected = _canonical(project_rows(json.loads(raw), catalog, target_width=width))
    if retained.target_width != width or retained.raw_json != expected:
        raise ValueError("历史导入码与保存的原始 JSON 不一致")
    return replace(retained, raw_json=raw)


PREFERRED_MAX_VERSION = 20


class QRCapacityError(ValueError):
    """Raised when a valid transport cannot fit in a version-40 QR code."""


_ECC_LEVELS = (
    ("H", ERROR_CORRECT_H),
    ("Q", ERROR_CORRECT_Q),
    ("M", ERROR_CORRECT_M),
    ("L", ERROR_CORRECT_L),
)


@dataclass(frozen=True)
class QRMetadata:
    kind: str
    version: int
    error_correction: str
    pixels: int
    modules: int
    box_size: int
    border: int
    characters: int
    utf8_bytes: int
    high_density: bool

    def to_dict(self) -> dict[str, str | int]:
        return asdict(self)


def export_qr(
    kind: str,
    payload: str,
    *,
    box_size: int = 8,
    border: int = 4,
):
    """Render a scan-friendly QR, preferring stronger ECC through version 20."""
    if kind != QR_KIND_C2_BASE64:
        raise ValueError("二维码类型不受支持，仅支持 C2 Base64")
    validate_c2_base64(payload)
    if not isinstance(box_size, int) or isinstance(box_size, bool) or box_size < 1:
        raise ValueError("二维码模块像素必须是正整数")
    if not isinstance(border, int) or isinstance(border, bool) or border < 4:
        raise ValueError("二维码静区至少为 4 个模块")

    last_capacity_error: Exception | None = None
    candidates: list[tuple[str, int, qrcode.QRCode]] = []
    for level_name, level_value in _ECC_LEVELS:
        qr = qrcode.QRCode(
            version=None,
            error_correction=level_value,
            box_size=box_size,
            border=border,
        )
        qr.add_data(payload)
        try:
            qr.make(fit=True)
        except DataOverflowError as error:
            last_capacity_error = error
            continue
        except ValueError:
            try:
                qrcode_util.create_data(40, level_value, qr.data_list)
            except DataOverflowError as error:
                last_capacity_error = error
                continue
            raise
        candidates.append((level_name, int(qr.version), qr))
    if not candidates:
        raise QRCapacityError(
            "二维码容量不足，无法在版本 40 内容纳该数据"
        ) from last_capacity_error

    preferred = [
        candidate for candidate in candidates
        if candidate[1] <= PREFERRED_MAX_VERSION
    ]
    level_name, version, qr = (
        preferred[0]
        if preferred
        else min(candidates, key=lambda item: item[1])
    )
    image = qr.make_image(fill_color="black", back_color="white")
    pixels = int(image.size[0])
    metadata = QRMetadata(
        kind=kind,
        version=version,
        error_correction=level_name,
        pixels=pixels,
        modules=17 + 4 * version,
        box_size=box_size,
        border=border,
        characters=len(payload),
        utf8_bytes=len(payload.encode("utf-8")),
        high_density=version > PREFERRED_MAX_VERSION,
    )
    return image, metadata
