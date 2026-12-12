"""Desktop imports, verified text transports, historical records and QR rendering."""

from __future__ import annotations

from dataclasses import asdict, dataclass, replace
import json
from pathlib import Path
from typing import Any, Sequence
import zlib

import qrcode
from qrcode import util as qrcode_util
from qrcode.constants import (
    ERROR_CORRECT_H,
    ERROR_CORRECT_L,
    ERROR_CORRECT_M,
    ERROR_CORRECT_Q,
)
from qrcode.exceptions import DataOverflowError

import YKACompactCodec as c1
from YKAC1Dictionary import C1Dictionary, load_dictionary
from YKAConfigManager import ConfigSnapshot
from YKAWechatImport import validate_import_code
from yka_c2 import build_c2, project_rows, validate_c2_base64
from yka_c2.yka_c2 import decode_with_width, wire_header

LEGACY = Path(__file__).resolve().parent / "DatAnDict" / "legacy"

QR_KIND_COMPRESSED_JSON = "压缩原始 JSON"
QR_KIND_C1_BASE64 = "C1 Base64"
QR_KIND_C1_BASE4096 = "C1 Base4096"
QR_KIND_C2_BASE64 = "C2 Base64"
QR_KINDS = (
    QR_KIND_COMPRESSED_JSON,
    QR_KIND_C1_BASE64,
    QR_KIND_C1_BASE4096,
    QR_KIND_C2_BASE64,
)


class ArtifactError(ValueError):
    """Raised when the import artifacts cannot be generated atomically."""


@dataclass(frozen=True)
class ImportArtifacts:
    raw_json: str
    compressed_json: str
    target_width: int
    c2_base64: str = ""
    c1_base64: str = ""
    c1_base4096: str = ""
    catalog_id: int | str | None = None
    codec_id: int | None = None
    dictionary_id: str | None = None
    dictionary_version: int | None = None
    warning: str = ""

    def transports(self) -> dict[str, str]:
        """Return only the available representations for a saved export."""
        values = {
            "raw_json": self.raw_json,
            "compressed_json": self.compressed_json,
            "c1_base64": self.c1_base64,
            "c1_base4096": self.c1_base4096,
            "c2_base64": self.c2_base64,
        }
        return {key: value for key, value in values.items() if value}

    def _qr_values(self) -> dict[str, str]:
        return {
            QR_KIND_C2_BASE64: self.c2_base64,
            QR_KIND_C1_BASE64: self.c1_base64,
            QR_KIND_C1_BASE4096: self.c1_base4096,
            QR_KIND_COMPRESSED_JSON: self.compressed_json,
        }

    def qr_payload(self, kind: str) -> str:
        if kind == "原始 JSON":
            raise ArtifactError("二维码不提供原始 JSON 选项")
        value = self._qr_values().get(kind)
        if not value:
            raise ArtifactError("本次结果没有此格式")
        return value

    def qr_kinds(self) -> tuple[str, ...]:
        return tuple(kind for kind, value in self._qr_values().items() if value)


def _checked_j1(raw: str) -> str:
    validate_import_code(raw)
    if raw == "[]":
        raise ValueError("导入码为空")
    compressed = c1.encode_j1(raw)
    if c1.decode_j1(compressed) != raw:
        raise ArtifactError("J1 往返校验失败")
    return compressed


def _c1_artifacts(
    raw: str,
    compressed: str,
    width: int,
    catalog: dict[str, Any],
    dictionary: C1Dictionary | None,
    *,
    wire: bytes | None = None,
) -> ImportArtifacts:
    if wire is None:
        wire = c1.encode(raw, catalog, target_width=width)
        if c1.decode(wire, catalog) != raw:
            raise ArtifactError("C1 往返校验失败")
    base64_text = c1.encode_base64(wire)
    base4096_text = c1.encode_base4096(wire)
    if c1.decode_base64(base64_text) != wire:
        raise ArtifactError("C1 Base64 往返校验不一致")
    if c1.decode_base4096(base4096_text) != wire:
        raise ArtifactError("C1 Base4096 往返校验不一致")
    return ImportArtifacts(
        raw, compressed, width, c1_base64=base64_text, c1_base4096=base4096_text,
        catalog_id=catalog["catalog_id"], codec_id=c1.wire_codec_id(wire),
        dictionary_id=dictionary.dictionary_id if dictionary else None,
        dictionary_version=dictionary.dictionary_version if dictionary else None,
    )


def _legacy_dictionary() -> C1Dictionary:
    return load_dictionary(LEGACY / "YKAC1Dictionary.json", LEGACY / "YKAConfigTrust.json")


def _legacy(raw: str, width: int, compressed: str) -> ImportArtifacts:
    dictionary = _legacy_dictionary()
    return _c1_artifacts(raw, compressed, width, dictionary.active_catalog, dictionary)


def _validate_expected_pool_keys(
    catalog: dict[str, Any],
    expected_pool_keys: Sequence[str] | None,
) -> None:
    if expected_pool_keys is None:
        return
    source_order = tuple(expected_pool_keys)
    if any(not isinstance(key, str) or not key for key in source_order):
        raise ArtifactError("卡池目录键序包含无效 key")
    compact_order = tuple(
        str(pool["key"])
        for pool in (*catalog["ordinary"], *catalog["background"])
    )
    if source_order == compact_order:
        return
    mismatch = next(
        (
            index
            for index, (source_key, compact_key) in enumerate(
                zip(source_order, compact_order)
            )
            if source_key != compact_key
        ),
        min(len(source_order), len(compact_order)),
    )
    source_key = (
        source_order[mismatch] if mismatch < len(source_order) else "<结束>"
    )
    compact_key = (
        compact_order[mismatch] if mismatch < len(compact_order) else "<结束>"
    )
    raise ArtifactError(
        "卡池目录与紧凑目录键序不一致："
        f"第 {mismatch + 1} 项为 {source_key!r} / {compact_key!r}"
    )


def build_c1_artifacts(
    raw_json: str,
    *,
    catalog_path: Path | dict[str, Any],
    registry_path: Path | dict[str, Any],
    target_width: int,
    expected_pool_keys: Sequence[str] | None = None,
    dictionary_path: Path | None = None,
    trust_path: Path | None = None,
) -> ImportArtifacts:
    """Build C1 exports against an explicit catalog and registry, checking their order."""
    try:
        catalog = c1.load_catalog(catalog_path, registry_path)
        dictionary = None
        if dictionary_path is not None or trust_path is not None:
            if dictionary_path is None or trust_path is None:
                raise ArtifactError("C1 字典与信任根必须同时提供")
            dictionary = load_dictionary(dictionary_path, trust_path)
            catalog_id = str(catalog.get("catalog_id") or "")
            try:
                active_catalog = dictionary.catalogs[catalog_id]
            except KeyError as error:
                raise ArtifactError(
                    "签名 C1 字典不包含当前紧凑目录"
                ) from error
            if (
                active_catalog.get("catalog_id") != catalog.get("catalog_id")
                or active_catalog.get("content_sha256")
                != catalog.get("content_sha256")
            ):
                raise ArtifactError("签名 C1 字典与当前紧凑目录不匹配")
            catalog = active_catalog
        _validate_expected_pool_keys(catalog, expected_pool_keys)
        return _c1_artifacts(raw_json, _checked_j1(raw_json), target_width, catalog, dictionary)
    except ArtifactError:
        raise
    except (OSError, ValueError) as error:
        raise ArtifactError(str(error)) from error


def build_import_artifacts(raw_json: str, *, snapshot: ConfigSnapshot | None,
                           target_width: int, legacy: bool = False) -> ImportArtifacts:
    """Keep raw and J1 usable independently of the optional compact projection."""
    compressed = _checked_j1(raw_json)
    try:
        if legacy:
            return _legacy(raw_json, target_width, compressed)
        if snapshot is None or snapshot.dictionary is None:
            raise ValueError("没有已验证的配置与词典配对")
        dictionary = snapshot.dictionary
        catalog_id = snapshot.compact_catalog["catalog_id"]
        code = build_c2(raw_json, dictionary, catalog_id, target_width)
    except (ValueError, OSError) as exc:
        return ImportArtifacts(raw_json, compressed, target_width,
                               warning=f"保留原始 JSON 和 J1，紧凑格式不可用。{exc}")
    return ImportArtifacts(raw_json, compressed, target_width, c2_base64=code,
                           catalog_id=catalog_id, codec_id=dictionary.export_format_version,
                           dictionary_id=dictionary.dictionary_id,
                           dictionary_version=dictionary.dictionary_version)


def read_import(text: str, snapshot: ConfigSnapshot | None, width: int = 261) -> ImportArtifacts:
    if not 120 <= width <= 1200:
        raise ValueError("详情图宽度必须在 120 到 1200 之间")
    if not isinstance(text, str) or len(text) > c1.MAX_J1_CHARACTERS:
        raise ValueError("输入超过长度限制")
    # Base45 used by J1 may end in a space.
    text = text.lstrip("\ufeff \t\r\n").rstrip("\r\n")
    if text.startswith(("[", "{", "J1:")):
        if text.startswith("{"):
            envelope = json.loads(text)
            transports = envelope.get("transports")
            if not isinstance(transports, dict) or not isinstance(transports.get("raw_json"), str):
                raise ValueError("请打开原始 JSON、导入码或 YKA 导出记录")
            raw = c1.canonicalize_json_text(transports["raw_json"], require_canonical=False)
            width = envelope.get("target_width", width)
            if type(width) is not int or not 120 <= width <= 1200:
                raise ValueError("历史记录的坐标宽度无效")
            compressed = _checked_j1(raw)
            saved = transports.get("c2_base64") or transports.get("c1_base64")
            if not saved:
                return ImportArtifacts(raw, compressed, width, warning="历史记录未保存紧凑码")
            if not isinstance(saved, str) or saved.lstrip().startswith(("[", "{", "J1:")):
                raise ValueError("历史记录中的紧凑码无效")
            retained = _read_wire(saved, snapshot, width)
            if retained.c2_base64:
                catalog = snapshot.dictionary.catalogs[retained.catalog_id]
                expected = c1.canonical_json(project_rows(json.loads(raw), catalog, target_width=width))
            else:
                expected = raw
            if retained.target_width != width or retained.raw_json != expected:
                raise ValueError("历史导入码与保存的原始 JSON 不一致")
            return replace(retained, raw_json=raw, compressed_json=compressed)
        raw = (c1.decode_j1(text) if text.startswith("J1:")
               else c1.canonicalize_json_text(text, require_canonical=False))
        result = build_import_artifacts(raw, snapshot=snapshot, target_width=width)
        if not result.c2_base64:
            # Only exact C1 input can be represented by the frozen legacy table.
            try:
                return _legacy(raw, width, result.compressed_json)
            except (OSError, ValueError):
                pass
        return result
    return _read_wire(text.strip(), snapshot, width)


def _read_wire(text: str, snapshot: ConfigSnapshot | None, width: int) -> ImportArtifacts:
    wire = c1.decode_base64(text) if text.isascii() else c1.decode_base4096(text)
    if not wire:
        raise ValueError("导入码为空")
    if wire[0] == 0:
        dictionary = _legacy_dictionary()
        catalog = dictionary.catalog_for_wire(wire)
        raw = c1.decode(wire, catalog)
        return _c1_artifacts(raw, _checked_j1(raw), width, catalog, dictionary, wire=wire)
    if snapshot is None or snapshot.dictionary is None:
        raise ValueError("无法加载已验签的 C2 词典")
    if not text.isascii():
        raise ValueError("C2 仅支持 Base64")
    raw, width = decode_with_width(wire, snapshot.dictionary.catalog_for_wire(wire))
    version, catalog_id = wire_header(wire)
    return ImportArtifacts(raw, _checked_j1(raw), width, c2_base64=text,
                           catalog_id=catalog_id, codec_id=version,
                           dictionary_id=snapshot.dictionary.dictionary_id,
                           dictionary_version=snapshot.dictionary.dictionary_version)


# QR rendering

PREFERRED_MAX_VERSION = 20


class QRCapacityError(ValueError):
    """Raised when a valid transport cannot fit in a version-40 QR code."""


_ECC_LEVELS = (
    ("H", ERROR_CORRECT_H),
    ("Q", ERROR_CORRECT_Q),
    ("M", ERROR_CORRECT_M),
    ("L", ERROR_CORRECT_L),
)


def _validate_c1_wire(wire: bytes) -> None:
    if len(wire) < 9:
        raise ValueError("二维码数据不是完整 C1 wire")
    if any((byte >> 4) > 9 or (byte & 0x0F) > 9 for byte in wire[:4]):
        raise ValueError("二维码 C1 catalog_id 不是有效 BCD")
    if wire[4] not in c1.SUPPORTED_CODECS:
        raise ValueError("二维码 C1 codec_id 不受支持")
    checksum = int.from_bytes(wire[5:9], "big")
    actual = zlib.crc32(c1.HEADER_DOMAIN + wire[:5] + wire[9:]) & 0xFFFFFFFF
    if checksum != actual:
        raise ValueError("二维码 C1 wire CRC32 校验失败")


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


def _validate_payload(kind: str, payload: str) -> None:
    if kind not in QR_KINDS:
        raise ValueError("二维码类型不受支持")
    if not isinstance(payload, str) or not payload:
        raise ValueError("二维码数据必须是非空文本")
    if payload.startswith("[") or payload.startswith("{"):
        raise ValueError("二维码不提供原始 JSON 选项")
    if kind == QR_KIND_COMPRESSED_JSON:
        c1.decode_j1(payload)
    elif kind == QR_KIND_C2_BASE64:
        validate_c2_base64(payload)
    elif kind == QR_KIND_C1_BASE64:
        _validate_c1_wire(c1.decode_base64(payload))
    else:
        _validate_c1_wire(c1.decode_base4096(payload))


def export_qr(
    kind: str,
    payload: str,
    *,
    box_size: int = 8,
    border: int = 4,
):
    """Render a scan-friendly QR, preferring stronger ECC through version 20."""
    _validate_payload(kind, payload)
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
