"""Create verified desktop transports and reopen historical codes without re-encoding them."""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path

import YKACompactCodec as c1
from YKAC1Dictionary import load_dictionary
from YKAC2 import QR_KIND_C2_BASE64, build_c2
from YKAConfigManager import ConfigSnapshot
from YKAWechatImport import validate_import_code
from yka_c2.yka_c2 import decode_with_width, wire_header

LEGACY = Path(__file__).resolve().parent / "DatAnDict" / "legacy"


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

    def qr_payload(self, kind: str) -> str:
        value = {
            QR_KIND_C2_BASE64: self.c2_base64,
            c1.QR_KIND_COMPRESSED_JSON: self.compressed_json,
            c1.QR_KIND_C1_BASE64: self.c1_base64,
            c1.QR_KIND_C1_BASE4096: self.c1_base4096,
        }.get(kind)
        if not value:
            raise ValueError("本次结果没有此格式")
        return value

    def qr_kinds(self) -> tuple[str, ...]:
        kinds = []
        if self.c2_base64:
            kinds.append(QR_KIND_C2_BASE64)
        if self.c1_base64:
            kinds.extend((c1.QR_KIND_C1_BASE64, c1.QR_KIND_C1_BASE4096))
        kinds.append(c1.QR_KIND_COMPRESSED_JSON)
        return tuple(kinds)


def _checked_j1(raw: str) -> str:
    validate_import_code(raw)
    if raw == "[]":
        raise ValueError("导入码为空")
    compressed = c1.encode_j1(raw)
    if c1.decode_j1(compressed) != raw:
        raise c1.ArtifactError("J1 往返校验失败")
    return compressed


def _legacy(raw: str | None, width: int, compressed: str | None, wire: bytes | None = None) -> ImportArtifacts:
    dictionary = load_dictionary(LEGACY / "YKAC1Dictionary.json", LEGACY / "YKAConfigTrust.json")
    if wire is None:
        wire = c1.encode(raw, dictionary.catalogs[dictionary.active_catalog_id], target_width=width)
    decoded = c1.decode_with_dictionary(wire, dictionary)
    if raw is None:
        raw, compressed = decoded, _checked_j1(decoded)
    elif decoded != raw:
        raise c1.ArtifactError("C1 往返校验失败")
    return ImportArtifacts(raw, compressed, width, c1_base64=c1.encode_base64(wire),
                           c1_base4096=c1.encode_base4096(wire),
                           catalog_id=dictionary.catalog_for_wire(wire)["catalog_id"],
                           codec_id=c1.wire_codec_id(wire), dictionary_id=dictionary.dictionary_id,
                           dictionary_version=dictionary.dictionary_version)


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
                from YKAC2 import project_rows
                catalog = snapshot.dictionary.catalogs[retained.catalog_id]
                expected = c1.canonical_json(project_rows(json.loads(raw), catalog, target_width=width))
            else:
                expected = raw
            if retained.target_width != width or retained.raw_json != expected:
                raise ValueError("历史导入码与保存的原始 JSON 不一致")
            from dataclasses import replace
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
        return _legacy(None, width, None, wire)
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
