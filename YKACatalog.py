"""Game fashion and suite catalog parser."""

from __future__ import annotations

import hashlib
import re
import struct
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator


PACKAGE_MAGIC = bytes.fromhex("ef23ca4d")
PACKAGE_HEADER_BYTES = 300
SEA_PACKAGE_HEADER_BYTES = 16
FASHION_SCHEMA_INDEX = 3637
FASHION_SUITE_SCHEMA_INDEX = 990
FASHION_VERSION = 9
FASHION_SUITE_VERSION = 2
SEA_EXPECTED_FASHION_TABLE = (9, 9701)
SEA_EXPECTED_FASHION_SUITE_TABLE = (2, 969)

FASHION_TYPE_NAMES = {
    1: "发型",
    2: "连衣裙",
    3: "外套",
    4: "上衣",
    5: "下装",
    6: "袜子",
    7: "鞋子",
    8: "帽子",
    9: "发饰",
    10: "面饰",
    11: "耳饰",
    12: "颈饰",
    14: "腕饰",
    15: "手套",
    16: "戒指",
    17: "手持物",
    18: "翅膀",
    19: "尾巴",
    20: "背饰",
    21: "纹身",
    22: "眼影",
    23: "眼线",
    24: "脚链",
    25: "斜跨",
    26: "悬浮",
    27: "眉妆",
    28: "底妆",
    29: "睫毛",
    30: "美瞳",
    31: "唇妆",
    32: "纹面",
    33: "指甲",
    34: "腮红",
    35: "座驾",
}


class CatalogDecodeError(ValueError):
    pass


@dataclass(frozen=True)
class FashionCatalog:
    entries: dict[int, dict[str, Any]]
    metadata: dict[str, Any]
    suites: dict[int, dict[str, Any]] = field(default_factory=dict)


def _read_uint(data: bytes, offset: int) -> tuple[int, int]:
    if offset >= len(data):
        raise EOFError("missing BCFG compact uint")
    first = data[offset]
    if first < 0x80:
        return first, offset + 1
    if first < 0xC0:
        end = offset + 2
        if end > len(data):
            raise EOFError("truncated two-byte BCFG compact uint")
        return ((first & 0x3F) << 8) | data[offset + 1], end
    if first < 0xE0:
        end = offset + 3
        if end > len(data):
            raise EOFError("truncated three-byte BCFG compact uint")
        return (
            ((first & 0x1F) << 16)
            | (data[offset + 1] << 8)
            | data[offset + 2],
            end,
        )
    if first < 0xF0:
        end = offset + 4
        if end > len(data):
            raise EOFError("truncated four-byte BCFG compact uint")
        return (
            ((first & 0x0F) << 24)
            | int.from_bytes(data[offset + 1 : end], "big"),
            end,
        )
    if first == 0xF0:
        end = offset + 5
        if end > len(data):
            raise EOFError("truncated five-byte BCFG compact uint")
        return int.from_bytes(data[offset + 1 : end], "big"), end
    raise CatalogDecodeError(f"invalid BCFG compact uint prefix 0x{first:02x}")


def _read_octets(data: bytes, offset: int) -> tuple[bytes, int]:
    length, offset = _read_uint(data, offset)
    end = offset + length
    if end > len(data):
        raise EOFError("truncated BCFG octets")
    return data[offset:end], end


def _read_text(data: bytes, offset: int) -> tuple[str, int]:
    value, offset = _read_octets(data, offset)
    return value.decode("utf-8"), offset


def _inflate_at(raw: bytes, offset: int) -> tuple[bytes, int]:
    decoder = zlib.decompressobj()
    try:
        output = decoder.decompress(raw[offset:]) + decoder.flush()
    except zlib.error as error:
        raise CatalogDecodeError(f"invalid zlib stream at {offset}: {error}") from error
    if not decoder.eof:
        raise CatalogDecodeError(f"truncated zlib stream at {offset}")
    used = len(raw) - offset - len(decoder.unused_data)
    return output, offset + used


def _parse_table(
    blob: bytes,
    *,
    index_offset: int,
    expected: tuple[int, int],
    table_name: bytes,
) -> tuple[bytes, list[tuple[int, int]]]:
    if len(blob) < 20 or blob[:2] != b"cx":
        raise CatalogDecodeError("BCFG table has no cx header")
    version, count, data_length, schema_length = struct.unpack_from(
        ">HIIH", blob, 2
    )
    if (version, count) != expected:
        raise CatalogDecodeError(
            f"unexpected BCFG version/count: {(version, count)} != {expected}"
        )
    data_end = 20 + data_length
    schema_end = data_end + schema_length
    if schema_end > len(blob):
        raise CatalogDecodeError("truncated BCFG data or schema")
    row_data = blob[20:data_end]
    schema = blob[data_end:schema_end]
    if table_name not in schema[:128]:
        raise CatalogDecodeError(f"unexpected BCFG schema for {table_name!r}")
    offset = index_offset
    index: list[tuple[int, int]] = []
    try:
        for _ in range(count + 1):
            key, offset = _read_uint(schema, offset)
            row_offset, offset = _read_uint(schema, offset)
            index.append((key, row_offset))
    except EOFError as error:
        raise CatalogDecodeError("truncated BCFG row index") from error
    if index[-1] != (data_length, data_length):
        raise CatalogDecodeError("invalid BCFG row-index sentinel")
    if index[0][1] != 0:
        raise CatalogDecodeError("BCFG first row does not start at offset zero")
    if any(
        index[i][0] >= index[i + 1][0] for i in range(len(index) - 2)
    ):
        raise CatalogDecodeError("BCFG row keys are not strictly increasing")
    if any(index[i][1] >= index[i + 1][1] for i in range(len(index) - 1)):
        raise CatalogDecodeError("BCFG row offsets are not strictly increasing")
    return row_data, index


def _rows(
    data: bytes, index: list[tuple[int, int]]
) -> Iterator[tuple[int, bytes]]:
    for position, (key, start) in enumerate(index[:-1]):
        yield key, data[start : index[position + 1][1]]


def _parse_fashion(fashion_index: int, row: bytes) -> dict[str, Any]:
    # Only the validated v9 layout is consumed up to color_plates.
    offset = 0
    numbers: list[int] = []
    try:
        for _ in range(20):
            value, offset = _read_uint(row, offset)
            numbers.append(value)
        name, offset = _read_text(row, offset)
        quality, offset = _read_uint(row, offset)
        debug_name, offset = _read_text(row, offset)
        _, offset = _read_uint(row, offset)  # drop_id
        for _ in range(3):  # drop_desc, show_anim, show_emotion
            _, offset = _read_octets(row, offset)
        _, offset = _read_uint(row, offset)  # stand_pose_type
        for _ in range(2):  # hand_pose, params
            _, offset = _read_octets(row, offset)
        _, offset = _read_uint(row, offset)  # test_lv
        for _ in range(3):  # show_dialogue1..3
            _, offset = _read_octets(row, offset)
        _, offset = _read_uint(row, offset)  # newgot_tip
        _, offset = _read_octets(row, offset)  # details
        _, offset = _read_uint(row, offset)  # decompose_reward_id
        _, offset = _read_uint(row, offset)  # gmt_funccode
        dye_num, offset = _read_uint(row, offset)
        _, offset = _read_uint(row, offset)  # old_dye_num
        _, offset = _read_uint(row, offset)  # special_color_plate_id
        _, offset = _read_uint(row, offset)  # use_special_color_plate_allcolor
        packed_color_plates, offset = _read_octets(row, offset)
        color_plate_count, plate_offset = _read_uint(packed_color_plates, 0)
        for _ in range(color_plate_count):
            _, plate_offset = _read_octets(packed_color_plates, plate_offset)
        if plate_offset != len(packed_color_plates):
            raise CatalogDecodeError("color_plates vector contains trailing bytes")
    except (EOFError, UnicodeDecodeError, CatalogDecodeError) as error:
        raise CatalogDecodeError(
            f"unable to parse fashion row {fashion_index}: {error}"
        ) from error
    fashion_type = numbers[0]
    return {
        "fashion_index": fashion_index,
        "name": name,
        "fashion_type": fashion_type,
        "part": FASHION_TYPE_NAMES.get(fashion_type, f"未知({fashion_type})"),
        "quality": quality,
        "debug_name": debug_name,
        "decompose_group_id": numbers[5],
        "fashion_evolution_item_id": numbers[3],
        "evolution_item_num": numbers[4],
        "dye_num": dye_num,
        "color_plate_count": color_plate_count,
        "is_home_fashion": bool(numbers[16]),
        "occasion_type_mask": numbers[18],
        "sort_index": numbers[19],
        "suites": [],
    }


def _parse_suite(suite_id: int, row: bytes) -> dict[str, Any]:
    offset = 0
    try:
        name, offset = _read_text(row, offset)
        suite_type, offset = _read_uint(row, offset)
        icon_id, offset = _read_uint(row, offset)
        for _ in range(6):
            _, offset = _read_octets(row, offset)
        for _ in range(3):
            _, offset = _read_uint(row, offset)
        quality, offset = _read_uint(row, offset)
        packed_items, offset = _read_octets(row, offset)
        item_offset = 0
        item_count, item_offset = _read_uint(packed_items, item_offset)
        items: list[tuple[int, int]] = []
        for _ in range(item_count):
            raw_item, item_offset = _read_octets(packed_items, item_offset)
            item_type, element_offset = _read_uint(raw_item, 0)
            item_id, element_offset = _read_uint(raw_item, element_offset)
            if element_offset != len(raw_item):
                raise CatalogDecodeError("suite item contains trailing bytes")
            items.append((item_type, item_id))
        if item_offset != len(packed_items):
            raise CatalogDecodeError("suite item vector contains trailing bytes")
        main_fashion_id, offset = _read_uint(row, offset)
    except (EOFError, UnicodeDecodeError) as error:
        raise CatalogDecodeError(
            f"unable to parse suite row {suite_id}: {error}"
        ) from error
    return {
        "suite_id": suite_id,
        "suite_name": name,
        "suite_type": suite_type,
        "quality": quality,
        "icon_id": icon_id,
        "main_fashion_id": main_fashion_id,
        "items": items,
    }


def _inflate_current_catalog_tables(raw: bytes) -> tuple[bytes, bytes, int]:
    """CN ships Fashion first or immediately after one auxiliary table."""
    fashion_blob, offset = _inflate_at(raw, PACKAGE_HEADER_BYTES)
    if b"FASHION_ESSENCE" not in _table_identity(fashion_blob)[2][:128]:
        fashion_blob, offset = _inflate_at(raw, offset)
    suite_blob, package_end = _inflate_at(raw, offset)
    return fashion_blob, suite_blob, package_end


def _table_identity(blob: bytes) -> tuple[int, int, bytes]:
    if len(blob) < 20 or blob[:2] != b"cx":
        raise CatalogDecodeError("BCFG table has no cx header")
    version, count, data_length, schema_length = struct.unpack_from(
        ">HIIH", blob, 2
    )
    schema_end = 20 + data_length + schema_length
    if schema_end > len(blob):
        raise CatalogDecodeError("truncated BCFG data or schema")
    return version, count, blob[20 + data_length : schema_end]


def _english_fashion_score(blob: bytes) -> int:
    """Prefer the English SEA table when the package contains three locales."""
    data, index = _parse_table(
        blob,
        index_offset=FASHION_SCHEMA_INDEX,
        expected=SEA_EXPECTED_FASHION_TABLE,
        table_name=b"FASHION_ESSENCE",
    )
    score = 0
    sampled = 0
    for fashion_id, row in _rows(data, index):
        name = _parse_fashion(fashion_id, row)["name"]
        if not name:
            continue
        sampled += 1
        score += sum(character.isascii() and character.isalpha() for character in name)
        score -= sum(not character.isascii() and character.isalpha() for character in name)
        if sampled == 32:
            break
    return score


def _inflate_sea_catalog_tables(raw: bytes) -> tuple[bytes, bytes, int]:
    """Discover the localized SEA Fashion/FashionSuite BCFG stream pair."""
    offset = SEA_PACKAGE_HEADER_BYTES
    fashion_candidates: list[tuple[int, bytes]] = []
    suite_candidates: list[tuple[int, bytes, int]] = []

    while offset < len(raw) and len(suite_candidates) < 3:
        try:
            blob, next_offset = _inflate_at(raw, offset)
        except CatalogDecodeError as error:
            raise CatalogDecodeError(
                f"unable to locate SEA catalog tables before offset {offset}: {error}"
            ) from error
        if len(blob) < 20 or blob[:2] != b"cx":
            offset = next_offset
            continue
        version, count, schema = _table_identity(blob)
        if (version, count) == SEA_EXPECTED_FASHION_TABLE and b"FASHION_ESSENCE" in schema:
            fashion_candidates.append((offset, blob))
        elif (
            (version, count) == SEA_EXPECTED_FASHION_SUITE_TABLE
            and b"FASHION_SUITE_ESSENCE" in schema
        ):
            suite_candidates.append((offset, blob, next_offset))
        offset = next_offset

    pairs: list[tuple[bytes, bytes, int]] = []
    for position, (fashion_offset, fashion_blob) in enumerate(fashion_candidates):
        next_fashion_offset = (
            fashion_candidates[position + 1][0]
            if position + 1 < len(fashion_candidates)
            else len(raw)
        )
        matching_suite = next(
            (
                (suite_blob, suite_end)
                for suite_offset, suite_blob, suite_end in suite_candidates
                if fashion_offset < suite_offset < next_fashion_offset
            ),
            None,
        )
        if matching_suite is not None:
            pairs.append((fashion_blob, matching_suite[0], matching_suite[1]))
    if not pairs:
        raise CatalogDecodeError("SEA package contains no validated fashion table pair")
    return max(pairs, key=lambda pair: _english_fashion_score(pair[0]))


def load_fashion_catalog(path: Path) -> FashionCatalog:
    try:
        raw = path.read_bytes()
    except OSError as error:
        raise CatalogDecodeError(f"unable to read {path}: {error}") from error
    if len(raw) < SEA_PACKAGE_HEADER_BYTES or raw[:4] != PACKAGE_MAGIC:
        raise CatalogDecodeError("data.png has an unexpected package header")
    if int.from_bytes(raw[4:12], "little") != len(raw):
        raise CatalogDecodeError("data.png declared length does not match file size")

    layout = "cn-current"
    try:
        fashion_blob, suite_blob, suite_end = _inflate_current_catalog_tables(raw)
    except CatalogDecodeError as legacy_error:
        try:
            fashion_blob, suite_blob, suite_end = _inflate_sea_catalog_tables(raw)
        except CatalogDecodeError as sea_error:
            raise CatalogDecodeError(
                f"catalog did not match CN or SEA layout; CN: {legacy_error}; SEA: {sea_error}"
            ) from sea_error
        layout = "sea-en-discovered"
        expected_fashion = SEA_EXPECTED_FASHION_TABLE
        expected_suite = SEA_EXPECTED_FASHION_SUITE_TABLE
    else:
        # Counts vary with content. A row layout change still requires a parser update.
        expected_fashion = (FASHION_VERSION, _table_identity(fashion_blob)[1])
        expected_suite = (FASHION_SUITE_VERSION, _table_identity(suite_blob)[1])
        if not expected_fashion[1] or not expected_suite[1]:
            raise CatalogDecodeError("empty Fashion or FashionSuite table")
    fashion_data, fashion_index = _parse_table(
        fashion_blob,
        index_offset=FASHION_SCHEMA_INDEX,
        expected=expected_fashion,
        table_name=b"FASHION_ESSENCE",
    )
    suite_data, suite_index = _parse_table(
        suite_blob,
        index_offset=FASHION_SUITE_SCHEMA_INDEX,
        expected=expected_suite,
        table_name=b"FASHION_SUITE_ESSENCE",
    )
    entries = {
        fashion_id: _parse_fashion(fashion_id, row)
        for fashion_id, row in _rows(fashion_data, fashion_index)
    }
    suites: dict[int, dict[str, Any]] = {}
    relation_count = 0
    suite_item_count = 0
    for suite_id, row in _rows(suite_data, suite_index):
        suite = _parse_suite(suite_id, row)
        decoded_items: list[dict[str, int]] = []
        for item_type, encoded_item_id in suite["items"]:
            suite_item_count += 1
            # FashionSuite stores FashionItem identifiers as 2 * fashion_index.
            # The installed table currently contains only type-1, even IDs.
            fashion_id = (
                encoded_item_id // 2
                if item_type == 1 and encoded_item_id % 2 == 0
                else None
            )
            if fashion_id is None:
                continue
            entry = entries.get(fashion_id)
            if entry is None:
                continue
            decoded_items.append(
                {
                    "item_type": item_type,
                    "fashion_index": fashion_id,
                    "encoded_item_id": encoded_item_id,
                }
            )
            entry["suites"].append(
                {
                    "suite_id": suite_id,
                    "suite_name": suite["suite_name"],
                    "item_type": item_type,
                }
            )
            relation_count += 1
        encoded_main_fashion_id = suite["main_fashion_id"]
        main_fashion_id = (
            encoded_main_fashion_id // 2
            if encoded_main_fashion_id % 2 == 0
            and encoded_main_fashion_id // 2 in entries
            else None
        )
        suites[suite_id] = {
            "suite_id": suite_id,
            "suite_name": suite["suite_name"],
            "suite_type": suite["suite_type"],
            "quality": suite["quality"],
            "icon_id": suite["icon_id"],
            "main_fashion_id": main_fashion_id,
            "encoded_main_fashion_id": encoded_main_fashion_id,
            "items": decoded_items,
        }

    return FashionCatalog(
        entries=entries,
        suites=suites,
        metadata={
            "path": str(path.resolve()),
            "sha256": hashlib.sha256(raw).hexdigest().upper(),
            "fashion_table_sha256": hashlib.sha256(fashion_blob).hexdigest().upper(),
            "suite_table_sha256": hashlib.sha256(suite_blob).hexdigest().upper(),
            "package_bytes": len(raw),
            "package_layout": layout,
            "fashion_table_version": expected_fashion[0],
            "fashion_catalog_count": len(entries),
            "suite_table_version": expected_suite[0],
            "suite_catalog_count": expected_suite[1],
            "suite_item_count": suite_item_count,
            "suite_relation_count": relation_count,
            "unmatched_suite_item_count": suite_item_count - relation_count,
            "parsed_package_end": suite_end,
        },
    )
