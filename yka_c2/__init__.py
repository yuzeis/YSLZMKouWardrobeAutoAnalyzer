"""Desktop C2 projection and Base64 transport over a verified dictionary."""

from __future__ import annotations

import base64
from copy import deepcopy
import json
from typing import Any

from . import yka_c2 as codec
from .yka_c2_codec import MAX_WIDTH, MAX_WIRE_BYTES, MIN_WIDTH, _catalog, _parse_rows
from .yka_c2_dictionary import C2Dictionary, load_dictionary_bytes


MAX_JSON_BYTES = 16 * 1024 * 1024
MAX_BASE64_CHARACTERS = 4 * ((MAX_WIRE_BYTES + 2) // 3)


def validate_pool_subset(pool_catalog: dict[str, Any], compact_catalog: dict[str, Any]) -> None:
    """Check the ordered source-pool projection and its explicit exclusions."""
    if not isinstance(pool_catalog, dict) or not isinstance(compact_catalog, dict):
        raise ValueError("C2 source and compact catalogs must be objects")
    pools = pool_catalog.get("pools")
    ordinary = compact_catalog.get("ordinary")
    backgrounds = compact_catalog.get("background")
    if not all(isinstance(rows, list) for rows in (pools, ordinary, backgrounds)):
        raise ValueError("source pools and C2 categories must be arrays")

    expected = []
    seen: set[str] = set()
    for pool in pools:
        key = _pool_key(pool)
        if key in seen:
            raise ValueError(f"duplicate source-pool key: {key!r}")
        seen.add(key)
        if "c2_excluded_reason" in pool:
            reason = pool["c2_excluded_reason"]
            if not isinstance(reason, str) or not reason.strip():
                raise ValueError(f"c2_excluded_reason must be a non-empty string: {key}")
            continue
        background = (str(pool.get("pool_type", "")).lower() == "background"
                      or str(pool.get("att_type", "")).lower() == "attbg")
        expected.append((key, background))

    actual = [(_pool_key(pool), False) for pool in ordinary]
    actual.extend((_pool_key(pool), True) for pool in backgrounds)
    if actual != expected:
        raise ValueError("C2 keys and categories are not an ordered source-pool subset")


def _pool_key(pool: Any) -> str:
    key = pool.get("key") if isinstance(pool, dict) else None
    if not isinstance(key, str) or not key:
        raise ValueError(f"invalid pool key: {key!r}")
    return key


def project_rows(
    source: list[Any], catalog: dict[str, Any], *, target_width: int | None = None
) -> list[list[Any]]:
    """Keep every in-domain ordinary row and either all backgrounds or none."""
    view = _catalog(catalog)
    width = view.default_width if target_width is None else target_width
    if type(width) is not int or not MIN_WIDTH <= width <= MAX_WIDTH:
        raise ValueError("C2 target width is invalid")
    if not isinstance(source, list):
        raise ValueError("import JSON root must be an array")

    ordinary = [pool["key"] for pool in view.ordinary]
    backgrounds = [pool["key"] for pool in view.background]
    domain = set(ordinary).union(backgrounds)
    rows = {}
    for row in source:
        if not isinstance(row, list) or len(row) < 2 or not isinstance(row[0], str):
            raise ValueError("import JSON contains an invalid row")
        key = row[0]
        if key in domain:
            if key in rows:
                raise ValueError(f"import JSON contains a duplicate in-domain pool: {key}")
            rows[key] = row

    for key in ordinary:
        if key not in rows:
            raise ValueError(f"import JSON is missing an in-domain pool: {key}")
    projected = [rows[key] for key in ordinary]
    present_backgrounds = [rows[key] for key in backgrounds if key in rows]
    if present_backgrounds and len(present_backgrounds) != len(backgrounds):
        raise ValueError("import JSON contains only part of the in-domain backgrounds")
    projected.extend(present_backgrounds)
    _parse_rows(projected, view, width)
    if any(type(row[1]) is not int for row in present_backgrounds):
        raise ValueError("background value must be an integer")
    return deepcopy(projected)


def _reject_json_constant(token: str) -> None:
    raise ValueError(f"import JSON contains an invalid number: {token}")


def build_c2(
    raw_json: str, dictionary: C2Dictionary, catalog_id: int, target_width: int = 261
) -> str:
    """Encode the configured catalog with the dictionary's declared export version."""
    if type(catalog_id) is not int or catalog_id not in dictionary.catalogs:
        raise ValueError(f"C2 catalog {catalog_id!r} is not in the dictionary")
    if type(target_width) is not int or not MIN_WIDTH <= target_width <= MAX_WIDTH:
        raise ValueError("C2 target width is invalid")
    if not isinstance(raw_json, str) or len(raw_json.encode("utf-8")) > MAX_JSON_BYTES:
        raise ValueError("import JSON text is missing or exceeds the size limit")
    try:
        source = json.loads(raw_json, parse_constant=_reject_json_constant)
    except (ValueError, RecursionError) as error:
        raise ValueError("import JSON is invalid") from error

    catalog = dictionary.catalogs[catalog_id]
    rows = project_rows(source, catalog, target_width=target_width)
    wire = codec.encode(
        rows, catalog, format_version=dictionary.export_format_version, target_width=target_width
    )
    text = base64.b64encode(wire).decode("ascii")
    canonical = json.dumps(rows, ensure_ascii=False, separators=(",", ":"))
    if decode_c2(text, dictionary) != canonical:
        raise ValueError("C2 round trip differs from the projected rows")
    return text


def _decode_base64(text: str) -> bytes:
    if not isinstance(text, str) or not text or len(text) > MAX_BASE64_CHARACTERS:
        raise ValueError("C2 Base64 length is invalid")
    try:
        wire = base64.b64decode(text, validate=True)
    except ValueError as error:
        raise ValueError("C2 Base64 is invalid") from error
    if len(wire) > MAX_WIRE_BYTES or base64.b64encode(wire).decode("ascii") != text:
        raise ValueError("C2 Base64 is not canonical")
    return wire


def decode_c2_details(text: str, dictionary: C2Dictionary) -> tuple[str, int, int, int]:
    """Return the decoded rows, target width, wire version and catalog ID."""
    wire = _decode_base64(text)
    version, catalog_id = codec.wire_header(wire)
    raw, width = codec.decode_with_width(wire, dictionary.catalog_for_wire(wire))
    return raw, width, version, catalog_id


def decode_c2(text: str, dictionary: C2Dictionary) -> str:
    """Decode canonical C2 Base64 using the catalog identified by the wire."""
    return decode_c2_details(text, dictionary)[0]


def validate_c2_base64(text: str) -> None:
    """Validate the C2 envelope for QR rendering without needing a dictionary."""
    codec.validate_wire(_decode_base64(text))


__all__ = [
    "C2Dictionary",
    "build_c2",
    "decode_c2",
    "decode_c2_details",
    "load_dictionary_bytes",
    "project_rows",
    "validate_c2_base64",
    "validate_pool_subset",
]
