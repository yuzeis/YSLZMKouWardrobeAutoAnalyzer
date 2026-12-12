import hashlib
import json
import re
import struct
import zlib
from pathlib import Path

import pytest

import YKACatalog as catalog_module
from YKACatalog import CatalogDecodeError, build, coordinate, load_fashion_catalog
from YKAWechatImport import _mark_coordinates


ROOT = Path(__file__).resolve().parents[1]
LEGACY = ROOT / "DatAnDict" / "legacy"


def test_catalog_shape_and_content_hash():
    c = json.loads(
        (LEGACY / "YKACompactCatalog.json").read_text(encoding="utf-8")
    )
    assert c["catalog_id"] == "00000103"
    assert len(c["ordinary"]) == 203
    assert len(c["background"]) == 126
    assert all(isinstance(v, int) for p in c["ordinary"] for pair in p["center_integer_pairs"] for v in pair)
    body = dict(c)
    body["content_sha256"] = ""
    digest = hashlib.sha256(json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()
    assert digest == c["content_sha256"]


def test_rebuild_is_deterministic_and_verified_slots_only():
    c = build()
    assert c == build()
    for p in c["ordinary"]:
        assert p["n"] == len(p["slots"])
        assert p["n"] == len(p["center_integer_pairs"]) or p["n"] == 0


def test_coordinate_vectors_and_width_261_reference():
    c = build()
    source = json.loads(
        (LEGACY / "YKAPoolCatalog.json").read_text(encoding="utf-8")
    )
    by_key = {p["key"]: p for p in source["pools"]}
    for width in (120, 261, 1200):
        flat = []
        for p in c["ordinary"]:
            original = by_key[p["key"]]
            marks = [{"slot_index": i} for i in range(p["n"])]
            expected = _mark_coordinates(original, marks, width)
            local = []
            for center in p["center_integer_pairs"][: p["n"]]:
                point = coordinate(center, p["source"], width)
                local.extend(point)
                flat.extend(point)
            got_points = [tuple(local[i : i + 2]) for i in range(0, len(local), 2)]
            assert got_points == list(expected)
        got = hashlib.sha256(json.dumps(flat, separators=(",", ":")).encode()).hexdigest()
        assert got == c["coordinate_sha256"][str(width)]


def test_catalog_id_status_and_registry_hash():
    c = build()
    assert re.fullmatch(r"\d{8}", c["catalog_id"])
    assert c["status_schema"] == {"count": 11, "values": list(range(11))}
    registry = json.loads(
        (LEGACY / "YKACompactRegistry.json").read_text(encoding="utf-8")
    )
    assert registry["catalogs"]["00000101"] == (
        "9349b22af4d51136df82b3a5407f21edddd7d2c40a45e7a9576459d633884ba5"
    )
    assert registry["catalogs"][c["catalog_id"]] == c["content_sha256"]


def test_registry_rejects_duplicate_id_with_different_content(tmp_path, monkeypatch):
    import YKACatalog as builder

    out = tmp_path / "catalog.json"
    registry = tmp_path / "registry.json"
    registry.write_text(json.dumps({"schema_version": 1, "catalogs": {"00000103": "different"}}), encoding="utf-8")
    monkeypatch.setattr(builder, "OUT", out)
    monkeypatch.setattr(builder, "REGISTRY", registry)
    try:
        builder.main()
    except RuntimeError as exc:
        assert "different content" in str(exc)
    else:
        raise AssertionError("duplicate catalog id was accepted")


def test_fashion_catalog_rejects_an_invalid_package_header(tmp_path):
    package = tmp_path / "data.png"
    package.write_bytes(b"not-a-fashion-catalog")
    with pytest.raises(CatalogDecodeError, match="package header"):
        load_fashion_catalog(package)


def test_current_catalog_layout_skips_the_leading_compressed_table(
    tmp_path, monkeypatch
):
    package = tmp_path / "data.png"
    raw = bytearray(catalog_module.PACKAGE_HEADER_BYTES)
    raw[:4] = catalog_module.PACKAGE_MAGIC
    raw[4:12] = len(raw).to_bytes(8, "little")
    package.write_bytes(raw)

    def header(version, count, name):
        return b"cx" + struct.pack(">HIIH", version, count, 0, len(name)) + bytes(6) + name

    offsets: list[int] = []
    fashion = header(9, 9530, b"FASHION_ESSENCE")
    suite = header(2, 943, b"FASHION_SUITE_ESSENCE")
    streams = iter(
        [
            (header(1, 1, b"leading"), 310),
            (fashion, 320),
            (suite, 330),
        ]
    )

    def fake_inflate(_raw: bytes, offset: int):
        offsets.append(offset)
        return next(streams)

    parsed_tables: list[tuple[bytes, tuple[int, int]]] = []

    def fake_parse_table(blob, *, index_offset, expected, table_name):
        parsed_tables.append((blob, expected))
        if blob == fashion:
            return b"fashion", [(101, 0), (7, 7)]
        return b"suite", [(201, 0), (5, 5)]

    monkeypatch.setattr(catalog_module, "_inflate_at", fake_inflate)
    monkeypatch.setattr(catalog_module, "_parse_table", fake_parse_table)
    monkeypatch.setattr(
        catalog_module,
        "_parse_fashion",
        lambda fashion_id, _row: {"fashion_index": fashion_id, "suites": []},
    )
    monkeypatch.setattr(
        catalog_module,
        "_parse_suite",
        lambda suite_id, _row: {
            "suite_id": suite_id,
            "suite_name": "suite",
            "suite_type": 1,
            "quality": 1,
            "icon_id": 1,
            "main_fashion_id": 0,
            "items": [],
        },
    )

    result = load_fashion_catalog(package)

    assert offsets == [catalog_module.PACKAGE_HEADER_BYTES, 310, 320]
    assert parsed_tables == [
        (fashion, (9, 9530)),
        (suite, (2, 943)),
    ]
    assert result.metadata["parsed_package_end"] == 330
    assert result.entries == {101: {"fashion_index": 101, "suites": []}}


def _cn_table(name: bytes, version: int, index_offset: int, row: bytes) -> bytes:
    schema = (b"\x00\x00" + name).ljust(index_offset, b"\x00")
    schema += bytes([1, 0, len(row), len(row)])
    return b"cx" + struct.pack(">HIIH", version, 1, len(row), len(schema)) + bytes(6) + row + schema


def _cn_package(tmp_path, *, version=9, leading=False):
    # One fashion linked to one suite, with a single empty color vector.
    fashion = _cn_table(b"FASHION_ESSENCE", version, 3637,
                        bytes(20) + b"\x01A\x03" + bytes(20) + b"\x01\x00")
    suite = _cn_table(b"FASHION_SUITE_ESSENCE", 2, 990,
                      b"\x01S" + bytes(12) + b"\x04\x01\x02\x01\x02\x02")
    raw = bytearray(300)
    raw[:4] = catalog_module.PACKAGE_MAGIC
    if leading:
        raw.extend(zlib.compress(_cn_table(b"OTHER", 1, 12, b"x")))
    raw.extend(zlib.compress(fashion))
    raw.extend(zlib.compress(suite))
    raw[4:12] = len(raw).to_bytes(8, "little")
    path = tmp_path / "data.png"
    path.write_bytes(raw)
    return path, hashlib.sha256(fashion).hexdigest().upper()


@pytest.mark.parametrize("leading", [False, True])
def test_dynamic_cn_catalog_binds_actual_fashion_table_and_preserves_package(tmp_path, leading):
    from YKAReport import _bind_catalog_metadata

    path, digest = _cn_package(tmp_path, leading=leading)
    parsed = load_fashion_catalog(path)
    assert parsed.entries[1]["name"] == "A"
    assert parsed.suites[1]["main_fashion_id"] == 1
    assert parsed.metadata["suite_relation_count"] == 1
    whole = hashlib.sha256(path.read_bytes()).hexdigest().upper()
    assert whole != digest
    binding = _bind_catalog_metadata(parsed.metadata, {"sha256": digest, "fashion_catalog_count": 1})
    assert binding["sha256_scope"] == "fashion_table"
    assert binding["sha256"] == digest and binding["package_sha256"] == whole
    assert "mismatched_fields" not in binding
    old = _bind_catalog_metadata(parsed.metadata, {"sha256": whole, "fashion_catalog_count": 1})
    assert old["sha256_scope"] == "package" and old["sha256"] == whole
    assert "mismatched_fields" not in old


def test_unknown_fashion_version_is_never_accepted_by_matching_count(tmp_path):
    path, _ = _cn_package(tmp_path, version=10)
    with pytest.raises(CatalogDecodeError, match="unexpected BCFG version/count"):
        load_fashion_catalog(path)


@pytest.mark.parametrize("field", ["sha256", "fashion_catalog_count", "suite_catalog_count",
                                   "suite_relation_count"])
def test_observed_mismatch_is_not_a_missing_catalog(tmp_path, monkeypatch, field):
    import YKAReport
    from YKACompatibilityMode import report_blockers

    package, digest = _cn_package(tmp_path)
    monkeypatch.setattr(YKAReport, "_locate_catalog_paths", lambda _: [package])
    signed = dict(sha256=digest, fashion_catalog_count=1, suite_catalog_count=1, suite_relation_count=1)
    signed[field] = "D" * 64 if field == "sha256" else 2
    wardrobe, errors = {}, []
    YKAReport._enrich_wardrobe_catalog(wardrobe, [], errors, game_catalog=signed)
    assert wardrobe["catalog"]["status"] == "incompatible"
    assert wardrobe["catalog"]["mismatched_fields"] == [field] and errors
    assert "catalog_metadata_unavailable_or_incompatible" in report_blockers(
        {"data_coverage": {"wardrobe_presence": wardrobe}})


def test_sea_catalog_layout_is_selected_after_legacy_probe_fails(
    tmp_path, monkeypatch
):
    package = tmp_path / "data.png"
    raw = bytearray(catalog_module.SEA_PACKAGE_HEADER_BYTES)
    raw[:4] = catalog_module.PACKAGE_MAGIC
    raw[4:12] = len(raw).to_bytes(8, "little")
    package.write_bytes(raw)

    def reject_legacy(_raw):
        raise CatalogDecodeError("legacy layout mismatch")

    monkeypatch.setattr(catalog_module, "_inflate_current_catalog_tables", reject_legacy)
    monkeypatch.setattr(
        catalog_module,
        "_inflate_sea_catalog_tables",
        lambda _raw: (b"fashion", b"suite", 123),
    )
    parsed_tables = []

    def fake_parse_table(blob, *, index_offset, expected, table_name):
        parsed_tables.append((blob, expected))
        return (b"rows", [(101 if blob == b"fashion" else 201, 0), (1, 1)])

    monkeypatch.setattr(catalog_module, "_parse_table", fake_parse_table)
    monkeypatch.setattr(
        catalog_module,
        "_parse_fashion",
        lambda fashion_id, _row: {"fashion_index": fashion_id, "suites": []},
    )
    monkeypatch.setattr(
        catalog_module,
        "_parse_suite",
        lambda suite_id, _row: {
            "suite_id": suite_id,
            "suite_name": "suite",
            "suite_type": 1,
            "quality": 1,
            "icon_id": 1,
            "main_fashion_id": 0,
            "items": [],
        },
    )

    result = load_fashion_catalog(package)

    assert parsed_tables == [
        (b"fashion", catalog_module.SEA_EXPECTED_FASHION_TABLE),
        (b"suite", catalog_module.SEA_EXPECTED_FASHION_SUITE_TABLE),
    ]
    assert result.metadata["package_layout"] == "sea-en-discovered"
    assert result.metadata["parsed_package_end"] == 123


def test_legacy_pool_catalog_pins_the_historical_game_catalog():
    pool_catalog = json.loads(
        (LEGACY / "YKAPoolCatalog.json").read_text(encoding="utf-8")
    )

    assert pool_catalog["game_catalog"] == {
        "sha256": "01577A460786FB65978EAA9A11B9511726CF659BEFE3F937D2CD8FF17D536F18",
        "fashion_catalog_count": 9530,
    }
