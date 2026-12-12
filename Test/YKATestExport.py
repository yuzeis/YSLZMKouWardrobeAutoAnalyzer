"""Desktop export and import against bundled signed and frozen fixtures."""

from __future__ import annotations

import base64
from dataclasses import replace
import json
from pathlib import Path

import pytest

from YKAConfigManager import ConfigManager, ConfigSnapshot
from YKAExport import build_import_artifacts, read_import
from yka_c2 import decode_c2
from yka_c2.yka_c2 import wire_header


DATA = Path(__file__).resolve().parents[1] / "DatAnDict"
VECTORS = Path(__file__).resolve().with_name("c2_vectors")
SAMPLES = json.loads((VECTORS / "vectors.json").read_bytes())["samples"]
F1_SAMPLE = next(sample for sample in SAMPLES if sample["format_version"] == 1)
F2_SAMPLE = next(sample for sample in SAMPLES if sample["id"] == "EX7")

# Bare legacy codes from the RC1 codec fixtures.
J1_TEXT = "J1:11:9C87320B:-SH++AOWAHD6ZB6B$H00"
C1_BASE64 = "AAABAwT90xOYEP/8gA=="
C1_BASE4096 = "\u4e00\u4e01\u4e30\u52fd\u5b31\u5198\u4f0f\u5dfc\u5608\u4e00"


def _canonical(rows: list) -> str:
    return json.dumps(rows, ensure_ascii=False, separators=(",", ":"))


def _sample_json(sample: dict) -> str:
    return (VECTORS / sample["rows_file"]).read_text(encoding="utf-8")


def _write_history(tmp_path: Path, raw: str, **transports: str) -> str:
    path = tmp_path / "wechat-export.json"
    path.write_text(json.dumps({
        "schema_version": 1,
        "target_width": 261,
        "transports": {"raw_json": raw, **transports},
    }), encoding="utf-8")
    return path.read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def snapshot(tmp_path_factory: pytest.TempPathFactory) -> ConfigSnapshot:
    manager = ConfigManager(data_root=tmp_path_factory.mktemp("config"), remote_url="")
    return manager.validate_pair(
        (DATA / "YKAConfigBuiltin.json").read_bytes(),
        (DATA / "YKAC1Dictionary.json").read_bytes(),
        source="builtin", enforce_expiry=False,
    )


@pytest.fixture
def current_rows(snapshot: ConfigSnapshot) -> list:
    frozen_rows = {row[0]: row for row in json.loads(_sample_json(F2_SAMPLE))}
    frozen_rows["xmcl5"] = ["xmcl5", 0, 0]
    return [frozen_rows[pool["key"]] for pool in snapshot.pool_catalog["pools"]]


def test_signed_current_export_projects_368_to_367(snapshot: ConfigSnapshot, current_rows: list) -> None:
    raw = _canonical(current_rows)
    artifacts = build_import_artifacts(raw, snapshot=snapshot, target_width=261)
    assert artifacts.raw_json == raw
    assert len(current_rows) == 368
    assert artifacts.target_width == 261
    compact = artifacts.c2_base64
    assert artifacts.transports() == {"raw_json": raw, "c2_base64": compact}
    assert wire_header(base64.b64decode(compact, validate=True)) == (1, 7)
    assert (artifacts.codec_id, artifacts.catalog_id) == (1, 7)
    assert snapshot.dictionary is not None
    projected = decode_c2(compact, snapshot.dictionary)
    assert projected == _sample_json(F2_SAMPLE)
    assert len(json.loads(projected)) == 367
    assert not artifacts.warning

    reopened = read_import("\ufeff" + json.dumps(current_rows, indent=2) + "\n", snapshot)
    assert reopened.transports() == {"raw_json": raw, "c2_base64": compact}


@pytest.mark.parametrize("sample", (F1_SAMPLE, F2_SAMPLE), ids=("F1", "F2"))
def test_frozen_c2_import_retains_original_wire(snapshot: ConfigSnapshot, sample: dict) -> None:
    original = sample["wire_base64"]
    artifacts = read_import(original, snapshot)
    assert artifacts.transports() == {"raw_json": _sample_json(sample), "c2_base64": original}
    assert (artifacts.codec_id, artifacts.catalog_id) == (sample["format_version"], sample["catalog_id"])


@pytest.mark.parametrize("source", (C1_BASE64, C1_BASE4096, J1_TEXT), ids=("C1-Base64", "C1-Base4096", "J1"))
def test_read_import_rejects_bare_retired_formats(snapshot: ConfigSnapshot, source: str) -> None:
    with pytest.raises(ValueError):
        read_import(source, snapshot)


def test_history_preserves_saved_c2_and_full_json(
    tmp_path: Path, snapshot: ConfigSnapshot, current_rows: list,
) -> None:
    expected = _canonical(current_rows)
    original = F2_SAMPLE["wire_base64"]
    history = _write_history(tmp_path, expected, c2_base64=original)
    artifacts = read_import(history, snapshot, width=300)
    assert artifacts.transports() == {"raw_json": expected, "c2_base64": original}
    assert artifacts.target_width == 261
    assert artifacts.codec_id == 2


def test_history_restores_only_raw_json_from_retired_formats(
    tmp_path: Path, snapshot: ConfigSnapshot, current_rows: list,
) -> None:
    raw = _canonical(current_rows)
    history = _write_history(
        tmp_path, raw, compressed_json=J1_TEXT, c1_base64=C1_BASE64, c1_base4096=C1_BASE4096,
    )
    artifacts = read_import(history, snapshot, width=300)
    assert artifacts.target_width == 261
    assert artifacts.transports() == {"raw_json": raw}
    assert not artifacts.c2_base64


@pytest.mark.parametrize("damage", ("checksum", "mismatched-raw", "not-c2"))
def test_history_rejects_invalid_saved_c2(
    snapshot: ConfigSnapshot, tmp_path: Path, damage: str,
) -> None:
    raw = _sample_json(F2_SAMPLE)
    code = F2_SAMPLE["wire_base64"]
    if damage == "checksum":
        wire = bytearray(base64.b64decode(code))
        wire[-1] ^= 1
        code = base64.b64encode(wire).decode("ascii")
        error = "check"
    elif damage == "mismatched-raw":
        rows = json.loads(raw)
        rows[0][1] += 1
        raw = _canonical(rows)
        error = "不一致"
    else:
        code = C1_BASE64
        error = None

    with pytest.raises(ValueError, match=error):
        read_import(_write_history(tmp_path, raw, c2_base64=code), snapshot)


def test_no_dictionary_retains_only_valid_json() -> None:
    raw = '[["测试卡池",7,0]]'
    generated = build_import_artifacts(raw, snapshot=None, target_width=261)
    for artifacts in (generated, read_import(raw, None)):
        assert artifacts.transports() == {"raw_json": raw}
        assert artifacts.warning


@pytest.mark.parametrize("bad_input", ("[]", "[", "{}", '[["a",true,0]]', "invalid!"))
def test_invalid_input_does_not_return_artifacts(bad_input: str) -> None:
    with pytest.raises(ValueError):
        read_import(bad_input, None)


def test_c2_wire_requires_a_verified_dictionary() -> None:
    with pytest.raises(ValueError, match="词典"):
        read_import(F2_SAMPLE["wire_base64"], None)


@pytest.mark.parametrize("version", [1, 2])
def test_c2_width_override_preserves_the_catalog_slot(snapshot: ConfigSnapshot, version: int) -> None:
    snapshot = replace(snapshot, dictionary=replace(snapshot.dictionary, export_format_version=version))
    rows = json.loads(_sample_json(F2_SAMPLE))
    marked_row = next(row for row in rows if row[0] == "wxz32")
    assert marked_row[4] == [8, 9]
    # Catalog 7's first slot for wxz32 uses center (0.125, 0.14)
    # on a 1000 by 933 source image and a 50 pixel marker.
    marked_row[4] = [40, 43]
    raw = _canonical(rows)

    wide = build_import_artifacts(raw, snapshot=snapshot, target_width=522)
    assert wide.raw_json == raw
    assert wide.target_width == 522
    code = wide.c2_base64
    reopened = read_import(code, snapshot)
    assert reopened.target_width == 522 and reopened.codec_id == version
    assert reopened.transports() == {"raw_json": raw, "c2_base64": code}

    wrong_width = build_import_artifacts(raw, snapshot=snapshot, target_width=261)
    assert wrong_width.transports() == {"raw_json": raw}
    assert wrong_width.warning
