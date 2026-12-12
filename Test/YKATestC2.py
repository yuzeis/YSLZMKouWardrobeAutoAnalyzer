"""C2 compatibility against the phone's frozen F1/F2 samples and F2 decisions."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
import pytest

from yka_c2 import build_c2, decode_c2, load_dictionary_bytes, project_rows, validate_pool_subset
from YKAExport import QR_KIND_C2_BASE64, export_qr
from yka_c2.yka_c2 import wire_header
from yka_c2.yka_c2_dictionary import (
    FORMAT_VERSIONS_WITH_2,
    canonical_bytes,
    canonical_signature_input,
    ordered_bytes,
)


ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "DatAnDict"
FIXTURES = ROOT / "Test" / "c2_vectors"
VECTORS = json.loads((FIXTURES / "vectors.json").read_bytes())
CATALOG7_SAMPLE = next(item for item in VECTORS["samples"] if item["id"] == "EX7")


def _sample_text(sample):
    return (FIXTURES / sample["rows_file"]).read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def dictionary():
    return load_dictionary_bytes(
        (DATA / "YKAC1Dictionary.json").read_bytes(),
        (DATA / "YKAConfigTrust.json").read_bytes(),
    )


@pytest.fixture(scope="module")
def sign_dictionary():
    signing_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    spki = signing_key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    original = json.loads((DATA / "YKAC1Dictionary.json").read_bytes())
    trust = canonical_bytes({
        "schema_version": 1,
        "keys": [{
            "algorithm": original["signature"]["algorithm"],
            "key_id": original["signature"]["key_id"],
            "spki_base64": base64.b64encode(spki).decode("ascii"),
            "spki_sha256": hashlib.sha256(spki).hexdigest(),
        }],
    })

    def load(format_versions):
        document = copy.deepcopy(original)
        document["payload"]["format_versions"] = format_versions
        document["payload_sha256"] = hashlib.sha256(
            canonical_bytes(document["payload"])
        ).hexdigest().upper()
        signature = signing_key.sign(
            canonical_signature_input(document), padding.PKCS1v15(), hashes.SHA256()
        )
        document["signature"]["value"] = base64.b64encode(signature).decode("ascii")
        return load_dictionary_bytes(ordered_bytes(document), trust)

    return load


@pytest.fixture(scope="module")
def dictionary_f2(sign_dictionary):
    return sign_dictionary(FORMAT_VERSIONS_WITH_2)


@pytest.mark.parametrize("sample", VECTORS["samples"], ids=[
    f"F{item['format_version']}-{item['id']}" for item in VECTORS["samples"]
])
def test_frozen_sample(sample, dictionary, dictionary_f2):
    text = _sample_text(sample)
    expected_wire = sample["wire_base64"]
    format_version = sample["format_version"]
    catalog_id = sample["catalog_id"]
    assert wire_header(base64.b64decode(expected_wire)) == (format_version, catalog_id)
    assert decode_c2(expected_wire, dictionary) == text
    export_dictionary = dictionary if format_version == 1 else dictionary_f2
    assert build_c2(text, export_dictionary, catalog_id) == expected_wire


@pytest.mark.parametrize("decision", VECTORS["decisions"], ids=[
    item["name"] for item in VECTORS["decisions"]
])
def test_frozen_f2_decision(decision, dictionary):
    expected = decision["canonical_sha256"]
    if expected is None:
        with pytest.raises(ValueError):
            decode_c2(decision["wire_base64"], dictionary)
    else:
        text = decode_c2(decision["wire_base64"], dictionary)
        assert hashlib.sha256(text.encode("utf-8")).hexdigest() == expected


def test_export_uses_strict_signed_declarations_and_selected_catalog(
    dictionary, dictionary_f2, sign_dictionary
):
    assert dictionary.active_catalog_id == dictionary_f2.active_catalog_id == 7
    assert dictionary.export_format_version == 1
    assert dictionary_f2.export_format_version == 2
    assert len(VECTORS["decisions"]) == 141
    text = _sample_text(CATALOG7_SAMPLE)
    wire = build_c2(text, dictionary, 7)
    assert wire_header(base64.b64decode(wire)) == (1, 7)
    assert decode_c2(wire, dictionary_f2) == text
    for version in (True, 1.0, "1"):
        with pytest.raises(ValueError, match="format versions"):
            sign_dictionary([{"version": version, "profile": "C1-D3-AC-v1"}])
    with pytest.raises(ValueError, match="format versions"):
        sign_dictionary([FORMAT_VERSIONS_WITH_2[0], {"version": 2.0, "profile": "C2-F2-AC-v1"}])
    for invalid_id in (True, 7.0, "7", 8):
        with pytest.raises(ValueError, match="not in the dictionary"):
            build_c2(text, dictionary, invalid_id)
    with pytest.raises(ValueError, match="width"):
        build_c2(text, dictionary, 7, target_width=1201)


def test_projection_orders_rows_and_omits_only_outside_domain(dictionary):
    text = _sample_text(CATALOG7_SAMPLE)
    rows = json.loads(text)
    unknown = ["not-in-catalog", 123, 0]
    source = [unknown, *reversed(rows), unknown]
    projected = project_rows(source, dictionary.active_catalog)
    assert projected == rows
    projected[0][1] = -1
    assert rows[0][1] >= 0
    wire = build_c2(json.dumps(source), dictionary, 7)
    assert decode_c2(wire, dictionary) == text
    ordinary = [row for row in rows if len(row) != 2]
    assert project_rows(ordinary, dictionary.active_catalog) == ordinary


def test_projection_rejects_bad_rows(dictionary):
    rows = json.loads(_sample_text(CATALOG7_SAMPLE))
    ordinary = next(row for row in rows if len(row) == 3)
    background = next(row for row in rows if len(row) == 2)
    with_slots = next(row for row in rows if len(row) == 5)
    for bad_rows, error in (
        (rows + [ordinary], "duplicate in-domain"),
        ([row for row in rows if row is not ordinary], "missing an in-domain"),
        ([row for row in rows if row is not background], "only part"),
        (rows + [[False, 0]], "invalid row"),
        (rows + [["unknown"]], "invalid row"),
    ):
        with pytest.raises(ValueError, match=error):
            project_rows(bad_rows, dictionary.active_catalog)

    for original, replacement in (
        (ordinary, [ordinary[0], True, 0]),
        (background, [background[0], 1.0]),
        (with_slots, [*with_slots[:4], with_slots[4] * 2]),
        (with_slots, [*with_slots[:4], [-(2**31), -(2**31)]]),
    ):
        invalid = [replacement if row is original else row for row in rows]
        with pytest.raises(ValueError):
            project_rows(invalid, dictionary.active_catalog)


def test_ordered_source_pool_subset(dictionary):
    source = json.loads((DATA / "YKAPoolCatalog.json").read_bytes())
    validate_pool_subset(source, dictionary.active_catalog)
    source = {"pools": [
        {"key": "a"}, {"key": "excluded", "c2_excluded_reason": "outside catalog"},
        {"key": "b"}, {"key": "c", "pool_type": "BACKGROUND"},
        {"key": "d", "att_type": "attBg"},
    ]}
    compact = {"ordinary": [{"key": "a"}, {"key": "b"}],
               "background": [{"key": "c"}, {"key": "d"}]}
    validate_pool_subset(source, compact)
    with pytest.raises(ValueError, match="ordered source-pool subset"):
        validate_pool_subset(source, {**compact, "ordinary": compact["ordinary"][::-1]})
    with pytest.raises(ValueError, match="ordered source-pool subset"):
        validate_pool_subset(source, {**compact, "background": []})
    with pytest.raises(ValueError, match="duplicate source-pool key"):
        validate_pool_subset({"pools": [*source["pools"], {"key": "a"}]}, compact)
    source["pools"][1]["c2_excluded_reason"] = " "
    with pytest.raises(ValueError, match="c2_excluded_reason"):
        validate_pool_subset(source, compact)


def test_qr_uses_c2_envelopes_and_strict_base64(dictionary):
    f1 = VECTORS["samples"][0]["wire_base64"]
    f2 = CATALOG7_SAMPLE["wire_base64"]
    for encoded in (f1, f2):
        image, metadata = export_qr(QR_KIND_C2_BASE64, encoded)
        assert metadata.kind == QR_KIND_C2_BASE64
        assert metadata.characters == len(encoded)
        assert image.size == (metadata.pixels, metadata.pixels)
        wire = base64.b64decode(encoded)
        corrupted = base64.b64encode(wire[:-1] + bytes([wire[-1] ^ 1])).decode("ascii")
        with pytest.raises(ValueError, match="CRC|check"):
            export_qr(QR_KIND_C2_BASE64, corrupted)

    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    f2_noncanonical = f2[:-2] + alphabet[alphabet.index(f2[-2]) + 1] + "="
    assert base64.b64decode(f2_noncanonical) == base64.b64decode(f2)
    for invalid in (f2[:-1], " " + f2, f2_noncanonical):
        with pytest.raises(ValueError, match="Base64"):
            decode_c2(invalid, dictionary)
        with pytest.raises(ValueError, match="Base64"):
            export_qr(QR_KIND_C2_BASE64, invalid)
    bad_header = base64.b64encode(b"\x02\x87\x00\x00\x00\x00").decode("ascii")
    with pytest.raises(ValueError, match="catalog id is invalid"):
        export_qr(QR_KIND_C2_BASE64, bad_header)
