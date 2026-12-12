from __future__ import annotations

import base64
import copy
import json
from pathlib import Path

import pytest

import YKACompactCodec as compact
from YKAC1Dictionary import DictionaryError, load_dictionary, load_dictionary_bytes, wire_catalog_id


ROOT = Path(__file__).resolve().parents[1]
LEGACY = ROOT / "DatAnDict" / "legacy"
DICT_PATH = LEGACY / "YKAC1Dictionary.json"
TRUST_PATH = LEGACY / "YKAConfigTrust.json"
CATALOG = json.loads((LEGACY / "YKACompactCatalog.json").read_text(encoding="utf-8"))


def _bcd(catalog_id: str) -> bytes:
    return bytes((int(catalog_id[i]) << 4) | int(catalog_id[i + 1]) for i in range(0, 8, 2))


def test_builtin_dictionary_is_trusted_and_self_contained() -> None:
    dictionary = load_dictionary(DICT_PATH, TRUST_PATH)
    assert dictionary.dictionary_id == "20260804T010658Z-v00000003"
    assert dictionary.dictionary_version == 3
    assert dictionary.active_catalog_id == "00000103"
    assert set(dictionary.catalogs) == {"00000100", "00000101", "00000102", "00000103"}
    for catalog_id, entry in dictionary.catalogs.items():
        assert entry["catalog_id"] == catalog_id
        assert entry["content_sha256"]


def test_dictionary_wire_lookup_is_exact_and_has_no_unknown_fallback() -> None:
    dictionary = load_dictionary(DICT_PATH, TRUST_PATH)
    for catalog_id in dictionary.catalogs:
        wire = _bcd(catalog_id) + bytes((4, 0, 0, 0, 0))
        assert wire_catalog_id(wire) == catalog_id
        assert dictionary.catalog_for_wire(wire)["catalog_id"] == catalog_id

    unknown = _bcd("00000999") + bytes((4, 0, 0, 0, 0))
    with pytest.raises(DictionaryError, match="not in the dictionary"):
        dictionary.catalog_for_wire(unknown)


def test_dictionary_rejects_payload_and_signature_tampering() -> None:
    document = json.loads(DICT_PATH.read_text(encoding="utf-8"))
    trust = TRUST_PATH.read_bytes()

    payload_tampered = copy.deepcopy(document)
    payload_tampered["payload"]["active_catalog_id"] = "00000102"
    with pytest.raises(DictionaryError):
        load_dictionary_bytes(json.dumps(payload_tampered, ensure_ascii=False, separators=(",", ":")).encode(), trust)

    signature_tampered = copy.deepcopy(document)
    signature = base64.b64decode(signature_tampered["signature"]["value"])
    signature_tampered["signature"]["value"] = base64.b64encode(bytes([signature[0] ^ 1]) + signature[1:]).decode()
    with pytest.raises(DictionaryError):
        load_dictionary_bytes(json.dumps(signature_tampered, ensure_ascii=False, separators=(",", ":")).encode(), trust)


def test_decode_with_dictionary_uses_wire_catalog_for_legacy_codec() -> None:
    dictionary = load_dictionary(DICT_PATH, TRUST_PATH)
    rows = [[pool["key"], 0, 0] for pool in CATALOG["ordinary"]]
    wire = compact._encode_legacy(rows, CATALOG)
    assert compact.decode_with_dictionary(wire, dictionary) == json.dumps(rows, ensure_ascii=False, separators=(",", ":"))
