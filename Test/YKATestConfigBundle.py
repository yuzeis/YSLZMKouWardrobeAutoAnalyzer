from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

import pytest


PROJECT_ROOT = Path(__file__).resolve().parents[1]
PC_ASSET_ROOT = PROJECT_ROOT / "DatAnDict"
PHONE_ROOT = PROJECT_ROOT.parent / "YSLZMKouWardrobeAutoAnalyzerPhone"
ANDROID_ASSET_ROOT = PHONE_ROOT / "app" / "src" / "main" / "assets" / "yka"
BUNDLE_PATH = PC_ASSET_ROOT / "YKAConfigBuiltin.json"
DICT_PATH = PC_ASSET_ROOT / "YKAC1Dictionary.json"
TRUST_PATH = PC_ASSET_ROOT / "YKAConfigTrust.json"
DERIVED_FILES = {
    "compatibility_profiles": "YKACompatibilityProfiles.json",
    "compact_catalog": "YKACompactCatalog.json",
    "compact_registry": "YKACompactRegistry.json",
    "pool_catalog": "YKAPoolCatalog.json",
}
MAX_BUNDLE_BYTES = 4 * 1024 * 1024
DICTIONARY_DOMAIN = b"YKA-C1-DICTIONARY-V1\x00"
SHA256_DIGEST_INFO_PREFIX = bytes.fromhex(
    "3031300d060960864801650304020105000420"
)


def _canonical_bytes(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _load_bundle() -> tuple[dict[str, object], dict[str, object]]:
    bundle = json.loads(BUNDLE_PATH.read_text(encoding="utf-8"))
    trust = json.loads(TRUST_PATH.read_text(encoding="utf-8"))
    assert isinstance(bundle, dict)
    assert isinstance(trust, dict)
    return bundle, trust


def _verify_signature(
    bundle: dict[str, object], trust: dict[str, object], domain: bytes = b""
) -> None:
    signed = dict(bundle)
    signature = signed.pop("signature")
    assert isinstance(signature, dict)
    keys = trust["keys"]
    assert isinstance(keys, list)
    key = next(
        item
        for item in keys
        if isinstance(item, dict) and item.get("key_id") == signature.get("key_id")
    )
    modulus = int(str(key["modulus_hex"]), 16)
    exponent = int(key["exponent"])
    signature_bytes = base64.b64decode(str(signature["value"]), validate=True)
    encoded = pow(int.from_bytes(signature_bytes, "big"), exponent, modulus).to_bytes(
        (modulus.bit_length() + 7) // 8,
        "big",
    )
    digest_info = SHA256_DIGEST_INFO_PREFIX + hashlib.sha256(
        domain + _canonical_bytes(signed)
    ).digest()
    padding_length = len(encoded) - len(digest_info) - 3
    expected = b"\x00\x01" + (b"\xff" * padding_length) + b"\x00" + digest_info
    assert padding_length >= 8
    assert encoded == expected


def test_builtin_bundle_is_signed_and_self_consistent() -> None:
    bundle, trust = _load_bundle()
    assert BUNDLE_PATH.stat().st_size <= MAX_BUNDLE_BYTES
    assert bundle["schema_version"] == 1
    assert bundle["config_version"] == 13
    assert bundle["config_id"] == "20261127T080000Z-v00000013"
    assert bundle["target_package"] == "com.zulong.yslzm"
    assert set(bundle["content_sha256"]) == set(DERIVED_FILES)
    for section_name, expected in bundle["content_sha256"].items():
        actual = hashlib.sha256(_canonical_bytes(bundle[section_name])).hexdigest()
        assert actual.upper() == expected
        derived = PC_ASSET_ROOT / DERIVED_FILES[section_name]
        assert _canonical_bytes(json.loads(derived.read_bytes())) == _canonical_bytes(bundle[section_name])
    _verify_signature(bundle, trust)


def test_builtin_dictionary_is_signed_and_matches_the_config_catalog() -> None:
    bundle, trust = _load_bundle()
    dictionary = json.loads(DICT_PATH.read_bytes())
    payload = dictionary["payload"]
    active_id = payload["active_catalog_id"]
    assert dictionary["schema_version"] == 2
    assert dictionary["dictionary_version"] == 10
    assert dictionary["dictionary_id"] == "20261127T080000Z-v00000011"
    assert dictionary["payload_sha256"] == hashlib.sha256(_canonical_bytes(payload)).hexdigest().upper()
    _verify_signature(dictionary, trust, DICTIONARY_DOMAIN)
    catalogs = {catalog["catalog_id"]: catalog for catalog in payload["catalogs"]}
    assert active_id == 7
    assert set(catalogs) == set(range(1, 8))
    assert _canonical_bytes(catalogs[active_id]) == _canonical_bytes(bundle["compact_catalog"])
    assert bundle["compact_registry"]["catalogs"] == {
        str(catalog_id): catalog["content_sha256"] for catalog_id, catalog in catalogs.items()
    }


@pytest.mark.skipif(
    not PHONE_ROOT.is_dir(),
    reason="optional Android sibling checkout is not available",
)
def test_android_and_pc_embed_the_same_release_and_trust_root() -> None:
    for name in (BUNDLE_PATH.name, DICT_PATH.name, TRUST_PATH.name, *DERIVED_FILES.values()):
        assert (ANDROID_ASSET_ROOT / name).read_bytes() == (PC_ASSET_ROOT / name).read_bytes(), name
    assert (PHONE_ROOT / "config" / "latest.json").read_bytes() == BUNDLE_PATH.read_bytes()
    assert (PHONE_ROOT / "config" / DICT_PATH.name).read_bytes() == DICT_PATH.read_bytes()
    assert (PHONE_ROOT / "data" / TRUST_PATH.name).read_bytes() == TRUST_PATH.read_bytes()


def test_signature_rejects_tampered_embedded_content() -> None:
    bundle, trust = _load_bundle()
    tampered = json.loads(json.dumps(bundle))
    tampered["target_package"] = "example.invalid"
    try:
        _verify_signature(tampered, trust)
    except AssertionError:
        return
    raise AssertionError("tampered bundle unexpectedly passed signature verification")
