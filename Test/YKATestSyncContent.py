from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path

import pytest

from Packaging import YKASyncContent as sync


@pytest.fixture
def trees(tmp_path: Path) -> tuple[Path, Path, list[str]]:
    phone = tmp_path / "phone"
    phone_assets = phone / sync.PHONE_ASSETS
    phone_assets.mkdir(parents=True)
    (phone / "config").mkdir()
    (phone / "data").mkdir()
    pc = tmp_path / "pc"
    pc_assets = pc / "DatAnDict"
    pc_assets.mkdir(parents=True)
    for name in sync.CONTENT_FILES:
        raw = (sync.PC_ROOT / "DatAnDict" / name).read_bytes()
        (phone_assets / name).write_bytes(raw)
        (pc_assets / name).write_bytes(raw)
    (phone / "config" / "latest.json").write_bytes((phone_assets / sync.CONFIG).read_bytes())
    (phone / "config" / sync.DICTIONARY).write_bytes((phone_assets / sync.DICTIONARY).read_bytes())
    (phone / "data" / sync.TRUST).write_bytes((phone_assets / sync.TRUST).read_bytes())
    return phone, pc, ["--phone-root", str(phone), "--pc-root", str(pc)]


def test_default_check_reports_drift_and_sync_repairs_only_the_seven_assets(trees, capsys) -> None:
    phone, pc, args = trees
    pc_assets = pc / "DatAnDict"
    compact = pc_assets / "YKACompactCatalog.json"
    profiles = pc_assets / "YKACompatibilityProfiles.json"
    compact.write_bytes(b"{}")
    profiles.unlink()
    legacy = pc_assets / "legacy" / compact.name
    sea = pc_assets / "YKAPoolCatalogSEA.json"
    legacy.parent.mkdir()
    legacy.write_bytes(b"historical catalog")
    sea.write_bytes(b"regional catalog")

    assert sync.main(args) == 1
    message = capsys.readouterr().err
    assert compact.name in message and profiles.name in message
    assert compact.read_bytes() == b"{}"
    assert not profiles.exists()

    assert sync.main([*args, "--sync"]) == 0
    for name in sync.CONTENT_FILES:
        assert (pc_assets / name).read_bytes() == (phone / sync.PHONE_ASSETS / name).read_bytes()
    assert legacy.read_bytes() == b"historical catalog"
    assert sea.read_bytes() == b"regional catalog"
    assert sync.main([*args, "--check"]) == 0


@pytest.mark.parametrize(
    ("failure", "message"),
    (
        ("published", "differs from the phone's embedded"),
        ("dictionary signature", "signature"),
        ("derived", "differs from the signed configuration section"),
        ("trust", "existing PC trust root"),
    ),
)
def test_sync_rejects_bad_phone_releases_before_writes(trees, capsys, failure, message) -> None:
    phone, pc, args = trees
    phone_assets = phone / sync.PHONE_ASSETS
    published_dictionary = phone / "config" / sync.DICTIONARY
    if failure == "published":
        published_dictionary.write_bytes(b"{}")
    elif failure == "dictionary signature":
        document = json.loads(published_dictionary.read_bytes())
        value = document["signature"]["value"]
        document["signature"]["value"] = ("A" if value[0] != "A" else "B") + value[1:]
        tampered = json.dumps(document, ensure_ascii=False).encode("utf-8")
        published_dictionary.write_bytes(tampered)
        (phone_assets / sync.DICTIONARY).write_bytes(tampered)
    elif failure == "derived":
        (phone_assets / "YKACompactCatalog.json").write_bytes(b"{}")
    else:
        (phone / "data" / sync.TRUST).write_bytes(b"{}")
        (phone_assets / sync.TRUST).write_bytes(b"{}")

    pc_assets = pc / "DatAnDict"
    (pc_assets / "YKACompatibilityProfiles.json").write_bytes(b"{}")
    before = {name: (pc_assets / name).read_bytes() for name in sync.CONTENT_FILES}
    assert sync.main([*args, "--sync"]) == 1
    assert message in capsys.readouterr().err
    assert before == {name: (pc_assets / name).read_bytes() for name in sync.CONTENT_FILES}


def test_version_checks_reject_rollback_or_same_version_forks(trees) -> None:
    phone, pc, _ = trees
    release, _ = sync.compare_content(phone, pc)
    dictionary = release.dictionary
    assert dictionary is not None
    raw = (phone / sync.PHONE_ASSETS / sync.DICTIONARY).read_bytes()
    targets = (
        (replace(release, config_version=release.config_version - 1), raw, "configuration version is older"),
        (replace(release, bundle_sha256="0" * 64), raw, "same configuration version"),
        (
            replace(release, dictionary=replace(dictionary, dictionary_version=dictionary.dictionary_version - 1)),
            raw,
            "dictionary version is older",
        ),
        (release, b'{"dictionary_id":"another-signed-document"}', "same dictionary version"),
    )
    for incoming, incoming_raw, message in targets:
        with pytest.raises(ValueError, match=message):
            sync._require_forward_move(release, incoming, raw, incoming_raw)

    sync._require_forward_move(release, release, raw, b"\n" + raw)


def test_sync_requires_the_phone_config_to_use_the_dictionary_active_catalog(trees, monkeypatch) -> None:
    phone, pc, args = trees
    release, _ = sync.compare_content(phone, pc)
    assert release.dictionary is not None
    historical_pair = replace(release, dictionary=replace(release.dictionary, active_catalog_id=6))
    monkeypatch.setattr(sync.ConfigManager, "validate_pair", lambda *args, **kwargs: historical_pair)
    assert sync.main([*args, "--sync"]) == 1


def test_sync_restores_replaced_resources_if_a_later_replace_fails(trees, monkeypatch, capsys) -> None:
    _, pc, args = trees
    pc_assets = pc / "DatAnDict"
    first, second = list(sync.DERIVED_SECTIONS)[:2]
    for name in (first, second):
        (pc_assets / name).write_bytes(b"{}")

    replace_path = Path.replace

    def fail_later_replace(source, target):
        if source.name == second:
            raise OSError("simulated replace failure")
        return replace_path(source, target)

    monkeypatch.setattr(Path, "replace", fail_later_replace)
    assert sync.main([*args, "--sync"]) == 1
    assert "simulated replace failure" in capsys.readouterr().err
    assert (pc_assets / first).read_bytes() == (pc_assets / second).read_bytes() == b"{}"
