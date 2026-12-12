from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path

import pytest

import YKAConfigManager as config_module
from YKAConfigManager import ConfigManager, ConfigRollbackError, ConfigValidationError, FetchResult
from YKACompatibility import load_compatibility_profile
from yka_c2.yka_c2_dictionary import MAX_DICTIONARY_BYTES


ROOT = Path(__file__).resolve().parents[1]
BUILTIN = ROOT / "DatAnDict"
PUBLISH = ROOT.parent / "YKA-Gitee-Publish" / "config"
CONFIG_URL = "https://updates.example.test/config/latest.json"
DICTIONARY_URL = "https://updates.example.test/config/YKAC1Dictionary.json"
CONFIG_V9_ETAG = '"config-v9"'
CONFIG_V13_ETAG = '"config-v13"'
DICTIONARY_V6_ETAG = '"dictionary-v6"'
DICTIONARY_V10_ETAG = '"dictionary-v10"'
NOW = datetime(2026, 12, 12, tzinfo=timezone.utc)


@pytest.fixture
def published_paths() -> tuple[Path, Path]:
    paths = PUBLISH / "latest.json", PUBLISH / "YKAC1Dictionary.json"
    if not all(path.is_file() for path in paths):
        pytest.skip("optional v9/v6 signed YKA-Gitee-Publish fixture is unavailable")
    return paths


@pytest.fixture(scope="module")
def official_pair() -> tuple[bytes, bytes]:
    return (
        (BUILTIN / "YKAConfigBuiltin.json").read_bytes(),
        (BUILTIN / "YKAC1Dictionary.json").read_bytes(),
    )


@pytest.fixture
def published_pair(published_paths: tuple[Path, Path]) -> tuple[bytes, bytes]:
    config_path, dictionary_path = published_paths
    return config_path.read_bytes(), dictionary_path.read_bytes()


def _manager(
    tmp_path: Path, builtin_paths: tuple[Path, Path], fetcher=None
) -> ConfigManager:
    config_path, dictionary_path = builtin_paths
    return ConfigManager(
        data_root=tmp_path / "config",
        builtin_path=config_path,
        dictionary_path=dictionary_path,
        trust_path=BUILTIN / "YKAConfigTrust.json",
        remote_url=CONFIG_URL,
        fetcher=fetcher,
        now=lambda: NOW,
    )


def _not_modified(etag: str) -> FetchResult:
    return FetchResult(body=None, etag=etag, not_modified=True)


def _commit_published(manager: ConfigManager, published_pair: tuple[bytes, bytes]) -> None:
    config, dictionary = published_pair
    assert manager.activate_bytes(
        config,
        dictionary_raw=dictionary,
        etag=CONFIG_V9_ETAG,
        dictionary_etag=DICTIONARY_V6_ETAG,
    ) == "current"


def _assert_pair(manager: ConfigManager, expected: tuple[str, int, int, int]) -> None:
    snapshot = manager.load_snapshot()
    assert snapshot is not None
    assert snapshot.dictionary is not None
    catalog = snapshot.compact_catalog
    assert (
        snapshot.source,
        snapshot.config_version,
        snapshot.dictionary.dictionary_version,
        catalog["catalog_id"],
    ) == expected
    assert snapshot.dictionary.catalogs[catalog["catalog_id"]] == catalog


def test_incomplete_http_read_keeps_the_verified_builtin(tmp_path: Path) -> None:
    from http.client import IncompleteRead

    def interrupted(_url):
        raise IncompleteRead(b"truncated")

    manager = _manager(tmp_path, (BUILTIN / "YKAConfigBuiltin.json",
                                  BUILTIN / "YKAC1Dictionary.json"), interrupted)
    assert manager.check_for_updates() == "failed"
    assert manager.last_error == "IncompleteRead"
    assert manager.load_snapshot().source == "builtin"


def test_independent_updates_require_a_compatible_committed_pair(
    tmp_path: Path,
    published_paths: tuple[Path, Path],
    published_pair: tuple[bytes, bytes],
    official_pair: tuple[bytes, bytes],
) -> None:
    config, dictionary = official_pair
    responses = {
        CONFIG_URL: FetchResult(body=config, etag=CONFIG_V13_ETAG),
        DICTIONARY_URL: _not_modified(DICTIONARY_V6_ETAG),
    }
    manager = _manager(tmp_path, published_paths, responses.__getitem__)
    _commit_published(manager, published_pair)
    before = manager.state_path.read_bytes()

    assert manager.check_for_updates() == "failed"
    assert "catalog mismatch" in manager.last_error
    assert manager.state_path.read_bytes() == before
    _assert_pair(manager, ("current", 9, 6, 3))

    responses[CONFIG_URL] = _not_modified(CONFIG_V9_ETAG)
    responses[DICTIONARY_URL] = FetchResult(body=dictionary, etag=DICTIONARY_V10_ETAG)
    assert manager.check_for_updates() == "activated"
    _assert_pair(manager, ("current", 9, 10, 3))
    state = manager._read_state()
    assert state["remote_etag"] == CONFIG_V9_ETAG
    assert state["dictionary_etag"] == DICTIONARY_V10_ETAG

    responses[CONFIG_URL] = FetchResult(body=config, etag=CONFIG_V13_ETAG)
    responses[DICTIONARY_URL] = _not_modified(DICTIONARY_V10_ETAG)
    assert manager.check_for_updates() == "activated"
    _assert_pair(manager, ("current", 13, 10, 7))
    state = manager._read_state()
    assert state["remote_etag"] == CONFIG_V13_ETAG
    assert state["dictionary_etag"] == DICTIONARY_V10_ETAG


@pytest.mark.parametrize("dictionary_response_etag", [DICTIONARY_V6_ETAG, CONFIG_V9_ETAG, ""])
def test_conditional_requests_use_their_own_committed_etags(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    published_paths: tuple[Path, Path],
    published_pair: tuple[bytes, bytes],
    dictionary_response_etag: str,
) -> None:
    responses = {
        CONFIG_URL: _not_modified(CONFIG_V9_ETAG),
        DICTIONARY_URL: _not_modified(dictionary_response_etag),
    }
    requested = {}

    def fetch(url: str, etag: str) -> FetchResult:
        requested[url] = etag
        return responses[url]

    manager = _manager(tmp_path, published_paths)
    _commit_published(manager, published_pair)
    before = manager.state_path.read_bytes()
    monkeypatch.setattr(config_module, "_default_fetch", fetch)

    result = manager.check_for_updates()

    assert requested == {CONFIG_URL: CONFIG_V9_ETAG, DICTIONARY_URL: DICTIONARY_V6_ETAG}
    if dictionary_response_etag == DICTIONARY_V6_ETAG:
        assert result == "unchanged"
    else:
        assert result == "failed"
        assert manager.state_path.read_bytes() == before
    _assert_pair(manager, ("current", 9, 6, 3))


def test_signed_but_incompatible_pair_is_rejected(
    tmp_path: Path,
    published_paths: tuple[Path, Path],
    published_pair: tuple[bytes, bytes],
    official_pair: tuple[bytes, bytes],
) -> None:
    config, dictionary = official_pair
    published_config, published_dictionary = published_pair
    manager = _manager(tmp_path, published_paths)
    assert manager.validate_pair(config, dictionary, source="test").config_version == 13
    assert manager.validate_pair(
        published_config, published_dictionary, source="test"
    ).config_version == 9

    with pytest.raises(ConfigValidationError, match="catalog mismatch"):
        manager.validate_pair(config, published_dictionary, source="test")


@pytest.mark.parametrize("tamper", ["metadata", "payload"])
def test_tampered_dictionary_cannot_replace_the_configuration_or_etags(
    tmp_path: Path,
    published_paths: tuple[Path, Path],
    published_pair: tuple[bytes, bytes],
    official_pair: tuple[bytes, bytes],
    tamper: str,
) -> None:
    config, dictionary = official_pair
    document = json.loads(dictionary)
    if tamper == "metadata":
        document["dictionary_version"] = 11
        expected_error = "signature"
    else:
        document["payload"]["active_catalog_id"] = 6
        expected_error = "payload hash"
    tampered = json.dumps(document, ensure_ascii=False, separators=(",", ":")).encode()
    responses = {
        CONFIG_URL: FetchResult(body=config, etag=CONFIG_V13_ETAG),
        DICTIONARY_URL: FetchResult(body=tampered, etag='"untrusted-dictionary"'),
    }
    manager = _manager(tmp_path, published_paths, responses.__getitem__)
    _commit_published(manager, published_pair)
    before = manager.state_path.read_bytes()

    assert manager.check_for_updates() == "failed"
    assert expected_error in manager.last_error
    assert manager.state_path.read_bytes() == before
    _assert_pair(manager, ("current", 9, 6, 3))


def test_dictionary_size_limit_is_enforced(
    tmp_path: Path,
    official_pair: tuple[bytes, bytes],
) -> None:
    config, _dictionary = official_pair
    manager = _manager(
        tmp_path, (BUILTIN / "YKAConfigBuiltin.json", BUILTIN / "YKAC1Dictionary.json")
    )

    with pytest.raises(ConfigValidationError, match="dictionary.*size"):
        manager.validate_pair(config, b" " * (MAX_DICTIONARY_BYTES + 1), source="test")


def test_interrupted_pair_commit_keeps_the_active_pair_and_recovers_on_retry(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    published_paths: tuple[Path, Path],
    published_pair: tuple[bytes, bytes],
    official_pair: tuple[bytes, bytes],
) -> None:
    config, dictionary = official_pair
    responses = {CONFIG_URL: config, DICTIONARY_URL: dictionary}
    manager = _manager(tmp_path, published_paths, responses.__getitem__)
    _commit_published(manager, published_pair)
    before = manager.state_path.read_bytes()
    replace = config_module.os.replace
    interrupted = False

    def interrupt_commit(source: Path, target: Path) -> None:
        nonlocal interrupted
        if target == manager.state_path:
            interrupted = True
            raise OSError("simulated interruption at pair manifest replacement")
        replace(source, target)

    with monkeypatch.context() as patch:
        patch.setattr(config_module.os, "replace", interrupt_commit)
        assert manager.check_for_updates() == "failed"

    assert interrupted
    restarted = _manager(tmp_path, published_paths, responses.__getitem__)
    assert restarted.state_path.read_bytes() == before
    _assert_pair(restarted, ("current", 9, 6, 3))

    assert restarted.check_for_updates() == "activated"
    _assert_pair(restarted, ("current", 13, 10, 7))
    restarted.current_dictionary_path.write_bytes(b"{broken")
    _assert_pair(restarted, ("previous", 9, 6, 3))
    with pytest.raises(ConfigRollbackError, match="rollback"):
        restarted.activate_bytes(published_pair[0], dictionary_raw=published_pair[1])


def test_session_snapshot_stays_a_pair_across_update(
    tmp_path: Path,
    published_paths: tuple[Path, Path],
    official_pair: tuple[bytes, bytes],
) -> None:
    config, dictionary = official_pair
    manager = _manager(
        tmp_path, published_paths, {CONFIG_URL: config, DICTIONARY_URL: dictionary}.__getitem__
    )
    session = manager.load_snapshot()
    assert session is not None
    assert session.dictionary is not None
    assert session.config_version == 9
    assert session.dictionary.dictionary_version == 6
    assert load_compatibility_profile(snapshot=session).catalog_bundle_id == "00000003"

    assert manager.check_for_updates() == "activated"
    _assert_pair(manager, ("current", 13, 10, 7))

    assert session.config_version == 9
    assert session.dictionary.dictionary_version == 6
    assert session.dictionary.catalogs[3] == session.compact_catalog
    assert load_compatibility_profile(snapshot=session).catalog_bundle_id == "00000003"
