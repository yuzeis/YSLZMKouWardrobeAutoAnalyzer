from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import struct
import zipfile

import pytest

from Packaging.YKABuildGiteeTree import (
    BuildOptions,
    ConfigManager,
    MAX_GIT_FILE_BYTES,
    TreeBuildError,
    build_tree,
)


GENERATED_AT = datetime(2027, 1, 1, tzinfo=timezone.utc)
SIGNED_ASSETS = Path(__file__).resolve().parents[1] / "DatAnDict"
DICTIONARY = "YKAC1Dictionary.json"


def _write(path: Path, value: str | bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(value, bytes):
        path.write_bytes(value)
    else:
        path.write_text(value, encoding="utf-8", newline="\n")
    return path


def _fixture_roots(tmp_path: Path) -> tuple[Path, Path, Path]:
    pc_root = tmp_path / "pc"
    android_root = tmp_path / "android"
    config_path = pc_root / "DatAnDict" / "YKAConfigBuiltin.json"
    _write(pc_root / "LICENSE", "GNU GENERAL PUBLIC LICENSE Version 2\n")
    _write(pc_root / "README.md", "# Fixture\n")
    _write(pc_root / "THIRD_PARTY_NOTICES.md", "Scapy | GPL-2.0-only\n")
    _write(pc_root / "YKAApp.py", "def main():\n    return 0\n")
    _write(
        pc_root / "YKAConfigManager.py",
        "def load_config():\n    return {}\n",
    )
    _write(pc_root / "YKAReport.py", "def render():\n    return {}\n")
    _write(pc_root / "YKARequirementsLock.txt", "scapy==2.7.0\n")
    _write(pc_root / "Docs" / "guide.md", "# Guide\n")
    _write(
        pc_root / "Packaging" / "YSLZMKouWardrobeAutoAnalyzer.spec",
        "name = 'fixture'\n",
    )
    _write(
        pc_root / "Test" / "YKATestConfigManager.py",
        "def test_fixture_config_manager():\n    assert True\n",
    )

    _write(android_root / "COPYING", "GNU GENERAL PUBLIC LICENSE Version 3\n")
    _write(android_root / "THIRD_PARTY_NOTICES.md", "Fixture notices\n")
    _write(android_root / "UPSTREAM.md", "Fixture upstream\n")
    _write(android_root / "build.gradle", "// fixture\n")
    _write(android_root / "gradle.properties", "fixture=true\n")
    _write(android_root / "gradlew", "#!/bin/sh\n")
    _write(android_root / "gradlew.bat", "@echo off\r\n")
    _write(android_root / "settings.gradle", "include ':app'\n")
    _write(android_root / "app" / "build.gradle", "// fixture\n")
    _write(
        android_root / "app" / "src" / "main" / "AndroidManifest.xml",
        "<manifest package=\"fixture.safe\" />\n",
    )
    _write(
        android_root
        / "app"
        / "src"
        / "main"
        / "java"
        / "fixture"
        / "CaptureService.java",
        "package fixture;\npublic final class CaptureService {}\n",
    )
    asset_root = android_root / "app" / "src" / "main" / "assets" / "yka"
    for name in (config_path.name, "YKAConfigTrust.json", DICTIONARY):
        raw = (SIGNED_ASSETS / name).read_bytes()
        _write(config_path.parent / name, raw)
        _write(asset_root / name, raw)
    return pc_root, android_root, config_path


def _release_apk(path: Path, *, debug: bool = False) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as archive:
        certificate = b"Android Debug" if debug else b"YKA Release Certificate"
        archive.writestr("META-INF/CERT.RSA", certificate)
        archive.writestr("classes.dex", b"dex\nfixture")
    return path


def _signed_pe(path: Path, *, signed: bool = True) -> Path:
    data = bytearray(512)
    data[:2] = b"MZ"
    pe_offset = 0x80
    struct.pack_into("<I", data, 0x3C, pe_offset)
    data[pe_offset : pe_offset + 4] = b"PE\0\0"
    file_header = pe_offset + 4
    struct.pack_into("<H", data, file_header, 0x8664)
    struct.pack_into("<H", data, file_header + 16, 224)
    optional = file_header + 20
    struct.pack_into("<H", data, optional, 0x10B)
    if signed:
        struct.pack_into("<II", data, optional + 96 + (4 * 8), 400, 16)
        struct.pack_into("<IHH", data, 400, 16, 0x0200, 0x0002)
    return _write(path, bytes(data))


def _options(
    *,
    pc_root: Path,
    android_root: Path,
    config_path: Path,
    output: Path,
    artifacts: tuple[Path, ...] = (),
    strict: bool = False,
) -> BuildOptions:
    return BuildOptions(
        pc_root=pc_root,
        android_root=android_root,
        config_source=config_path,
        output=output,
        release_id="fixture-release",
        artifacts=artifacts,
        strict_release=strict,
        generated_at=GENERATED_AT,
    )


def _issue_codes(error: TreeBuildError) -> set[str]:
    return {issue.code for issue in error.issues}


def test_builds_exact_source_config_and_release_shape_without_binaries(
    tmp_path: Path,
) -> None:
    pc_root, android_root, config_path = _fixture_roots(tmp_path)
    _write(pc_root / "Build" / "private.exe", b"not selected")
    _write(android_root / "evidence" / "capture.pcapng", b"not selected")
    _write(android_root / ".gradle-local" / "cache.bin", b"not selected")
    _write(
        android_root
        / "app"
        / "src"
        / "main"
        / "jni"
        / "tests"
        / "pcap"
        / "fixture.pcap",
        b"not selected",
    )
    apk = _release_apk(tmp_path / "artifacts" / "fixture-release.apk")
    exe = _signed_pe(tmp_path / "artifacts" / "fixture-release.exe")
    output = tmp_path / "publication"

    result = build_tree(
        _options(
            pc_root=pc_root,
            android_root=android_root,
            config_path=config_path,
            output=output,
            artifacts=(apk, exe),
        )
    )

    assert result["artifact_count"] == 2
    assert (output / "src" / "pc" / "YKAApp.py").is_file()
    assert (output / "src" / "pc" / "YKAConfigManager.py").is_file()
    assert (
        output / "src" / "pc" / "Test" / "YKATestConfigManager.py"
    ).is_file()
    assert (
        output
        / "src"
        / "android"
        / "app"
        / "src"
        / "main"
        / "AndroidManifest.xml"
    ).is_file()
    assert (output / "config" / "latest.json").read_bytes() == config_path.read_bytes()
    dictionary = config_path.with_name(DICTIONARY).read_bytes()
    assert (output / "config" / DICTIONARY).read_bytes() == dictionary
    assert {path.name for path in (output / "release").iterdir()} == {
        "index.json",
        "SHA256SUMS.txt",
    }
    assert not list(output.rglob("*.apk"))
    assert not list(output.rglob("*.exe"))
    assert not list(output.rglob("*.pcap*"))

    index = json.loads((output / "release" / "index.json").read_text())
    dictionary_document = json.loads(dictionary)
    assert index["dictionary"] == {
        "path": f"config/{DICTIONARY}",
        "dictionary_id": dictionary_document["dictionary_id"],
        "dictionary_version": dictionary_document["dictionary_version"],
        "bytes": len(dictionary),
        "sha256": hashlib.sha256(dictionary).hexdigest().upper(),
    }
    assert [item["name"] for item in index["artifacts"]] == [
        "fixture-release.apk",
        "fixture-release.exe",
    ]
    assert all(
        item["delivery"] == "gitee-release-attachment"
        for item in index["artifacts"]
    )
    sums = (output / "release" / "SHA256SUMS.txt").read_text()
    assert hashlib.sha256(apk.read_bytes()).hexdigest().upper() in sums
    assert hashlib.sha256(exe.read_bytes()).hexdigest().upper() in sums


def test_allowlists_explicit_pc_release_files_without_user_files(tmp_path: Path) -> None:
    pc_root, android_root, config_path = _fixture_roots(tmp_path)
    allowlisted = (
        "SEA_README.md",
        "YKAC2.py",
        "YKADiagnostics.py",
        "YKAExport.py",
        "YKALanguage.py",
        "DatAnDict/YKAPoolCatalogSEA.json",
        "DatAnDict/legacy/YKAC1Dictionary.json",
        "DatAnDict/legacy/YKACompactCatalog.json",
        "DatAnDict/legacy/YKACompactRegistry.json",
        "DatAnDict/legacy/YKACompatibilityProfiles.json",
        "DatAnDict/legacy/YKAConfigBuiltin.json",
        "DatAnDict/legacy/YKAConfigTrust.json",
        "DatAnDict/legacy/YKAPoolCatalog.json",
        "Packaging/YKASyncContent.py",
        "Test/YKATestC2.py",
        "Test/YKATestConfigPairs.py",
        "Test/YKATestDiagnostics.py",
        "Test/YKATestEvidence.py",
        "Test/YKATestExport.py",
        "Test/YKATestLanguage.py",
        "Test/YKATestSyncContent.py",
        "Test/c2_vectors/catalog7.json",
        "Test/c2_vectors/S1.canonical.json",
        "Test/c2_vectors/S2.canonical.json",
        "Test/c2_vectors/S3.canonical.json",
        "Test/c2_vectors/S4.canonical.json",
        "Test/c2_vectors/S5.canonical.json",
        "Test/c2_vectors/vectors.json",
        "yka_c2/__init__.py",
        "yka_c2/yka_c2.py",
        "yka_c2/yka_c2_codec.py",
        "yka_c2/yka_c2_dictionary.py",
        "yka_c2/yka_c2_f2.py",
        "yka_c2/yka_c2_rc.py",
    )
    local_files = (
        "personal-notes.md",
        "DatAnDict/user.json",
        "DatAnDict/legacy/user.json",
        "Packaging/personal.py",
        "Test/YKATestLocal.py",
        "Test/c2_vectors/user.json",
        "yka_c2/personal.py",
    )
    for name in (*allowlisted, *local_files):
        _write(pc_root / name, "fixture\n")

    output = tmp_path / "publication"
    build_tree(_options(
        pc_root=pc_root, android_root=android_root, config_path=config_path, output=output
    ))

    published_pc = output / "src" / "pc"
    assert all((published_pc / name).read_text() == "fixture\n" for name in allowlisted)
    assert all(not (published_pc / name).exists() for name in local_files)


def test_accepts_an_existing_empty_output_directory(tmp_path: Path) -> None:
    pc_root, android_root, config_path = _fixture_roots(tmp_path)
    output = tmp_path / "publication"
    output.mkdir()

    build_tree(
        _options(
            pc_root=pc_root,
            android_root=android_root,
            config_path=config_path,
            output=output,
        )
    )

    assert (output / "release" / "index.json").is_file()


def test_rejects_config_without_compact_registry(tmp_path: Path) -> None:
    pc_root, android_root, config_path = _fixture_roots(tmp_path)
    incomplete = json.loads(config_path.read_bytes())
    incomplete.pop("compact_registry")
    _write(
        config_path,
        json.dumps(incomplete, ensure_ascii=False, indent=2) + "\n",
    )

    with pytest.raises(TreeBuildError) as caught:
        build_tree(
            _options(
                pc_root=pc_root,
                android_root=android_root,
                config_path=config_path,
                output=tmp_path / "publication",
            )
        )

    assert "CONFIG_MISSING_REQUIRED_FIELDS" in _issue_codes(caught.value)
    assert not (tmp_path / "publication").exists()


@pytest.mark.parametrize("missing", (False, True))
def test_rejects_invalid_or_missing_signed_dictionary(tmp_path: Path, missing: bool) -> None:
    pc_root, android_root, builtin = _fixture_roots(tmp_path)
    config_path = _write(tmp_path / "release" / "latest.json", builtin.read_bytes())
    if not missing:
        dictionary = json.loads(builtin.with_name(DICTIONARY).read_bytes())
        signature = dictionary["signature"]
        value = signature["value"]
        signature["value"] = ("A" if value[0] != "A" else "B") + value[1:]
        _write(config_path.with_name(DICTIONARY), json.dumps(dictionary, ensure_ascii=False))
    output = tmp_path / "publication"

    with pytest.raises(TreeBuildError) as caught:
        build_tree(_options(
            pc_root=pc_root, android_root=android_root, config_path=config_path, output=output
        ))

    expected = "DICTIONARY_SOURCE_MISSING" if missing else "CONFIG_PAIR_INVALID"
    assert _issue_codes(caught.value) == {expected}
    assert not output.exists()


@pytest.mark.parametrize("expected", ("CONFIG_PAIR_ROLLBACK", "CONFIG_ACTIVE_CATALOG_MISMATCH"))
def test_rejects_a_stale_signed_release_pair(tmp_path, monkeypatch, expected) -> None:
    pc_root, android_root, builtin = _fixture_roots(tmp_path)
    config_path = _write(tmp_path / "release" / "latest.json", builtin.read_bytes())
    dictionary = builtin.with_name(DICTIONARY).read_bytes()
    _write(config_path.with_name(DICTIONARY), b"\n" + dictionary)

    validate_pair = ConfigManager.validate_pair

    def validate_with_stale_release_dictionary(self, raw, dictionary_raw, **kwargs):
        pair = validate_pair(self, raw, dictionary_raw, **kwargs)
        if dictionary_raw == dictionary:
            return pair
        current = pair.dictionary
        if expected == "CONFIG_PAIR_ROLLBACK":
            stale = replace(current, dictionary_version=current.dictionary_version - 1)
        else:
            older_catalog = next(key for key in current.catalogs if key != current.active_catalog_id)
            stale = replace(current, active_catalog_id=older_catalog)
        return replace(pair, dictionary=stale)

    monkeypatch.setattr(ConfigManager, "validate_pair", validate_with_stale_release_dictionary)
    output = tmp_path / "publication"

    with pytest.raises(TreeBuildError) as caught:
        build_tree(_options(
            pc_root=pc_root, android_root=android_root, config_path=config_path, output=output
        ))

    assert _issue_codes(caught.value) == {expected}
    assert not output.exists()


def test_rejects_a_nonempty_output_without_touching_it(tmp_path: Path) -> None:
    pc_root, android_root, config_path = _fixture_roots(tmp_path)
    output = tmp_path / "publication"
    marker = _write(output / "keep.txt", "keep\n")

    with pytest.raises(TreeBuildError) as caught:
        build_tree(
            _options(
                pc_root=pc_root,
                android_root=android_root,
                config_path=config_path,
                output=output,
            )
        )

    assert "OUTPUT_NOT_EMPTY_DIRECTORY" in _issue_codes(caught.value)
    assert marker.read_text() == "keep\n"


@pytest.mark.parametrize(
    ("content", "expected_code"),
    [
        ("phone=" + "156" + "000" + "00000", "SUSPECTED_PHONE_NUMBER"),
        (
            "identity=" + "765" + "4321" + "$zulong@1091",
            "SUSPECTED_ACCOUNT_ID",
        ),
        (
            "api_" + "key = \"" + ("s" * 24) + "\"",
            "SUSPECTED_SECRET",
        ),
        (
            "token=" + "ghp" + "_" + ("A" * 24),
            "SUSPECTED_ACCESS_TOKEN",
        ),
        (
            "https://" + "name:" + "credential" + "@example.invalid/path",
            "CREDENTIAL_URL",
        ),
        (
            "path=" + "C:" + "\\Users\\fixture\\capture.bin",
            "ABSOLUTE_LOCAL_PATH",
        ),
        (
            "-----BEGIN " + "PRIVATE KEY-----",
            "PRIVATE_KEY_CONTENT",
        ),
    ],
)
def test_selected_sensitive_content_fails_closed(
    tmp_path: Path,
    content: str,
    expected_code: str,
) -> None:
    pc_root, android_root, config_path = _fixture_roots(tmp_path)
    _write(pc_root / "README.md", content + "\n")

    with pytest.raises(TreeBuildError) as caught:
        build_tree(
            _options(
                pc_root=pc_root,
                android_root=android_root,
                config_path=config_path,
                output=tmp_path / "publication",
            )
        )

    assert expected_code in _issue_codes(caught.value)
    assert not (tmp_path / "publication").exists()


def test_selected_file_over_50_mib_fails_before_copy(tmp_path: Path) -> None:
    pc_root, android_root, config_path = _fixture_roots(tmp_path)
    large = pc_root / "Docs" / "large.md"
    large.parent.mkdir(parents=True, exist_ok=True)
    with large.open("wb") as stream:
        stream.truncate(MAX_GIT_FILE_BYTES + 1)

    with pytest.raises(TreeBuildError) as caught:
        build_tree(
            _options(
                pc_root=pc_root,
                android_root=android_root,
                config_path=config_path,
                output=tmp_path / "publication",
            )
        )

    assert "GIT_FILE_OVER_50_MIB" in _issue_codes(caught.value)
    assert not (tmp_path / "publication").exists()


def test_strict_release_accepts_clean_fixture_and_release_signing(
    tmp_path: Path,
) -> None:
    pc_root, android_root, config_path = _fixture_roots(tmp_path)
    apk = _release_apk(tmp_path / "artifacts" / "fixture-release.apk")
    exe = _signed_pe(tmp_path / "artifacts" / "fixture-release.exe")
    output = tmp_path / "publication"

    result = build_tree(
        _options(
            pc_root=pc_root,
            android_root=android_root,
            config_path=config_path,
            output=output,
            artifacts=(apk, exe),
            strict=True,
        )
    )

    assert result["strict_release"] is True
    index = json.loads((output / "release" / "index.json").read_text())
    assert index["strict_release"] is True


def test_strict_release_aggregates_current_class_blockers(tmp_path: Path) -> None:
    pc_root, android_root, config_path = _fixture_roots(tmp_path)
    _write(pc_root / "LICENSE", "GNU AFFERO GENERAL PUBLIC LICENSE Version 3\n")
    (android_root / "THIRD_PARTY_NOTICES.md").unlink()
    android_assets = android_root / "app" / "src" / "main" / "assets" / "yka"
    _write(android_assets / DICTIONARY, b"\n" + config_path.with_name(DICTIONARY).read_bytes())
    _write(android_assets / "YKAConfigTrust.json", b"{}")
    _write(
        android_root
        / "app"
        / "src"
        / "main"
        / "res"
        / "values"
        / "strings.xml",
        "<resources><string name=\"license\">"
        "GNU Affero General Public License"
        "</string></resources>\n",
    )
    _write(
        android_root / "ICONS_LICENSE" / "app_icon" / "Attribution.txt",
        "Icon from Freepik; Attribution-NonCommercial\n",
    )
    _write(
        android_root
        / "app"
        / "src"
        / "main"
        / "res"
        / "raw"
        / "capture.ogg",
        b"OggSfixture",
    )
    apk = _release_apk(
        tmp_path / "artifacts" / "fixture-debug.apk",
        debug=True,
    )
    exe = _signed_pe(
        tmp_path / "artifacts" / "fixture-release.exe",
        signed=False,
    )

    with pytest.raises(TreeBuildError) as caught:
        build_tree(
            _options(
                pc_root=pc_root,
                android_root=android_root,
                config_path=config_path,
                output=tmp_path / "publication",
                artifacts=(apk, exe),
                strict=True,
            )
        )

    assert {
        "PC_AGPL_SCAPY_GPL2_ONLY_CONFLICT",
        "ANDROID_THIRD_PARTY_NOTICES_MISSING",
        "ANDROID_LICENSE_DECLARATIONS_MIXED",
        "ANDROID_NONCOMMERCIAL_ICON_ASSET",
        "ANDROID_AUDIO_LICENSE_MISSING",
        "ANDROID_DEBUG_SIGNING_BLOCKED",
        "WINDOWS_AUTHENTICODE_MISSING",
        "ANDROID_BUILTIN_DICTIONARY_MISMATCH",
        "ANDROID_BUILTIN_TRUST_MISMATCH",
    }.issubset(_issue_codes(caught.value))
    assert not (tmp_path / "publication").exists()
