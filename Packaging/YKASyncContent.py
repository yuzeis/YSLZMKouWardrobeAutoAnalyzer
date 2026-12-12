"""Check or sync the seven PC assets from the signed phone release."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from typing import Sequence


PC_ROOT = Path(__file__).resolve().parents[1]
PHONE_ROOT = PC_ROOT.parent / "YSLZMKouWardrobeAutoAnalyzerPhone"
PHONE_ASSETS = Path("app", "src", "main", "assets", "yka")
CONFIG = "YKAConfigBuiltin.json"
DICTIONARY = "YKAC1Dictionary.json"
TRUST = "YKAConfigTrust.json"
DERIVED_SECTIONS = {
    "YKACompatibilityProfiles.json": "compatibility_profiles",
    "YKACompactCatalog.json": "compact_catalog",
    "YKACompactRegistry.json": "compact_registry",
    "YKAPoolCatalog.json": "pool_catalog",
}
CONTENT_FILES = (*DERIVED_SECTIONS, TRUST, DICTIONARY, CONFIG)

if __name__ == "__main__":
    sys.dont_write_bytecode = True
if not __package__:
    sys.path.insert(0, str(PC_ROOT))

from YKAConfigManager import ConfigManager, ConfigSnapshot
from yka_c2.yka_c2_dictionary import canonical_bytes, parse_document


def _require_forward_move(
    current: ConfigSnapshot,
    release: ConfigSnapshot,
    current_dictionary: bytes,
    release_dictionary: bytes,
) -> None:
    if release.config_version < current.config_version:
        raise ValueError("phone configuration version is older than the PC configuration")
    if (
        release.config_version == current.config_version
        and release.bundle_sha256 != current.bundle_sha256
    ):
        raise ValueError("same configuration version has different signed content")

    if release.dictionary is None or current.dictionary is None:
        raise ValueError("both configuration snapshots must include the signed C2 dictionary")
    new_version = release.dictionary.dictionary_version
    old_version = current.dictionary.dictionary_version
    if new_version < old_version:
        raise ValueError("phone dictionary version is older than the PC dictionary")
    if new_version == old_version and release_dictionary != current_dictionary:
        source = canonical_bytes(parse_document(release_dictionary, "phone dictionary"))
        target = canonical_bytes(parse_document(current_dictionary, "PC dictionary"))
        if source != target:
            raise ValueError("same dictionary version has different signed content")


def _install_assets(
    assets: Path,
    changed: tuple[str, ...],
    release: dict[str, bytes],
    current: dict[str, bytes | None],
) -> None:
    if not changed:
        return
    with TemporaryDirectory(prefix=".yka-sync-", dir=assets) as directory:
        staging = Path(directory)
        for name in changed:
            (staging / name).write_bytes(release[name])
            if current[name] is not None:
                (staging / (name + ".previous")).write_bytes(current[name])

        replaced = []
        try:
            for name in changed:
                (staging / name).replace(assets / name)
                replaced.append(name)
        except OSError:
            for name in reversed(replaced):
                if current[name] is None:
                    (assets / name).unlink()
                else:
                    (staging / (name + ".previous")).replace(assets / name)
            raise


def compare_content(
    phone_root: Path, pc_root: Path, *, sync: bool = False
) -> tuple[ConfigSnapshot, tuple[str, ...]]:
    phone_assets = phone_root / PHONE_ASSETS
    pc_assets = pc_root / "DatAnDict"
    release = {name: (phone_assets / name).read_bytes() for name in CONTENT_FILES}
    published = phone_root / "config"
    for name, path in (
        (CONFIG, published / "latest.json"),
        (DICTIONARY, published / DICTIONARY),
        (TRUST, phone_root / "data" / TRUST),
    ):
        if path.read_bytes() != release[name]:
            raise ValueError(f"{path} differs from the phone's embedded {name}")

    pc_trust = pc_assets / TRUST
    if pc_trust.read_bytes() != release[TRUST]:
        raise ValueError("phone trust differs from the existing PC trust root")

    current_config = (pc_assets / CONFIG).read_bytes()
    current_dictionary = (pc_assets / DICTIONARY).read_bytes()
    manager = ConfigManager(
        builtin_path=pc_assets / CONFIG,
        trust_path=pc_trust,
        dictionary_path=pc_assets / DICTIONARY,
        remote_url="",
    )
    snapshot = manager.validate_pair(
        release[CONFIG], release[DICTIONARY], source="sync", enforce_expiry=True
    )
    if snapshot.dictionary is None or (
        canonical_bytes(snapshot.compact_catalog)
        != canonical_bytes(snapshot.dictionary.active_catalog)
    ):
        raise ValueError("phone configuration catalog must match the signed dictionary's active catalog")
    if (current_config, current_dictionary) != (release[CONFIG], release[DICTIONARY]):
        current_snapshot = manager.validate_pair(
            current_config, current_dictionary, source="sync", enforce_expiry=False
        )
        _require_forward_move(current_snapshot, snapshot, current_dictionary, release[DICTIONARY])
        manager._check_upgrade(snapshot, current_snapshot)

    current = {CONFIG: current_config, DICTIONARY: current_dictionary, TRUST: release[TRUST]}
    for name, section in DERIVED_SECTIONS.items():
        actual = canonical_bytes(parse_document(release[name], name))
        if actual != canonical_bytes(getattr(snapshot, section)):
            raise ValueError(f"phone {name} differs from the signed configuration section {section}")
        try:
            current[name] = (pc_assets / name).read_bytes()
        except FileNotFoundError:
            current[name] = None

    changed = tuple(name for name in CONTENT_FILES if current[name] != release[name])
    if sync:
        _install_assets(pc_assets, changed, release, current)
    return snapshot, changed


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="compare the two apps (default)")
    mode.add_argument("--sync", action="store_true", help="install the validated phone assets in the PC tree")
    parser.add_argument("--phone-root", type=Path, default=PHONE_ROOT)
    parser.add_argument("--pc-root", type=Path, default=PC_ROOT)
    args = parser.parse_args(argv)

    try:
        snapshot, changed = compare_content(args.phone_root, args.pc_root, sync=args.sync)
    except (OSError, ValueError) as error:
        print(f"CHECK FAIL: {error}", file=sys.stderr)
        return 1

    if changed:
        names = ", ".join(changed)
        if not args.sync:
            print(f"CHECK FAIL: PC assets differ: {names}", file=sys.stderr)
            return 1
        print(f"SYNC OK: {names}")

    dictionary = snapshot.dictionary
    print(
        f"CHECK OK config_version={snapshot.config_version} "
        f"dictionary_version={dictionary.dictionary_version} "
        f"catalog_id={dictionary.active_catalog_id}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
