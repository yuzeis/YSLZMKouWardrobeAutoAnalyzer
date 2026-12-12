from __future__ import annotations

import json

import pytest

from YKASettings import (
    load_compatibility_mode,
    load_settings,
    save_compatibility_mode,
    save_settings,
)


def test_compatibility_mode_defaults_on_when_missing_or_invalid(tmp_path) -> None:
    path = tmp_path / "settings.json"
    assert load_compatibility_mode(path) is True
    path.write_text("{}", encoding="utf-8")
    assert load_compatibility_mode(path) is True
    path.write_text(json.dumps({"schema_version": 1, "compatibility_mode": "yes"}), encoding="utf-8")
    assert load_compatibility_mode(path) is True


def test_compatibility_mode_persists_boolean_setting(tmp_path) -> None:
    path = tmp_path / "settings.json"
    save_compatibility_mode(False, path)
    assert load_compatibility_mode(path) is False
    save_compatibility_mode(True, path)
    assert load_compatibility_mode(path) is True


def test_compatibility_mode_rejects_non_boolean_save(tmp_path) -> None:
    with pytest.raises(TypeError):
        save_compatibility_mode(1, tmp_path / "settings.json")


def test_load_settings_keeps_valid_legacy_value_and_defaults_invalid_fields(tmp_path) -> None:
    path = tmp_path / "settings.json"
    defaults = {
        "compatibility_mode": True,
        "auto_update": True,
        "sound": True,
        "language": "system",
    }
    assert load_settings(path) == defaults
    path.write_text("{", encoding="utf-8")
    assert load_settings(path) == defaults
    path.write_text(
        json.dumps({
            "schema_version": 1,
            "compatibility_mode": False,
            "auto_update": 0,
            "sound": None,
            "language": "de",
        }),
        encoding="utf-8",
    )
    assert load_settings(path) == dict(defaults, compatibility_mode=False)


def test_partial_and_legacy_saves_keep_other_settings(tmp_path) -> None:
    path = tmp_path / "settings.json"
    path.write_text(
        '{"schema_version": 1, "compatibility_mode": false, "existing": "preserved"}',
        encoding="utf-8",
    )
    save_settings({"auto_update": False, "sound": False, "language": "zh"}, path)
    assert load_compatibility_mode(path) is False
    save_compatibility_mode(True, path)
    save_settings({"language": "en"}, path)
    assert load_settings(path) == {
        "compatibility_mode": True,
        "auto_update": False,
        "sound": False,
        "language": "en",
    }
    assert json.loads(path.read_text(encoding="utf-8"))["existing"] == "preserved"


def test_invalid_setting_update_does_not_modify_the_document(tmp_path) -> None:
    path = tmp_path / "settings.json"
    save_settings({"language": "zh"}, path)
    with pytest.raises(ValueError, match="invalid setting: sound"):
        save_settings({"language": "en", "sound": "false"}, path)
    assert load_settings(path)["language"] == "zh"
