from __future__ import annotations

import json

import pytest

from YKASettings import (
    BackgroundMusic,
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
        "bgm": True,
        "bgm_volume": 5,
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
            "bgm": 1,
            "bgm_volume": 101,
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
        "bgm": True,
        "bgm_volume": 5,
        "language": "en",
    }
    assert json.loads(path.read_text(encoding="utf-8"))["existing"] == "preserved"


def test_invalid_setting_update_does_not_modify_the_document(tmp_path) -> None:
    path = tmp_path / "settings.json"
    save_settings({"language": "zh"}, path)
    with pytest.raises(ValueError, match="invalid setting: sound"):
        save_settings({"language": "en", "sound": "false"}, path)
    assert load_settings(path)["language"] == "zh"


def test_previous_default_volume_uses_5_percent_without_reenabling_music(tmp_path) -> None:
    path = tmp_path / "settings.json"
    path.write_text('{"schema_version":1,"bgm":false,"bgm_volume":25}', encoding="utf-8")
    settings = load_settings(path)
    assert settings["bgm_volume"] == 5
    assert settings["bgm"] is False


def test_background_music_settings_preserve_other_preferences(tmp_path) -> None:
    path = tmp_path / "settings.json"
    save_settings({"bgm": False, "bgm_volume": 50}, path)
    save_settings({"language": "en"}, path)
    with pytest.raises(ValueError):
        save_settings({"bgm_volume": True}, path)
    prefs = load_settings(path)
    assert not prefs["bgm"] and prefs["bgm_volume"] == 50 and prefs["sound"]


def test_music_loops_once_and_volume_updates_in_place(tmp_path, monkeypatch) -> None:
    path = tmp_path / "中文 路径" / "BGM.mp3"
    music = BackgroundMusic(path)
    commands = []
    monkeypatch.setattr(music, "_send", commands.append)
    music.play(5)
    music.play(50)
    music.close()
    music.close()
    assert commands == [
        f'open "{path}" type mpegvideo alias yka_bgm',
        "setaudio yka_bgm volume to 50",
        "play yka_bgm repeat",
        "setaudio yka_bgm volume to 500",
        "close yka_bgm",
    ]


def test_failed_play_releases_device_for_next_attempt(tmp_path, monkeypatch) -> None:
    music = BackgroundMusic(tmp_path / "BGM.mp3")
    commands = []

    def send(command):
        commands.append(command)
        if command.startswith("play "):
            raise OSError("audio unavailable")

    monkeypatch.setattr(music, "_send", send)
    with pytest.raises(OSError, match="audio unavailable"):
        music.play(10)
    assert commands[-1] == "close yka_bgm"
    monkeypatch.setattr(music, "_send", commands.append)
    music.play(10)
    assert commands[-3].startswith("open ")
    music.close()
