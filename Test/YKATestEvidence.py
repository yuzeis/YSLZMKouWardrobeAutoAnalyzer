from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

import YKAReport
from YKABusiness import _analyze_lottery, _analyze_photo_operate
from YKACompatibility import generic_content_profile
from YKACompatibilityMode import apply_compatibility_mode
from YKAOpcodeResolver import resolve_messages_with_diagnostics
from YKAProtocol import CompactFrame, DecodedClientStream, DecodedServerStream, GameMessage, TcpReassembly


PROFILE = replace(generic_content_profile(), business_opcodes={
    "fashion_info_ack": frozenset({143}), "fashion_info": frozenset({576}),
    "luckydraw_operate_re": frozenset({737}), "photo_operate_re": frozenset({740}),
})
# Known operation 1 rows with an observed amount, and a successful one-draw action.
DRAW_3 = b"\x10\x01\x3a\x04\x08\x07\x28\x03"
DRAW_9 = b"\x10\x01\x3a\x04\x08\x07\x28\x09"
DRAW_ACTION = b"\x10\x02\x18\x00\x20\x07\x28\x01\x32\x02\x63\x02"
SHOT_1074 = b"\x10\x01\x18\x00\x30\x7b\x30\x01\x30\x00\x38\xbd\x05\x38\xbe\x05"
SHOT_EMPTY = b"\x10\x01\x18\x00"


def _server(stream_id: int, *contents: tuple[int, bytes]) -> DecodedServerStream:
    frames = tuple(CompactFrame(index, opcode, len(payload), payload, "plaintext")
                   for index, (opcode, payload) in enumerate(contents))
    return DecodedServerStream(TcpReassembly(stream_id, 0, b"", 1, 0, 0),
                               "plaintext", 0, 0, 0, 0, frames, None, None)


def _client(stream_id: int, account: bytes, *, ack: bool = False) -> DecodedClientStream:
    auth = bytes([len(account)]) + account
    frames = [CompactFrame(0, 3, len(auth), auth, "plaintext")]
    if ack:
        frames.append(CompactFrame(1, 143, 2, b"\x10\x00", "plaintext"))
    return DecodedClientStream(TcpReassembly(stream_id, 0, b"", 1, 0, 0),
                               "plaintext", tuple(frames), None, None)


def test_successful_737_action_stales_one_snapshot_then_new_snapshot_replaces_it() -> None:
    stream = _server(1, (737, DRAW_3), (737, DRAW_ACTION), (737, DRAW_9))
    resolved = resolve_messages_with_diagnostics(stream, PROFILE).messages

    assert [message.resolution_mode for message in resolved] == ["profile", "profile_operation", "profile"]
    stale = _analyze_lottery(list(resolved[:2]))["draw_count"]
    refreshed = _analyze_lottery(list(resolved))["draw_count"]
    assert stale["snapshot_complete"] is True
    assert stale["by_pool_id"] == {"7": 3}
    assert stale["draws_after_snapshot"] == 1
    assert stale["evidence_messages"] == 1
    assert refreshed["by_pool_id"] == {"7": 9}
    assert refreshed["draws_after_snapshot"] == 0
    assert refreshed["evidence_messages"] == 1


@pytest.mark.parametrize("later", [b"\x10\x02\x18\x0c", b"\x10\x02\x28\x01\x32\x01\xff"])
def test_737_failed_draw_and_malformed_result_do_not_update_last_valid_amount(later: bytes) -> None:
    before = GameMessage(737, DRAW_3, 0, "direct")
    after = GameMessage(737, later, 1, "direct")
    draw = _analyze_lottery([before, after])["draw_count"]

    assert draw["by_pool_id"] == {"7": 3}
    assert draw["draws_after_snapshot"] == 0
    assert draw["snapshot_complete"] is (later == b"\x10\x02\x18\x0c")


@pytest.mark.parametrize("suffix", [b"\x38\xbd\x05", b"\x38\xbd\x05\x3a\x02\x08\x09"])
def test_740_field7_needs_correct_wire_type_and_a_complete_triple(suffix: bytes) -> None:
    payload = SHOT_EMPTY + (b"\x30\x7b\x30\x01\x30\x00" if suffix.endswith(b"\x09") else b"") + suffix
    resolved = resolve_messages_with_diagnostics(_server(1, (740, payload)), PROFILE).messages

    assert resolved[0].resolution_mode == "profile_unvalidated"
    assert _analyze_photo_operate(list(resolved))["snapshot_complete"] is False


def test_wrapped_1074_shot_snapshot_is_valid_with_repeated_varint_field7() -> None:
    wrapped = bytes([len(SHOT_1074) + 2]) + (740).to_bytes(2, "little") + SHOT_1074
    resolution = resolve_messages_with_diagnostics(_server(1, (34, wrapped)), PROFILE)
    assert resolution.ambiguous_observed_opcodes == frozenset()
    assert len(resolution.messages) == 1
    assert resolution.messages[0].resolution_mode == "profile"
    shot = _analyze_photo_operate(list(resolution.messages))

    assert shot["snapshot_complete"] is True
    assert shot["owned_tmp_ids"] == [123]


def test_latest_complete_740_snapshot_defines_backgrounds() -> None:
    responses = [GameMessage(740, payload, index, "direct")
                 for index, payload in enumerate((SHOT_1074, SHOT_EMPTY, b"\x10\x02\x18\x00"))]
    shot = _analyze_photo_operate(responses)

    assert shot["owned_tmp_ids"] == []
    assert shot["snapshot_complete"] is True
    assert shot["status"] == "observed_absent"
    assert shot["ignored_frames"] == 2
    assert shot["records"][0]["frame_offset"] == 1


@pytest.mark.parametrize("second_account", [b"100001$test@1", b"200002$test@1"])
def test_reconnect_does_not_fill_selected_wardrobe_with_another_flows_evidence(
    monkeypatch: pytest.MonkeyPatch, second_account: bytes,
) -> None:
    older = _server(1, (576, b"\x12\x04\x08\x2a\x28\x01\x80\x02\x00"))
    newer = _server(2, (737, DRAW_9), (740, SHOT_1074))
    clients = (_client(1, b"100001$test@1", ack=True), _client(2, second_account))
    monkeypatch.setattr(YKAReport, "_analysis_profile", lambda _snapshot: (PROFILE, ""))
    monkeypatch.setattr(YKAReport, "decode_capture_set", lambda *_: ((older, newer), clients, {}))

    protocol, coverage, errors = YKAReport._decode_game_traffic([Path("synthetic.pcapng")])
    strict = {"protocol_decode": protocol, "data_coverage": coverage}
    YKAReport._set_export_verdict(strict)
    projected = apply_compatibility_mode(strict)
    conflicted = second_account != b"100001$test@1"

    assert errors == []
    assert protocol["selected_wardrobe_tcp_stream"] == 1
    assert coverage["wardrobe_presence"]["standard_wardrobe_complete"] is True
    assert coverage["draw_count"]["by_pool_id"] == {}
    assert coverage["shot_src_unlocks"]["records"] == []
    assert strict["account_identity"]["unique_identity_count"] == (2 if conflicted else 1)
    assert ("account_identity_conflicted" in strict["verdict"]["blockers"]) is conflicted
    assert projected["export_allowed"] is not conflicted
