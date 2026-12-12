from __future__ import annotations

from YKABusiness import _analyze_wardrobe, analyze_game_messages
from YKAProtocol import GameMessage


def _varint(value: int) -> bytes:
    out = bytearray()
    while value >= 0x80:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def _field_varint(number: int, value: int) -> bytes:
    return _varint(number << 3) + _varint(value)


def _field_bytes(number: int, payload: bytes) -> bytes:
    return _varint((number << 3) | 2) + _varint(len(payload)) + payload


def _fashion_payload(fashion_id: int, cursor: int) -> bytes:
    detail = _field_varint(1, fashion_id) + _field_varint(5, 1)
    return _field_bytes(2, detail) + _field_varint(32, cursor)


def test_partial_576_without_terminal_cursor_is_exposed_for_compatibility() -> None:
    result = _analyze_wardrobe(
        [
            GameMessage(
                command_id=576,
                payload=_fashion_payload(1001, 7),
                frame_offset=1,
                source="direct",
                capture_id="capture-a",
                stream_id=1,
            )
        ]
    )

    assert result["snapshot_observed"] is False
    assert result["snapshot_complete"] is False
    assert result["compatibility_fashion_count"] == 1
    assert result["compatibility_fashions"][0]["fashion_index"] == 1001
    assert result["compatibility_snapshot_capture_id"] == "capture-a"


def test_compatibility_fashions_do_not_merge_across_tcp_flows() -> None:
    result = _analyze_wardrobe(
        [
            GameMessage(
                command_id=576,
                payload=_fashion_payload(1001, 7),
                frame_offset=1,
                source="direct",
                capture_id="capture-a",
                stream_id=1,
            ),
            GameMessage(
                command_id=576,
                payload=_fashion_payload(2002, 7),
                frame_offset=2,
                source="direct",
                capture_id="capture-b",
                stream_id=2,
            ),
        ]
    )

    assert [item["fashion_index"] for item in result["compatibility_fashions"]] == [2002]
    assert result["compatibility_snapshot_capture_id"] == "capture-b"
    assert result["compatibility_snapshot_stream_id"] == 2


def test_fashion_detail_with_truncated_field_does_not_replace_valid_value() -> None:
    valid = _fashion_payload(1001, 7)
    invalid_detail = _field_varint(1, 1001) + _field_varint(5, 0) + b"\x80"
    invalid = _field_bytes(2, invalid_detail) + _field_varint(32, 7)
    result = _analyze_wardrobe([
        GameMessage(576, valid, 0, "direct", stream_id=1),
        GameMessage(576, invalid, len(valid), "direct", stream_id=1),
    ])

    assert result["snapshot_complete"] is False
    assert result["compatibility_fashions"][0]["ui_owned"] is True


def _photo740_payload(tmp_id: int, count: int) -> bytes:
    # op_type=1, errcode=0, field6 packed triple(tmp_id,count,unlock_time)
    triple = _varint(tmp_id) + _varint(count) + _varint(1)
    return (
        _field_varint(2, 1)
        + _field_varint(3, 0)
        + _field_bytes(6, triple)
    )


def _lottery737_payload(pool_id: int, amount: int) -> bytes:
    pool = _field_varint(1, pool_id) + _field_varint(5, amount)
    return _field_varint(2, 1) + _field_bytes(7, pool)


def test_compatibility_draw_and_shot_evidence_stays_on_wardrobe_flow() -> None:
    wardrobe = GameMessage(
        command_id=576,
        payload=_fashion_payload(1001, 7),
        frame_offset=1,
        source="direct",
        capture_id="capture-a",
        stream_id=1,
    )
    other_flow = [
        GameMessage(
            command_id=737,
            payload=_lottery737_payload(7, 9),
            frame_offset=2,
            source="direct",
            capture_id="capture-b",
            stream_id=2,
        ),
        GameMessage(
            command_id=740,
            payload=_photo740_payload(111, 1),
            frame_offset=3,
            source="direct",
            capture_id="capture-b",
            stream_id=2,
        ),
    ]
    report = analyze_game_messages(
        [wardrobe, *other_flow],
        lottery_catalog={"pool_id_to_key": {"7": "p1"}},
    )
    coverage = report["data_coverage"]
    assert coverage["compatibility_draw_count"]["by_pool_id"] == {}
    assert coverage["compatibility_shot_src_unlocks"]["records"] == []

    same_flow = analyze_game_messages(
        [wardrobe,
         GameMessage(
             command_id=737,
             payload=_lottery737_payload(7, 9),
             frame_offset=2,
             source="direct",
             capture_id="capture-a",
             stream_id=1,
         ),
         GameMessage(
             command_id=740,
             payload=_photo740_payload(111, 1),
             frame_offset=3,
             source="direct",
             capture_id="capture-a",
             stream_id=1,
         )],
        lottery_catalog={"pool_id_to_key": {"7": "p1"}},
    )
    same_coverage = same_flow["data_coverage"]
    assert same_coverage["compatibility_draw_count"]["by_pool_id"] == {"7": 9}
    assert len(same_coverage["compatibility_shot_src_unlocks"]["records"]) == 1
