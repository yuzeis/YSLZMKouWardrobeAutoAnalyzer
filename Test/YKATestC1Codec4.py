from __future__ import annotations

import json
import random
from pathlib import Path
import zlib

import pytest

import YKACompactCodec as compact
import YKAC1Codec4 as codec


ROOT = Path(__file__).resolve().parents[1]
CATALOG = json.loads((ROOT / "DatAnDict" / "legacy" / "YKACompactCatalog.json").read_text(encoding="utf-8"))


def _rows(catalog: dict, draws: dict[int, int] | None = None,
          backgrounds: list[int] | None = None,
          statuses: list[int] | None = None) -> list[list]:
    draws = draws or {}
    statuses = statuses or [index % catalog["status_count"] for index in range(len(catalog["ordinary"]))]
    rows = [[pool["key"], draws.get(index, 0), statuses[index]]
            for index, pool in enumerate(catalog["ordinary"])]
    if backgrounds is not None:
        rows.extend([[pool["key"], value]
                     for pool, value in zip(catalog["background"], backgrounds)])
    return rows


def _with_crc(raw: bytes) -> bytes:
    crc = zlib.crc32(codec.HEADER_DOMAIN + raw[:5] + raw[9:]) & 0xFFFFFFFF
    return raw[:5] + crc.to_bytes(4, "big") + raw[9:]


def test_catalog_103_all_zero_golden_vector() -> None:
    rows = _rows(CATALOG, backgrounds=[0] * len(CATALOG["background"]),
                 statuses=[0] * len(CATALOG["ordinary"]))
    wire = codec.encode(rows, CATALOG)
    assert wire.hex().upper() == "0000010304FDD3139810FFFC80"
    assert json.loads(codec.decode(wire, CATALOG)) == rows


def test_codec4_random_round_trips_and_max_safe_draw() -> None:
    rng = random.Random(0xC104)
    count = len(CATALOG["ordinary"])
    for _ in range(20):
        statuses = [rng.randrange(CATALOG["status_count"]) for _ in range(count)]
        draws = {i: rng.randrange(1, 80) for i in range(count) if rng.randrange(3) == 0}
        rows = _rows(CATALOG, draws, [rng.randrange(2) for _ in CATALOG["background"]], statuses)
        wire = codec.encode(rows, CATALOG)
        assert wire[4] == codec.CODEC_ID
        assert json.loads(codec.decode(wire, CATALOG)) == rows

    rows = _rows(CATALOG, {0: codec.MAX_SAFE_INTEGER})
    wire = codec.encode(rows, CATALOG)
    assert json.loads(codec.decode(wire, CATALOG)) == rows


def test_codec4_crc_padding_and_rank_rejection() -> None:
    rows = _rows(CATALOG, {0: 1})
    wire, ledger = codec.encode_with_ledger(rows, CATALOG)
    field = next(item for item in ledger if item["name"] == "draw_alphabet_size")
    altered = bytearray(wire)
    offset = 9 * 8 + int(field["start_bit"])
    altered[offset // 8] ^= 1 << (7 - offset % 8)
    with pytest.raises(codec.CodecError):
        codec.decode(_with_crc(bytes(altered)), CATALOG)

    padded = bytearray(wire)
    padded[-1] |= 1
    with pytest.raises(codec.CodecError):
        codec.decode(_with_crc(bytes(padded)), CATALOG)

    broken = bytearray(wire)
    broken[5] ^= 1
    with pytest.raises(codec.CodecError, match="CRC"):
        codec.decode(bytes(broken), CATALOG)


def test_codec4_rank_helpers_reject_out_of_range() -> None:
    with pytest.raises(codec.CodecError):
        codec._unrank_combination(4, 2, 6)
    with pytest.raises(codec.CodecError):
        codec._unrank_histogram(3, 3, 10)
    with pytest.raises(codec.CodecError):
        codec._unrank_sequence([1, 1], 2)


def test_historical_codec_0_to_3_wires_remain_decodable() -> None:
    plain = _rows(CATALOG)
    with_background = _rows(CATALOG, backgrounds=[0] * len(CATALOG["background"]))
    with_draws = _rows(CATALOG, {0: 7})
    both = _rows(CATALOG, {0: 7}, [0] * len(CATALOG["background"]))
    cases = [(plain, 0), (with_background, 1), (with_draws, 2), (both, 3)]
    for rows, codec_id in cases:
        wire = compact._encode_legacy(rows, CATALOG)
        assert wire[4] == codec_id
        assert json.loads(compact.decode(wire, CATALOG)) == rows
