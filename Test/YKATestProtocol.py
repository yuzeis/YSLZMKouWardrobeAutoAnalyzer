from __future__ import annotations

from pathlib import Path

from scapy.layers.inet import IP, TCP
from scapy.layers.inet6 import IPv6, IPv6ExtHdrDestOpt
from scapy.layers.l2 import Ether
from scapy.packet import Padding, Raw
from scapy.utils import PcapWriter

from YKAProtocol import (
    TcpSegment,
    _reassemble_segments,
    decode_capture_set,
    decode_server_capture,
)


SERVER = "203.0.113.10"
CLIENT = "192.0.2.20"
SERVER_PORT = 9227
CLIENT_PORT = 50000


def _packet(
    source: str,
    destination: str,
    source_port: int,
    destination_port: int,
    sequence: int,
    flags: str,
    payload: bytes = b"",
):
    packet = IP(src=source, dst=destination) / TCP(
        sport=source_port,
        dport=destination_port,
        seq=sequence,
        flags=flags,
    )
    return packet / Raw(payload) if payload else packet


def _write(path: Path, packets: list[object]) -> None:
    writer = PcapWriter(str(path), sync=True)
    try:
        for packet in packets:
            writer.write(packet)
    finally:
        writer.close()


def test_capture_set_shares_stream_id_across_directions_and_files(
    tmp_path: Path,
) -> None:
    first = tmp_path / "segment-1.pcapng"
    second = tmp_path / "segment-2.pcapng"
    syn = _packet(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, 100, "S")
    _write(first, [syn, syn.copy()])
    _write(
        second,
        [
            _packet(SERVER, CLIENT, SERVER_PORT, CLIENT_PORT, 500, "SA"),
            _packet(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, 101, "PA", b"abc"),
            _packet(SERVER, CLIENT, SERVER_PORT, CLIENT_PORT, 501, "PA", b"def"),
        ],
    )

    server, client, counts = decode_capture_set((first, second))

    assert counts["TCP"] == 5
    assert len(server) == len(client) == 1
    assert server[0].reassembly.stream_id == client[0].reassembly.stream_id
    assert server[0].reassembly.payload == b"def"
    assert client[0].reassembly.payload == b"abc"


def test_capture_set_unwraps_32_bit_tcp_sequence_rollover(tmp_path: Path) -> None:
    capture = tmp_path / "rollover.pcapng"
    _write(
        capture,
        [
            _packet(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, 0xFFFFFFFC, "S"),
            _packet(
                CLIENT,
                SERVER,
                CLIENT_PORT,
                SERVER_PORT,
                0xFFFFFFFD,
                "PA",
                b"abc",
            ),
            _packet(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, 0, "PA", b"defg"),
        ],
    )

    _server, client, _counts = decode_capture_set((capture,))

    assert len(client) == 1
    assert client[0].reassembly.payload == b"abcdefg"
    assert client[0].reassembly.gap_bytes == 0


def test_capture_set_ignores_ethernet_padding_exposed_as_tcp_payload(
    tmp_path: Path,
) -> None:
    capture = tmp_path / "ethernet-padding.pcapng"

    def padded_server_packet(
        sequence: int,
        payload: bytes,
        padding_length: int,
    ) -> object:
        packet = (
            Ether()
            / IP(src=SERVER, dst=CLIENT, len=40 + len(payload))
            / TCP(
                sport=SERVER_PORT,
                dport=CLIENT_PORT,
                seq=sequence,
                flags="PA" if payload else "A",
            )
        )
        if payload:
            packet /= Raw(payload)
        return packet / Padding(b"\xa5" * padding_length)

    _write(
        capture,
        [
            padded_server_packet(500, b"", 6),
            padded_server_packet(500, b"hello", 1),
            padded_server_packet(505, b"world", 1),
        ],
    )

    server, _client, _counts = decode_capture_set((capture,))

    assert len(server) == 1
    assert server[0].reassembly.payload == b"helloworld"
    assert server[0].reassembly.gap_bytes == 0
    assert server[0].reassembly.conflict_bytes == 0


def test_capture_set_skips_packet_with_impossible_tcp_header_length(
    tmp_path: Path,
) -> None:
    capture = tmp_path / "invalid-tcp-header-length.pcapng"
    malformed = (
        Ether()
        / IP(src=SERVER, dst=CLIENT, len=40)
        / TCP(
            sport=SERVER_PORT,
            dport=CLIENT_PORT,
            seq=500,
            flags="A",
            dataofs=15,
        )
        / Padding(b"\xa5" * 6)
    )
    _write(capture, [malformed])

    server, client, counts = decode_capture_set((capture,))

    assert server == ()
    assert client == ()
    assert counts["TCP"] == 1
    assert counts["MalformedTCP"] == 1


def test_capture_set_skips_snaplen_truncated_ipv4_and_ipv6_payloads(
    tmp_path: Path,
) -> None:
    capture = tmp_path / "truncated-ip-payloads.pcapng"
    ipv4 = (
        Ether()
        / IP(src=CLIENT, dst=SERVER, len=50)
        / TCP(sport=CLIENT_PORT, dport=SERVER_PORT, seq=100, flags="PA")
        / Raw(b"short")
    )
    ipv6 = (
        Ether()
        / IPv6(src="2001:db8::20", dst="2001:db8::10", plen=30)
        / TCP(sport=CLIENT_PORT, dport=SERVER_PORT, seq=200, flags="PA")
        / Raw(b"short")
    )
    _write(capture, [ipv4, ipv6])

    server, client, counts = decode_capture_set((capture,))

    assert server == ()
    assert client == ()
    assert counts["TCP"] == 2
    assert counts["MalformedTCP"] == 2


def test_capture_set_uses_ipv6_payload_length_after_extension_headers(
    tmp_path: Path,
) -> None:
    capture = tmp_path / "ipv6-extension-padding.pcapng"
    packet = (
        Ether()
        / IPv6(
            src="2001:db8::10",
            dst="2001:db8::20",
            plen=8 + 20 + 2,
        )
        / IPv6ExtHdrDestOpt()
        / TCP(
            sport=SERVER_PORT,
            dport=CLIENT_PORT,
            seq=500,
            flags="PA",
        )
        / Raw(b"\x01\x00")
        / Padding(b"\xa5" * 4)
    )
    _write(capture, [packet])

    server, _client, counts = decode_capture_set((capture,))

    assert counts["TCP"] == 1
    assert len(server) == 1
    assert server[0].reassembly.payload == b"\x01\x00"
    assert [frame.type_id for frame in server[0].frames] == [1]


def test_capture_set_decodes_only_contiguous_prefix_before_tcp_gap(
    tmp_path: Path,
) -> None:
    capture = tmp_path / "server-gap-after-frame.pcapng"
    _write(
        capture,
        [
            _packet(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, 100, "S"),
            _packet(SERVER, CLIENT, SERVER_PORT, CLIENT_PORT, 500, "SA"),
            _packet(SERVER, CLIENT, SERVER_PORT, CLIENT_PORT, 501, "PA", b"\x01\x00"),
            # Sequence 503 is missing. The later valid-looking frame must not
            # be joined across that gap or included in the decoded prefix.
            _packet(SERVER, CLIENT, SERVER_PORT, CLIENT_PORT, 504, "PA", b"\x01\x00"),
        ],
    )

    server, _client, _counts = decode_capture_set((capture,))

    assert len(server) == 1
    assert [frame.type_id for frame in server[0].frames] == [1]
    assert server[0].reassembly.gap_bytes == 1
    assert server[0].reassembly.payload == b"\x01\x00\x00\x01\x00"
    assert server[0].decode_error == (
        "TCP stream has 1 missing bytes after 2-byte contiguous prefix; "
        "decoded only that prefix"
    )


def test_capture_set_rejects_gap_inside_first_server_frame(
    tmp_path: Path,
) -> None:
    capture = tmp_path / "server-gap-inside-frame.pcapng"
    _write(
        capture,
        [
            _packet(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, 100, "S"),
            _packet(SERVER, CLIENT, SERVER_PORT, CLIENT_PORT, 500, "SA"),
            _packet(SERVER, CLIENT, SERVER_PORT, CLIENT_PORT, 501, "PA", b"\x01\x03a"),
            _packet(SERVER, CLIENT, SERVER_PORT, CLIENT_PORT, 505, "PA", b"c"),
        ],
    )

    server, _client, _counts = decode_capture_set((capture,))

    assert len(server) == 1
    assert server[0].frames == ()
    assert server[0].transport_mode == "unresolved"
    assert server[0].reassembly.gap_bytes == 1
    assert server[0].decode_error == "TCP stream has 1 missing bytes"


def test_capture_set_splits_reconnected_same_tuple_into_generations(
    tmp_path: Path,
) -> None:
    capture = tmp_path / "reconnect.pcapng"
    _write(
        capture,
        [
            _packet(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, 100, "S"),
            _packet(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, 101, "PA", b"a"),
            _packet(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, 102, "FA"),
            _packet(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, 1000, "S"),
            _packet(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, 1001, "PA", b"b"),
        ],
    )

    _server, client, _counts = decode_capture_set((capture,))

    assert [item.reassembly.payload for item in client] == [b"a", b"b"]
    assert [item.reassembly.stream_id for item in client] == [0, 1]


def test_reassembly_fast_path_preserves_gaps_and_overlap_conflicts() -> None:
    result = _reassemble_segments(
        [
            TcpSegment(7, 100, b"abcd"),
            TcpSegment(7, 102, b"cXef"),
            TcpSegment(7, 110, b"z"),
        ]
    )[0]

    assert result.stream_id == 7
    assert result.sequence_start == 100
    assert result.payload == b"abcdef\x00\x00\x00\x00z"
    assert result.segment_count == 3
    assert result.gap_bytes == 4
    assert result.conflict_bytes == 1


def test_server_capture_and_capture_set_share_one_reassembly_core(
    tmp_path: Path,
) -> None:
    capture = tmp_path / "server.pcapng"
    _write(
        capture,
        [
            _packet(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, 100, "S"),
            _packet(SERVER, CLIENT, SERVER_PORT, CLIENT_PORT, 500, "SA"),
            _packet(SERVER, CLIENT, SERVER_PORT, CLIENT_PORT, 501, "PA", b"abc"),
        ],
    )

    direct = decode_server_capture(capture)
    capture_set, _client, _counts = decode_capture_set((capture,))

    assert direct == capture_set


def test_single_sided_fin_keeps_other_direction_in_same_generation(
    tmp_path: Path,
) -> None:
    capture = tmp_path / "half-close.pcapng"
    _write(
        capture,
        [
            _packet(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, 100, "S"),
            _packet(SERVER, CLIENT, SERVER_PORT, CLIENT_PORT, 500, "SA"),
            _packet(SERVER, CLIENT, SERVER_PORT, CLIENT_PORT, 501, "PA", b"a"),
            _packet(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, 101, "PA", b"c"),
            _packet(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, 102, "FA"),
            _packet(SERVER, CLIENT, SERVER_PORT, CLIENT_PORT, 502, "PA", b"b"),
        ],
    )

    server, client, _counts = decode_capture_set((capture,))

    assert len(server) == 1
    assert server[0].reassembly.payload == b"ab"
    assert server[0].reassembly.stream_id == client[0].reassembly.stream_id


def test_single_sided_rst_keeps_opposite_direction_in_generation(
    tmp_path: Path,
) -> None:
    capture = tmp_path / "reset.pcapng"
    _write(
        capture,
        [
            _packet(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, 100, "S"),
            _packet(SERVER, CLIENT, SERVER_PORT, CLIENT_PORT, 500, "SA"),
            _packet(SERVER, CLIENT, SERVER_PORT, CLIENT_PORT, 501, "PA", b"a"),
            _packet(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, 101, "RA"),
            _packet(SERVER, CLIENT, SERVER_PORT, CLIENT_PORT, 502, "PA", b"b"),
        ],
    )

    server, _client, _counts = decode_capture_set((capture,))

    assert [item.reassembly.payload for item in server] == [b"ab"]
    assert [item.reassembly.stream_id for item in server] == [0]


def test_payload_after_rst_on_same_direction_starts_new_generation(
    tmp_path: Path,
) -> None:
    capture = tmp_path / "reset-reuse.pcapng"
    _write(
        capture,
        [
            _packet(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, 100, "S"),
            _packet(SERVER, CLIENT, SERVER_PORT, CLIENT_PORT, 500, "SA"),
            _packet(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, 101, "PA", b"a"),
            _packet(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, 102, "RA"),
            _packet(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, 900, "PA", b"b"),
        ],
    )

    _server, client, _counts = decode_capture_set((capture,))

    assert [item.reassembly.payload for item in client] == [b"a", b"b"]
    assert [item.reassembly.stream_id for item in client] == [0, 1]


def test_syn_after_half_close_starts_new_generation_with_same_sequence(
    tmp_path: Path,
) -> None:
    capture = tmp_path / "same-sequence-reconnect.pcapng"
    _write(
        capture,
        [
            _packet(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, 100, "S"),
            _packet(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, 101, "PA", b"a"),
            _packet(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, 102, "FA"),
            _packet(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, 100, "S"),
            _packet(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, 101, "PA", b"b"),
        ],
    )

    _server, client, _counts = decode_capture_set((capture,))

    assert [item.reassembly.payload for item in client] == [b"a", b"b"]
    assert [item.reassembly.stream_id for item in client] == [0, 1]


def test_closed_tuple_without_syn_starts_generation_and_late_retransmit_stays_old(
    tmp_path: Path,
) -> None:
    capture = tmp_path / "closed-reuse-with-late-retransmit.pcapng"
    _write(
        capture,
        [
            _packet(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, 100, "S"),
            _packet(SERVER, CLIENT, SERVER_PORT, CLIENT_PORT, 500, "SA"),
            _packet(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, 101, "PA", b"old-client"),
            _packet(SERVER, CLIENT, SERVER_PORT, CLIENT_PORT, 501, "PA", b"old-server"),
            _packet(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, 111, "FA"),
            _packet(SERVER, CLIENT, SERVER_PORT, CLIENT_PORT, 511, "FA"),
            # A capture may begin the reused connection after its SYN.
            _packet(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, 101, "PA", b"new-client"),
            _packet(SERVER, CLIENT, SERVER_PORT, CLIENT_PORT, 2000, "PA", b"new-server"),
            # This duplicate belongs to generation 0, not generation 1.
            _packet(SERVER, CLIENT, SERVER_PORT, CLIENT_PORT, 501, "PA", b"old-server"),
        ],
    )

    server, client, _counts = decode_capture_set((capture,))

    assert [item.reassembly.stream_id for item in client] == [0, 1]
    assert [item.reassembly.payload for item in client] == [b"old-client", b"new-client"]
    assert [item.reassembly.stream_id for item in server] == [0, 1]
    assert [item.reassembly.payload for item in server] == [b"old-server", b"new-server"]


def test_internal_gap_packet_from_old_generation_routes_to_history(
    tmp_path: Path,
) -> None:
    capture = tmp_path / "internal-gap-history.pcapng"
    _write(
        capture,
        [
            _packet(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, 1001, "S"),
            _packet(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, 1002, "PA", b"o"),
            _packet(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, 1003, "FA"),
            _packet(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, 1000, "S"),
            _packet(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, 1001, "PA", b"a"),
            _packet(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, 1003, "PA", b"c"),
            _packet(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, 1002, "PA", b"o"),
        ],
    )

    _server, client, _counts = decode_capture_set((capture,))

    assert client[0].reassembly.payload == b"o"
    assert client[1].reassembly.payload == b"a\x00c"
    assert client[1].reassembly.gap_bytes == 1


def test_shared_historical_prefix_with_new_tail_stays_in_active_flow(
    tmp_path: Path,
) -> None:
    capture = tmp_path / "shared-prefix-new-tail.pcapng"
    _write(
        capture,
        [
            _packet(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, 1001, "S"),
            _packet(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, 1002, "PA", b"a"),
            _packet(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, 1003, "FA"),
            _packet(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, 1000, "S"),
            _packet(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, 1001, "PA", b"n"),
            _packet(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, 1002, "PA", b"az"),
        ],
    )

    _server, client, _counts = decode_capture_set((capture,))

    assert client[0].reassembly.payload == b"a"
    assert client[1].reassembly.payload == b"naz"
