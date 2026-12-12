from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import threading
import time
from collections import Counter, defaultdict
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from uuid import uuid4

from YKABusiness import (
    GP_ACTIVE_FASHION,
    GP_DIY_FASHION_DATA,
    GP_FASHION_EXPIRE,
    GP_FASHION_INFO_ACK,
    GP_FASHION_INFO,
    GP_FASHION_OBTAIN_SUIT,
    GP_FASHION_RENEW,
    GP_LUCKYDRAW_OPERATE_RE,
    GP_PHOTO_INFO,
    GP_PHOTO_OPERATE_RE,
    TARGET_GAME_MESSAGE_IDS,
    analyze_game_messages,
)
from YKACompatibility import (
    SignedConfigurationUnavailable,
    generic_content_profile,
    load_compatibility_profile,
)
from YKAConfigManager import ConfigSnapshot, load_config_snapshot_or_none
from YKACompatibilityMode import has_wardrobe_evidence, report_blockers
from YKAOpcodeResolver import (
    enforce_capture_mapping_consistency,
    resolve_messages_with_diagnostics,
)
from YKACatalog import CatalogDecodeError, load_fashion_catalog
from YKACore import (
    RUNTIME_DIR,
    SESSIONS_DIR,
    atomic_write_json,
    now_iso,
    read_json,
)
from YKAProtocol import (
    PartialCompactFrame,
    ProtocolDecodeError,
    count_capture_protocols,
    decode_capture_set,
    iter_game_messages,
    parse_protobuf,
    protobuf_varints,
    read_compact_uint,
)


WARDROBE_GAME_MESSAGE_IDS = {
    GP_FASHION_INFO,
    GP_ACTIVE_FASHION,
    GP_FASHION_EXPIRE,
    GP_FASHION_RENEW,
    GP_DIY_FASHION_DATA,
    GP_FASHION_OBTAIN_SUIT,
}

REPORT_FILENAME = "report.json"
_ACCOUNT_IDENTITY = re.compile(rb"[1-9][0-9]{5,14}\$[A-Za-z0-9_-]{1,32}@[1-9][0-9]{0,9}")
WECHAT_EXPORT_FILENAME = "wechat-export.json"
CAPTURE_CLEANUP_FILENAME = "capture-cleanup.json"
_REPORT_BUILD_LOCK = threading.Lock()
_LIVE_CAPTURE_STATES = frozenset({"waiting_for_game", "capturing"})
_FINAL_REPORT_BLOCKED_STATES = frozenset(
    {
        "starting_capture",
        "waiting_for_game",
        "capturing",
        "draining_capture",
        "analyzing",
        "stop_pending",
    }
)


class LiveReportSuperseded(RuntimeError):
    """The capture changed while a live report was being decoded."""


@contextmanager
def _session_report_lock(session_dir: Path):
    """Serialize live/final report publication across GUI processes."""
    lock_path = session_dir / ".report.lock"
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    stream = lock_path.open("a+b")
    locked = False
    try:
        stream.seek(0, os.SEEK_END)
        if stream.tell() == 0:
            stream.write(b"\0")
            stream.flush()
        stream.seek(0)
        if os.name == "nt":
            import msvcrt

            deadline = time.monotonic() + 60.0
            while True:
                try:
                    msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
                    break
                except OSError as error:
                    if time.monotonic() >= deadline:
                        raise TimeoutError("等待会话报告发布锁超时") from error
                    time.sleep(0.05)
        else:
            import fcntl

            fcntl.flock(stream.fileno(), fcntl.LOCK_EX)
        locked = True
        yield
    finally:
        if locked:
            stream.seek(0)
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(stream.fileno(), fcntl.LOCK_UN)
        stream.close()


def _read_events(path: Path) -> tuple[list[dict[str, Any]], int]:
    events: list[dict[str, Any]] = []
    parse_errors = 0
    if not path.exists():
        return events, parse_errors
    with path.open("r", encoding="utf-8", errors="replace") as stream:
        for line in stream:
            try:
                value = json.loads(line)
            except json.JSONDecodeError:
                parse_errors += 1
                continue
            if isinstance(value, dict):
                events.append(value)
    return events, parse_errors


def _analysis_profile(
    config_snapshot: ConfigSnapshot | None,
):
    try:
        return load_compatibility_profile(snapshot=config_snapshot), ""
    except SignedConfigurationUnavailable as error:
        return generic_content_profile(), str(error)


def _protocol_counts(
    pcap_files: list[Path],
    config_snapshot: ConfigSnapshot | None = None,
) -> tuple[Counter[str], list[str]]:
    if not pcap_files:
        return Counter(), []
    try:
        profile, _generic_reason = _analysis_profile(config_snapshot)
        return count_capture_protocols(pcap_files, profile), []
    except ProtocolDecodeError as error:
        return Counter(), [str(error)]


def _partial_gamedata_command(
    partial: PartialCompactFrame,
) -> int | None:
    if partial.type_id != 34:
        return None
    try:
        data_length, payload_offset = read_compact_uint(partial.payload, 0)
    except (EOFError, ProtocolDecodeError):
        return None
    if data_length < 2:
        return None
    if payload_offset + data_length != partial.declared_length:
        return None
    command_end = payload_offset + 2
    if command_end > len(partial.payload):
        return None
    return int.from_bytes(partial.payload[payload_offset:command_end], "little")


def _account_identity(client_streams, authentication_types: frozenset[int]) -> dict[str, Any]:
    observations = []
    for stream in client_streams:
        for frame in stream.frames:
            if frame.type_id not in authentication_types:
                continue
            try:
                size, start = read_compact_uint(frame.payload, 0)
            except (EOFError, ProtocolDecodeError):
                continue
            identity = frame.payload[start:start + size]
            if len(identity) == size and _ACCOUNT_IDENTITY.fullmatch(identity):
                observations.append(identity)
    identities = set(observations)
    status = ("conflict" if len(identities) > 1 else
              "observed_present" if identities else "observed_absent")
    return {
        "status": status,
        "observation_count": len(observations),
        "unique_identity_count": len(identities),
    }


def _set_export_verdict(report: dict[str, Any]) -> None:
    protocol = report["protocol_decode"]
    identity = protocol.get("account_identity", {"status": "observed_absent"})
    report["account_identity"] = identity
    blockers = report_blockers(report)
    if not has_wardrobe_evidence(report):
        blockers.append("wardrobe_evidence_unavailable")
    coverage = report["data_coverage"]
    limitations = []
    if identity.get("status") != "observed_present" and "account_identity_conflicted" not in blockers:
        limitations.append("account_identity_unobserved")
    if not coverage.get("photo_info", {}).get("completeness"):
        limitations.append("photo_snapshot_incomplete")
    if protocol.get("recoverable_trailing_truncation_streams"):
        limitations.append("capture_ended_mid_mppc_tail_after_complete_frames")
    status = {
        "decode_error": "unreadable",
        "unobserved": "not_triggered",
    }.get(protocol.get("status"), "partial" if blockers else "readable")
    report["analysis_status"] = status
    report["export_allowed"] = not blockers
    report["verdict"] = {
        "status": status,
        "blockers": blockers,
        "limitations": limitations,
        "data_quality": "REPORT_ONLY" if blockers else "DEGRADED_SAFE" if limitations else "COMPLETE",
        "export_policy": "REPORT_ONLY" if blockers else "SAFE_DEGRADED" if limitations else "FULL",
    }


def _select_wardrobe_flow(streams, client_streams, messages, client_messages) -> int | None:
    validated = {"profile", "content_fallback"}
    server_by_flow = defaultdict(list)
    client_by_flow = defaultdict(list)
    for message in messages:
        server_by_flow[message.stream_id].append(message)
    for message in client_messages:
        client_by_flow[message.stream_id].append(message)
    clients = {stream.reassembly.stream_id: stream for stream in client_streams}
    scores = []
    for server in streams:
        stream_id = server.reassembly.stream_id
        frames = server_by_flow[stream_id]
        wardrobe = [message for message in frames if message.command_id == GP_FASHION_INFO
                    and message.resolution_mode in validated]
        if not wardrobe:
            continue
        terminal = any(protobuf_varints(parse_protobuf(message.payload), 32) == (0,)
                       for message in wardrobe)
        ack = any(message.command_id == GP_FASHION_INFO_ACK and message.resolution_mode in validated
                  and protobuf_varints(parse_protobuf(message.payload), 2) == (0,)
                  for message in client_by_flow[stream_id])
        last_draw = next((message for message in reversed(frames)
                          if message.command_id == GP_LUCKYDRAW_OPERATE_RE and message.resolution_mode
                          not in {"profile_ignored_error", "profile_recovered"}), None)
        last_shot = next((message for message in reversed(frames)
                          if message.command_id == GP_PHOTO_OPERATE_RE and message.resolution_mode
                          not in {"profile_ignored_error", "profile_recovered", "profile_operation"}), None)
        draw = last_draw is not None and last_draw.resolution_mode in validated
        shot = last_shot is not None and last_shot.resolution_mode in validated
        failed = bool(server.decode_error and not server.recoverable_trailing_truncation)
        partial = bool(server.partial_frame and not server.recoverable_trailing_truncation)
        client = clients.get(stream_id)
        if client is not None:
            failed |= bool(client.decode_error)
            partial |= bool(client.partial_frame)
        quality = (1_000_000 * (terminal and ack and draw and shot and not failed and not partial)
                   + 100_000 * terminal + 50_000 * ack + 25_000 * (draw + shot)
                   + 10_000 * (not failed) + 10_000 * (not partial))
        for command in (GP_PHOTO_INFO, GP_DIY_FASHION_DATA):
            if any(message.command_id == command for message in frames):
                quality += 1_000
        last_payload = max((span.capture_order for stream in (server, client) if stream is not None
                            for span in stream.reassembly.segment_spans), default=0)
        scores.append((quality, last_payload, stream_id))
    return max(scores)[2] if scores else None


def _decode_game_traffic(
    pcap_files: list[Path],
    config_snapshot: ConfigSnapshot | None = None,
) -> tuple[dict[str, Any], dict[str, Any], list[str]]:
    outer_counts: Counter[int] = Counter()
    streams_summary: list[dict[str, Any]] = []
    partial_frames: list[dict[str, Any]] = []
    messages = []
    errors: list[str] = []
    partial_targets: list[tuple[str, int, int | None]] = []
    candidate_message_counts: Counter[int] = Counter()
    direct_message_counts: Counter[int] = Counter()
    client_outer_counts: Counter[int] = Counter()
    client_candidate_counts: Counter[int] = Counter()
    client_streams_summary: list[dict[str, Any]] = []
    client_messages_all = []
    wardrobe_ack_cursors: dict[tuple[str, int], list[int]] = defaultdict(list)
    ambiguities_by_flow: dict[int, set[int]] = defaultdict(set)

    source_pcaps = list(pcap_files)
    source_paths = [str(path) for path in source_pcaps]
    pcap_label = source_paths[0] if len(source_paths) == 1 else f"<capture set: {len(source_paths)} files>"
    identity_source = "\0".join(str(path.resolve()) for path in source_pcaps)
    capture_id = "capture-set:" + hashlib.sha256(identity_source.encode("utf-8")).hexdigest()[:16]
    compatibility_profile: dict[str, Any] | None = None
    profile, generic_reason = _analysis_profile(config_snapshot)
    generic_fallback = bool(generic_reason)
    compatibility_profile = {
        "profile_id": profile.profile_id,
        "parser_version": profile.parser_version,
        "catalog_bundle_id": profile.catalog_bundle_id,
        "known_service_ports": sorted(profile.service_ports),
        "profile_mode": (
            "generic_content_fallback"
            if generic_fallback
            else "signed_configuration"
        ),
    }
    if config_snapshot is not None:
        compatibility_profile["configuration"] = (
            config_snapshot.audit_metadata()
        )
    elif generic_fallback:
        compatibility_profile["configuration"] = {
            "source": "generic",
            "status": "signed_configuration_unavailable",
            "reason": generic_reason,
        }
    try:
        streams, client_streams, _native_protocol_counts = decode_capture_set(
            source_pcaps, profile
        )
    except ProtocolDecodeError as error:
        errors.append(f"{pcap_label}: {error}")
        streams, client_streams = (), ()
    for stream in streams:
            outer_counts.update(frame.type_id for frame in stream.frames)
            resolution = resolve_messages_with_diagnostics(
                stream, profile, capture_id=capture_id
            )
            ambiguities_by_flow[stream.reassembly.stream_id].update(
                resolution.ambiguous_observed_opcodes
            )
            stream_messages = list(resolution.messages)
            stream_candidate_messages = [
                message
                for message in stream_messages
                if message.source == "gamedata_candidate"
            ]
            stream_direct_messages = [
                message for message in stream_messages if message.source == "direct"
            ]
            candidate_message_counts.update(
                message.command_id for message in stream_candidate_messages
            )
            direct_message_counts.update(
                message.command_id for message in stream_direct_messages
            )
            messages.extend(stream_messages)
            summary = {
                "pcap": pcap_label,
                "source_pcaps": source_paths,
                "capture_id": capture_id,
                "tcp_stream": stream.reassembly.stream_id,
                "server_port": stream.reassembly.server_port,
                "flow_locator": stream.reassembly.locator,
                "tcp_segments": stream.reassembly.segment_count,
                "tcp_payload_bytes": len(stream.reassembly.payload),
                "tcp_gap_bytes": stream.reassembly.gap_bytes,
                "tcp_conflict_bytes": stream.reassembly.conflict_bytes,
                "transport_mode": stream.transport_mode,
                "plaintext_bytes": stream.plaintext_bytes,
                "compressed_bytes": stream.compressed_bytes,
                "decompressed_bytes": stream.decompressed_bytes,
                "mppc_blocks": stream.mppc_blocks,
                "complete_frames": len(stream.frames),
                "candidate_game_messages": len(stream_candidate_messages),
                "nested_candidate_game_messages": 0,
                "direct_game_messages": len(stream_direct_messages),
                "decode_error": stream.decode_error,
                "recoverable_trailing_truncation": (
                    stream.recoverable_trailing_truncation
                ),
            }
            streams_summary.append(summary)
            if stream.decode_error and not stream.recoverable_trailing_truncation:
                errors.append(
                    f"{pcap_label} stream {stream.reassembly.stream_id}: "
                    f"{stream.decode_error}"
                )
            if (
                stream.partial_frame is not None
                and not stream.recoverable_trailing_truncation
            ):
                partial = stream.partial_frame
                inferred_command = (
                    _partial_gamedata_command(partial)
                    if partial.type_id == 34
                    else (
                        partial.type_id
                        if partial.type_id in TARGET_GAME_MESSAGE_IDS
                        else None
                    )
                )
                partial_frames.append(
                    {
                        "pcap": pcap_label,
                        "source_pcaps": source_paths,
                        "capture_id": capture_id,
                        "tcp_stream": stream.reassembly.stream_id,
                        "type_id": partial.type_id,
                        "declared_bytes": partial.declared_length,
                        "captured_bytes": len(partial.payload),
                        "transport": partial.transport,
                        "inferred_command_id": inferred_command,
                    }
                )
                if partial.type_id == 34 or inferred_command is not None:
                    partial_targets.append(
                        (
                            capture_id,
                            stream.reassembly.stream_id,
                            inferred_command,
                        )
                    )
    for stream in client_streams:
        client_outer_counts.update(frame.type_id for frame in stream.frames)
        client_resolution = resolve_messages_with_diagnostics(
            stream, profile, capture_id=capture_id
        )
        ambiguities_by_flow[stream.reassembly.stream_id].update(
            client_resolution.ambiguous_observed_opcodes
        )
        client_messages = list(client_resolution.messages)
        client_messages_all.extend(client_messages)
        client_candidate_counts.update(message.command_id for message in client_messages)
        client_streams_summary.append(
            {
                "pcap": pcap_label,
                "source_pcaps": source_paths,
                "capture_id": capture_id,
                "tcp_stream": stream.reassembly.stream_id,
                "server_port": stream.reassembly.server_port,
                "flow_locator": stream.reassembly.locator,
                "tcp_segments": stream.reassembly.segment_count,
                "tcp_payload_bytes": len(stream.reassembly.payload),
                "tcp_gap_bytes": stream.reassembly.gap_bytes,
                "tcp_conflict_bytes": stream.reassembly.conflict_bytes,
                "transport_mode": stream.transport_mode,
                "complete_frames": len(stream.frames),
                "candidate_game_messages": len(client_messages),
                "decode_error": stream.decode_error,
            }
        )
        if stream.decode_error:
            errors.append(
                f"{pcap_label} client stream "
                f"{stream.reassembly.stream_id}: {stream.decode_error}"
            )

    selected_flow = _select_wardrobe_flow(streams, client_streams, messages, client_messages_all)
    if selected_flow is not None:
        messages = [message for message in messages if message.stream_id == selected_flow]
        client_messages_all = [message for message in client_messages_all if message.stream_id == selected_flow]
        partial_frames = [frame for frame in partial_frames if frame["tcp_stream"] == selected_flow]
        partial_targets = [target for target in partial_targets if target[1] == selected_flow]
        ambiguous_observed_opcodes = set(ambiguities_by_flow[selected_flow])
    else:
        ambiguous_observed_opcodes = set().union(*ambiguities_by_flow.values())
    consistency = enforce_capture_mapping_consistency([*messages, *client_messages_all])
    ambiguous_observed_opcodes.update(consistency.ambiguous_observed_opcodes)
    messages = [message for message in messages if message.observed_opcode not in ambiguous_observed_opcodes]
    client_messages_all = [message for message in client_messages_all if message.observed_opcode not in ambiguous_observed_opcodes]
    candidate_message_counts = Counter(
        message.command_id for message in messages
        if message.source == "gamedata_candidate"
    )
    direct_message_counts = Counter(
        message.command_id for message in messages if message.source == "direct"
    )
    client_candidate_counts = Counter(
        message.command_id for message in client_messages_all
    )
    for message in client_messages_all:
        if message.command_id != GP_FASHION_INFO_ACK or message.resolution_mode not in {"profile", "content_fallback"}:
            continue
        parsed_ack = parse_protobuf(message.payload)
        cursors = protobuf_varints(parsed_ack, 2)
        if parsed_ack.complete and cursors:
            wardrobe_ack_cursors[(capture_id, message.stream_id)].append(
                int(cursors[0])
            )
    if ambiguous_observed_opcodes:
        errors.append(
            "ambiguous observed opcode mapping: "
            + ", ".join(str(opcode) for opcode in sorted(ambiguous_observed_opcodes))
        )

    business = analyze_game_messages(
        messages,
        wardrobe_ack_cursors=dict(wardrobe_ack_cursors),
        lottery_catalog=_load_lottery_pool_catalog(config_snapshot),
        photo_catalog=_load_photo_catalog(config_snapshot),
    )
    if compatibility_profile is not None:
        all_messages = [*messages, *client_messages_all]
        compatibility_profile["resolution_mode"] = (
            "profile_unvalidated"
            if any(message.resolution_mode == "profile_unvalidated" for message in all_messages)
            else "generic_content_fallback"
            if generic_fallback
            else (
                "content_fallback"
                if any(
                    m.resolution_mode == "content_fallback"
                    for m in all_messages
                )
                else "profile"
            )
        )
        compatibility_profile["observed_opcodes"] = sorted({
            m.observed_opcode for m in all_messages if m.observed_opcode is not None
        })
        compatibility_profile["observed_outer_opcodes"] = sorted({
            m.observed_wrapper_opcode for m in all_messages if m.observed_wrapper_opcode is not None
        })
        compatibility_profile["observed_opcode_map"] = [
            {
                "semantic": m.command_id,
                "outer_opcode": m.observed_wrapper_opcode,
                "inner_opcode": m.observed_opcode,
                "resolution_mode": m.resolution_mode,
            }
            for m in all_messages
            if m.observed_opcode is not None
        ]
        compatibility_profile["ambiguous_observed_opcodes"] = sorted(
            ambiguous_observed_opcodes
        )
        compatibility_profile["resolution_sources"] = sorted({m.source for m in all_messages})
    data_coverage = business["data_coverage"]
    wardrobe = data_coverage["wardrobe_presence"]
    selected_wardrobe_connection = (
        wardrobe.get("snapshot_capture_id"),
        wardrobe.get("snapshot_stream_id"),
    )
    partial_wardrobe_connections = {
        (capture_id, stream_id)
        for capture_id, stream_id, command_id in partial_targets
        if command_id is None or command_id in WARDROBE_GAME_MESSAGE_IDS
    }
    relevant_wardrobe_partial = bool(partial_wardrobe_connections) and (
        not wardrobe.get("snapshot_observed")
        or selected_wardrobe_connection in partial_wardrobe_connections
    )
    if relevant_wardrobe_partial:
        wardrobe["status"] = "partial"
        wardrobe["snapshot_complete"] = False
        wardrobe["standard_wardrobe_complete"] = False
        wardrobe["full_wardrobe_complete"] = False
        wardrobe["partial_direct_frame"] = True

    lottery_connections = {
        (message.capture_id, message.stream_id)
        for message in messages
        if message.command_id == GP_LUCKYDRAW_OPERATE_RE
    }
    partial_lottery_connections = {
        (capture_id, stream_id)
        for capture_id, stream_id, command_id in partial_targets
        if command_id is None or command_id == GP_LUCKYDRAW_OPERATE_RE
    }
    relevant_lottery_partial = bool(partial_lottery_connections) and (
        not lottery_connections
        or bool(lottery_connections & partial_lottery_connections)
    )
    if relevant_lottery_partial:
        for key in ("draw_count", "gacha_history", "pool_presence"):
            data_coverage[key]["status"] = "partial"
            data_coverage[key]["partial_direct_frame"] = True

    photo_connections = {
        (message.capture_id, message.stream_id)
        for message in messages
        if message.command_id == GP_PHOTO_INFO
    }
    partial_photo_connections = {
        (capture_id, stream_id)
        for capture_id, stream_id, command_id in partial_targets
        if command_id is None or command_id == GP_PHOTO_INFO
    }
    relevant_photo_partial = bool(partial_photo_connections) and (
        not photo_connections or bool(photo_connections & partial_photo_connections)
    )
    if relevant_photo_partial:
        data_coverage["photo_info"]["status"] = "partial"
        data_coverage["photo_info"]["completeness"] = False
        data_coverage["photo_info"]["partial_direct_frame"] = True

    shot_connections = {
        (message.capture_id, message.stream_id)
        for message in messages
        if message.command_id == GP_PHOTO_OPERATE_RE
    }
    partial_shot_connections = {
        (capture_id, stream_id)
        for capture_id, stream_id, command_id in partial_targets
        if command_id is None or command_id == GP_PHOTO_OPERATE_RE
    }
    if partial_shot_connections and (not shot_connections or bool(shot_connections & partial_shot_connections)):
        data_coverage["shot_src_unlocks"]["status"] = "partial"
        data_coverage["shot_src_unlocks"]["snapshot_complete"] = False
        data_coverage["shot_src_unlocks"]["partial_direct_frame"] = True

    selected_streams = [stream for stream in (*streams, *client_streams)
                        if selected_flow is None or stream.reassembly.stream_id == selected_flow]
    unrecoverable = any(stream.decode_error and not getattr(stream, "recoverable_trailing_truncation", False)
                        for stream in selected_streams)
    transport_partial = any(
        (stream.partial_frame is not None and not getattr(stream, "recoverable_trailing_truncation", False))
        or stream.reassembly.gap_bytes or stream.reassembly.conflict_bytes
        for stream in selected_streams
    )
    if ambiguous_observed_opcodes or unrecoverable:
        decode_status = "decode_error"
    elif errors and not streams_summary:
        decode_status = "decode_error"
    elif not streams_summary:
        decode_status = "unobserved"
    elif transport_partial:
        decode_status = "partial"
    else:
        decode_status = "decoded"
    protocol_decode = {
        "status": decode_status,
        "compatibility_profile": compatibility_profile,
        "selected_wardrobe_tcp_stream": selected_flow,
        "account_identity": _account_identity(client_streams, profile.client_authentication_type_ids),
        "streams": streams_summary,
        "outer_frame_counts": {
            str(type_id): count
            for type_id, count in outer_counts.most_common()
        },
        "candidate_game_message_counts": {
            str(command_id): count
            for command_id, count in candidate_message_counts.most_common()
        },
        "direct_game_message_counts": {
            str(command_id): count
            for command_id, count in direct_message_counts.most_common()
        },
        "client_streams": client_streams_summary,
        "client_outer_frame_counts": {
            str(type_id): count for type_id, count in client_outer_counts.most_common()
        },
        "client_candidate_game_message_counts": {
            str(command_id): count
            for command_id, count in client_candidate_counts.most_common()
        },
        "client_wardrobe_ack_cursors": {
            f"{capture_id}#tcp.stream={stream_id}": cursors
            for (capture_id, stream_id), cursors in sorted(
                wardrobe_ack_cursors.items()
            )
        },
        "partial_frames": partial_frames,
        "recoverable_trailing_truncation_streams": [
            stream["tcp_stream"]
            for stream in streams_summary
            if stream.get("recoverable_trailing_truncation") is True
        ],
        "semantics": (
            "A partial capture or an unobserved business message is never "
            "interpreted as an absent pool, draw, or wardrobe item. Type-34 "
            "Octets matches are reported as GamedataSend candidates because "
            "the legacy S2C command namespace also contains type 34."
            " Client direction is decoded as plaintext only; Type-34 command "
            "234 is counted separately and is not merged into server coverage. "
            "The corrected GNET compact framing uses 1, 2, 4, or 5 bytes; "
            "Type-18 payload bytes are never treated as a fallback container "
            "when the outer stream is complete. Multiple ring-buffer files "
            "are read in supplied order as one logical capture set so one "
            "connection keeps the same identity across file rollover."
        ),
    }
    return protocol_decode, data_coverage, errors


def _capture_file_entries(
    pcap_files: list[Path], errors: list[str]
) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    for path in pcap_files:
        try:
            size = path.stat().st_size
        except OSError as error:
            errors.append(f"{path.name}: unable to stat capture: {error!r}")
            continue
        entries.append({"path": str(path), "bytes": size})
    return entries


def _bundled_pool_catalog_candidates() -> list[Path]:
    module_root = Path(__file__).resolve().parent
    return [
        module_root / "DatAnDict" / "YKAPoolCatalog.json",
        RUNTIME_DIR / "pool_catalog_v3.json",
    ]


def _load_photo_catalog(
    config_snapshot: ConfigSnapshot | None = None,
) -> dict[str, Any]:
    if config_snapshot is not None:
        return config_snapshot.pool_catalog
    candidates = _bundled_pool_catalog_candidates()
    for path in candidates:
        if not path.is_file():
            continue
        data = read_json(path, {})
        if isinstance(data.get("pools"), list):
            return data
    return {}


def _load_lottery_pool_catalog(
    config_snapshot: ConfigSnapshot | None = None,
) -> dict[str, Any]:
    if config_snapshot is not None:
        return config_snapshot.pool_catalog
    candidates = [
        *_bundled_pool_catalog_candidates(),
        RUNTIME_DIR / "lottery_pool_catalog.json",
        RUNTIME_DIR / "pool_id_to_key.json",
        RUNTIME_DIR / "pool_id_to_key_v3.json",
        RUNTIME_DIR / "pool_catalog_v3_20260720" / "pool_id_to_key.json",
    ]
    for path in candidates:
        if not path.is_file():
            continue
        data = read_json(path, {})
        if isinstance(data, dict) and data:
            return data
    return {}


def _locate_catalog_paths(processes: list[dict[str, Any]]) -> list[Path]:
    candidates: list[Path] = []
    for process in processes:
        executable = process.get("exe")
        if not isinstance(executable, str) or not executable:
            continue
        executable_path = Path(executable)
        for parent in (executable_path.parent, *executable_path.parents):
            candidates.extend(
                (
                    parent / "Azure" / "Output" / "package" / "data.png",
                    parent
                    / "Azure"
                    / "StreamingAssets"
                    / "win"
                    / "res_base"
                    / "package"
                    / "data.png",
                )
            )
    seen: set[str] = set()
    existing: list[Path] = []
    for candidate in candidates:
        resolved = candidate.resolve()
        key = str(resolved).casefold()
        if key in seen:
            continue
        seen.add(key)
        if resolved.is_file():
            existing.append(resolved)
    return existing


def _bind_catalog_metadata(metadata: dict[str, Any], game_catalog: dict[str, Any] | None) -> dict[str, Any]:
    """Use the observed digest in the scope signed by the selected catalog."""
    result = dict(metadata, package_sha256=metadata["sha256"], sha256_scope="package")
    if not game_catalog or metadata["package_layout"] == "sea-en-discovered":
        return result
    expected = str(game_catalog.get("sha256") or "").upper()
    if metadata["fashion_table_sha256"] == expected:
        result.update(sha256=metadata["fashion_table_sha256"], sha256_scope="fashion_table")
    # An observed mismatch cannot use the no-catalog fallback in the importer.
    fields = ("sha256", "fashion_table_version", "fashion_catalog_count", "suite_table_version",
              "suite_catalog_count", "suite_item_count", "suite_relation_count",
              "unmatched_suite_item_count")
    mismatches = [key for key in fields if key in game_catalog and
                  result[key] != (expected if key == "sha256" else game_catalog[key])]
    if mismatches:
        result.update(status="incompatible", mismatched_fields=mismatches)
    return result


def _enrich_wardrobe_catalog(
    wardrobe: dict[str, Any],
    processes: list[dict[str, Any]],
    errors: list[str],
    *,
    game_catalog: dict[str, Any] | None = None,
) -> None:
    catalog_paths = _locate_catalog_paths(processes)
    if not catalog_paths:
        wardrobe["catalog"] = {
            "status": "unavailable",
            "error": "unable to locate the installed data.png",
        }
        return

    standard_ids = {
        int(fashion["fashion_index"])
        for fashion in wardrobe.get("fashions", [])
        if fashion.get("kind") == "standard"
    }
    loaded_candidates: list[tuple[int, Path, Any]] = []
    rejected_candidates: list[dict[str, str]] = []
    for catalog_path in catalog_paths:
        try:
            candidate_catalog = load_fashion_catalog(catalog_path)
        except CatalogDecodeError as error:
            rejected_candidates.append(
                {"path": str(catalog_path), "error": str(error)}
            )
            continue
        match_count = len(standard_ids & candidate_catalog.entries.keys())
        loaded_candidates.append(
            (match_count, catalog_path, candidate_catalog)
        )

    if not loaded_candidates:
        message = "fashion catalog: no candidate passed strict BCFG validation"
        errors.append(message)
        wardrobe["catalog"] = {
            "status": "decode_error",
            "error": message,
            "candidates": rejected_candidates,
        }
        return

    best_match = max(item[0] for item in loaded_candidates)
    best_candidates = [
        item for item in loaded_candidates if item[0] == best_match
    ]
    best_hashes = {
        item[2].metadata.get("sha256") for item in best_candidates
    }
    if len(best_candidates) > 1 and len(best_hashes) > 1:
        message = (
            "fashion catalog: multiple distinct packages tie for the best "
            "owned-ID match"
        )
        errors.append(message)
        wardrobe["catalog"] = {
            "status": "ambiguous",
            "error": message,
            "candidate_count": len(catalog_paths),
            "candidates": [
                {
                    "path": str(path),
                    "matched_standard_fashion_count": match_count,
                    "sha256": candidate.metadata.get("sha256"),
                }
                for match_count, path, candidate in loaded_candidates
            ],
            "rejected_candidates": rejected_candidates,
        }
        return

    _, catalog_path, catalog = sorted(
        best_candidates, key=lambda item: str(item[1]).casefold()
    )[0]
    if len(catalog_paths) == 1:
        selection_reason = "single_candidate"
    elif len(loaded_candidates) == 1:
        selection_reason = "only_valid_candidate"
    elif len(best_candidates) == 1:
        selection_reason = "best_owned_id_match"
    else:
        selection_reason = "identical_best_candidates"

    matched = 0
    missing: list[int] = []
    part_counts: Counter[str] = Counter()
    quality_counts: Counter[str] = Counter()
    for fashion in wardrobe.get("fashions", []):
        if fashion.get("kind") == "diy_instance":
            fashion.update(
                {
                    "name": None,
                    "part": "DIY定制服装",
                    "quality": None,
                    "suites": [],
                    "catalog_matched": False,
                }
            )
        else:
            fashion_index = int(fashion["fashion_index"])
            static = catalog.entries.get(fashion_index)
            if static is None:
                missing.append(fashion_index)
                fashion["catalog_matched"] = False
                fashion.setdefault("name", None)
                fashion.setdefault("part", "未知")
                fashion.setdefault("quality", None)
                fashion.setdefault("suites", [])
            else:
                matched += 1
                fashion.update(
                    {
                        "name": static["name"]
                        or f"未命名服装 #{fashion_index}",
                        "catalog_name": static["name"],
                        "fashion_type": static["fashion_type"],
                        "part": static["part"],
                        "quality": static["quality"],
                        "is_home_fashion": static["is_home_fashion"],
                        "occasion_type_mask": static["occasion_type_mask"],
                        "suites": static["suites"],
                        "catalog_matched": True,
                    }
                )
        part_counts[str(fashion.get("part") or "未知")] += 1
        quality = fashion.get("quality")
        quality_counts[str(quality) if quality is not None else "unknown"] += 1

    binding = _bind_catalog_metadata(catalog.metadata, game_catalog)
    if binding.get("status") == "incompatible":
        errors.append("fashion catalog: signed metadata mismatch: " + ", ".join(binding["mismatched_fields"]))
    wardrobe["catalog"] = {
        "status": "loaded",
        **binding,
        "candidate_count": len(catalog_paths),
        "selection_reason": selection_reason,
        "candidates": [
            {
                "path": str(path),
                "matched_standard_fashion_count": match_count,
                "sha256": candidate.metadata.get("sha256"),
                "fashion_table_version": candidate.metadata.get(
                    "fashion_table_version"
                ),
                "fashion_catalog_count": candidate.metadata.get(
                    "fashion_catalog_count"
                ),
            }
            for match_count, path, candidate in sorted(
                loaded_candidates, key=lambda item: str(item[1]).casefold()
            )
        ],
        "rejected_candidates": rejected_candidates,
        "matched_standard_fashion_count": matched,
        "missing_standard_fashion_count": len(missing),
        "missing_standard_fashion_ids": missing[:100],
    }
    wardrobe["part_counts"] = dict(sorted(part_counts.items()))
    wardrobe["quality_counts"] = dict(sorted(quality_counts.items()))


def _persist_report(
    session_dir: Path,
    report: dict[str, Any],
    state: str,
) -> dict[str, Any]:
    document = dict(report)
    report_path = session_dir / REPORT_FILENAME
    document["persistence"] = {
        "state": state,
        "written_at": now_iso(),
        "path": str(report_path),
    }
    atomic_write_json(report_path, document)
    return document


def _capture_snapshot(
    session_dir: Path,
) -> tuple[list[Path], tuple[tuple[str, int, int, int, int], ...]]:
    try:
        candidates = sorted((session_dir / "pcap").glob("*.pcapng"))
        pcap_files: list[Path] = []
        revision_parts: list[tuple[str, int, int, int, int]] = []
        for path in candidates:
            metadata = path.stat()
            if metadata.st_size <= 0:
                continue
            pcap_files.append(path)
            revision_parts.append(
                (
                    path.name,
                    metadata.st_size,
                    metadata.st_mtime_ns,
                    metadata.st_dev,
                    metadata.st_ino,
                )
            )
    except OSError as error:
        raise LiveReportSuperseded("抓包文件快照暂时不可用") from error
    return pcap_files, tuple(revision_parts)


def _capture_revision_covers(
    current: tuple[tuple[str, int, int, int, int], ...],
    baseline: tuple[tuple[str, int, int, int, int], ...],
) -> bool:
    current_by_name = {
        name: (size, modified_ns, device, file_id)
        for name, size, modified_ns, device, file_id in current
    }
    for (
        name,
        baseline_size,
        baseline_modified_ns,
        baseline_device,
        baseline_file_id,
    ) in baseline:
        candidate = current_by_name.get(name)
        if candidate is None:
            return False
        (
            current_size,
            current_modified_ns,
            current_device,
            current_file_id,
        ) = candidate
        if (
            current_device != baseline_device
            or current_file_id != baseline_file_id
        ):
            return False
        if current_size < baseline_size:
            return False
        if (
            current_size == baseline_size
            and current_modified_ns != baseline_modified_ns
        ):
            return False
    return True


def _final_analysis_status(
    session_dir: Path,
    status: dict[str, Any],
) -> dict[str, Any]:
    report_path = session_dir / REPORT_FILENAME
    return {
        **status,
        "state": str(status.get("state") or "stopped"),
        "updated_at": now_iso(),
        "session_dir": str(session_dir),
        "analysis_pending": False,
        "report_path": str(report_path),
        "report_persisted": True,
    }


def _finalizable_status(session_dir: Path) -> dict[str, Any]:
    status_path = session_dir / "status.json"
    status = read_json(status_path)
    session_metadata = read_json(session_dir / "session.json", {})
    managed_session = bool(
        isinstance(session_metadata, dict)
        and any(
            key in session_metadata
            for key in ("collector_pid", "capture_backend", "started_at")
        )
    )
    if not isinstance(status, dict):
        if status_path.exists() or managed_session:
            raise RuntimeError("采集器状态无法确认，拒绝生成最终报告")
        return {}
    state = str(status.get("state") or "")
    if state in _FINAL_REPORT_BLOCKED_STATES:
        raise RuntimeError(f"采集器尚未停止，拒绝生成最终报告：{state}")
    if state not in {"stopped", "failed"}:
        raise RuntimeError(
            f"采集器尚未停止或状态无法确认，拒绝生成最终报告："
            f"{state or 'unknown'}"
        )
    return status


def _same_session(value: Any, session_dir: Path) -> bool:
    if not isinstance(value, str) or not value:
        return False
    try:
        return Path(value).resolve() == session_dir
    except (OSError, RuntimeError):
        return False


def _persist_final_analysis_status(
    session_dir: Path,
    final_status: dict[str, Any],
) -> None:
    report_path = session_dir / REPORT_FILENAME
    persisted = read_json(report_path, {})
    persistence = (
        persisted.get("persistence", {})
        if isinstance(persisted, dict)
        else {}
    )
    if (
        not isinstance(persistence, dict)
        or persistence.get("state") != "final"
        or not report_path.is_file()
    ):
        raise RuntimeError("最终报告尚未成功落盘，拒绝清除分析等待状态")

    atomic_write_json(session_dir / "status.json", final_status)
    active_path = RUNTIME_DIR / "active.json"
    active = read_json(active_path, {})
    if (
        isinstance(active, dict)
        and _same_session(active.get("session_dir"), session_dir)
    ):
        atomic_write_json(
            active_path,
            {
                **active,
                "state": final_status["state"],
                "updated_at": final_status["updated_at"],
                "analysis_pending": False,
                "report_path": final_status["report_path"],
                "report_persisted": True,
            },
        )


def _validated_session_dir(
    session_dir: Path,
    sessions_root: Path | None = None,
) -> Path:
    candidate = Path(session_dir).resolve()
    root = Path(sessions_root or SESSIONS_DIR).resolve()
    if candidate == root or root not in candidate.parents:
        raise ValueError("会话目录不在允许的 sessions 目录内")
    return candidate


def _is_link_or_reparse_point(path: Path) -> bool:
    if path.is_symlink():
        return True
    is_junction = getattr(path, "is_junction", None)
    if callable(is_junction) and is_junction():
        return True
    try:
        attributes = int(getattr(path.lstat(), "st_file_attributes", 0))
    except OSError:
        return False
    reparse_flag = int(getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))
    return bool(attributes & reparse_flag)


def persist_wechat_export(
    session_dir: Path,
    payload: dict[str, Any],
    *,
    sessions_root: Path | None = None,
) -> Path:
    candidate = _validated_session_dir(session_dir, sessions_root)
    if not isinstance(payload, dict):
        raise TypeError("微信导出数据必须是对象")
    target = candidate / WECHAT_EXPORT_FILENAME
    atomic_write_json(target, payload)
    return target


def cleanup_session_capture_files(
    session_dir: Path,
    *,
    sessions_root: Path | None = None,
) -> dict[str, Any]:
    candidate = _validated_session_dir(session_dir, sessions_root)
    status = read_json(candidate / "status.json", {})
    if not isinstance(status, dict) or status.get("state") != "stopped":
        raise RuntimeError("采集器尚未停止，拒绝清理抓包文件")

    report = read_json(candidate / REPORT_FILENAME, {})
    persistence = report.get("persistence", {}) if isinstance(report, dict) else {}
    if not isinstance(persistence, dict) or persistence.get("state") != "final":
        raise RuntimeError("最终报告尚未落盘，拒绝清理抓包文件")

    export = read_json(candidate / WECHAT_EXPORT_FILENAME, {})
    if not isinstance(export, dict) or not export:
        raise RuntimeError("微信导出数据尚未落盘，拒绝清理抓包文件")
    if export.get("report_generated_at") != report.get("generated_at"):
        raise RuntimeError("微信导出数据与最终报告不匹配，拒绝清理抓包文件")

    pcap_dir = candidate / "pcap"
    removed_files: list[str] = []
    removed_bytes = 0
    if _is_link_or_reparse_point(pcap_dir):
        raise RuntimeError("抓包目录不能是链接或重解析点，拒绝清理")
    paths = sorted(
        {
            *pcap_dir.glob("*.pcapng"),
            *pcap_dir.glob("*.pcap"),
        }
    ) if pcap_dir.is_dir() else []
    expected_parent = pcap_dir.resolve()
    if expected_parent.parent != candidate:
        raise RuntimeError("抓包目录路径越界，拒绝清理")
    for path in paths:
        if (
            _is_link_or_reparse_point(pcap_dir)
            or pcap_dir.resolve() != expected_parent
        ):
            raise RuntimeError("抓包目录在清理期间发生变化，拒绝继续")
        if _is_link_or_reparse_point(path):
            raise RuntimeError("抓包文件不能是链接或重解析点，拒绝清理")
        resolved = path.resolve()
        if resolved.parent != expected_parent:
            raise RuntimeError("抓包文件路径越界，拒绝清理")
        try:
            size = resolved.stat().st_size
        except OSError:
            size = 0
        for attempt in range(20):
            try:
                path.unlink(missing_ok=True)
                break
            except OSError as error:
                retryable = isinstance(error, PermissionError) or getattr(
                    error, "winerror", None
                ) in {5, 32}
                if not retryable or attempt == 19:
                    raise
                time.sleep(0.05 * (attempt + 1))
        removed_files.append(resolved.name)
        removed_bytes += size

    result = {
        "schema_version": 1,
        "cleaned_at": now_iso(),
        "session_dir": str(candidate),
        "removed_file_count": len(removed_files),
        "removed_bytes": removed_bytes,
        "removed_files": removed_files,
        "report_generated_at": report.get("generated_at"),
    }
    atomic_write_json(candidate / CAPTURE_CLEANUP_FILENAME, result)
    return result


def build_session_report(
    session_dir: Path,
    *,
    config_snapshot: ConfigSnapshot | None = None,
) -> dict[str, Any]:
    session_dir = session_dir.resolve()
    resolved_snapshot = config_snapshot or load_config_snapshot_or_none()
    with _REPORT_BUILD_LOCK:
        _finalizable_status(session_dir)
        events, event_parse_errors = _read_events(session_dir / "events.jsonl")
        pcap_files = sorted((session_dir / "pcap").glob("*.pcapng"))
        processes = [
            event for event in events if event.get("type") == "target_process"
        ]
        flows = [event for event in events if event.get("type") == "network_flow"]
        open_files = [event for event in events if event.get("type") == "open_file"]
        protocols, capture_errors = _protocol_counts(
            pcap_files,
            resolved_snapshot,
        )
        protocol_decode, data_coverage, decode_errors = _decode_game_traffic(
            pcap_files,
            resolved_snapshot,
        )
        capture_errors.extend(decode_errors)
        report = {
            "schema_version": 3,
            "generated_at": now_iso(),
            "session": read_json(session_dir / "session.json", {}),
            "target_processes": processes,
            "network_flows": flows,
            "open_files": open_files,
            "capture_files": _capture_file_entries(pcap_files, capture_errors),
            "protocol_counts": dict(protocols.most_common()),
            "protocol_decode": protocol_decode,
            "event_parse_errors": event_parse_errors,
            "capture_parse_errors": capture_errors,
            "data_coverage": data_coverage,
        }
        _enrich_wardrobe_catalog(
            data_coverage["wardrobe_presence"], processes, capture_errors,
            game_catalog=resolved_snapshot.pool_catalog["game_catalog"] if resolved_snapshot else None,
        )
        _set_export_verdict(report)
        with _session_report_lock(session_dir):
            status = _finalizable_status(session_dir)
            final_status = _final_analysis_status(session_dir, status)
            report["status"] = final_status
            persisted = _persist_report(session_dir, report, "final")
            _persist_final_analysis_status(session_dir, final_status)
            return persisted


def build_offline_report(path: Path, config_snapshot: ConfigSnapshot) -> dict[str, Any]:
    """Analyze a single saved capture and persist an independent final report."""
    path = Path(path).resolve(strict=True)
    if path.suffix.lower() not in (".pcap", ".pcapng") or not path.is_file():
        raise ValueError("请选择单个 .pcap 或 .pcapng 抓包文件")
    if config_snapshot is None:
        raise ValueError("离线分析需要本次使用的签名配置")
    capture_files = [path]
    from scapy.error import Scapy_Exception

    try:
        protocols, errors = _protocol_counts(capture_files, config_snapshot)
        protocol_decode, coverage, decode_errors = _decode_game_traffic(capture_files, config_snapshot)
    except Scapy_Exception as error:
        raise ValueError(f"无法读取抓包文件 {path.name}：{error}") from error
    errors.extend(decode_errors)
    coverage["wardrobe_presence"]["catalog"] = {
        **config_snapshot.pool_catalog["game_catalog"],
        "status": "loaded",
        "source": "signed_configuration",
        "installed_catalog_observed": False,
    }
    session_dir = SESSIONS_DIR.resolve() / f"offline-{uuid4().hex}"
    report = {
        "schema_version": 3,
        "generated_at": now_iso(),
        "analysis_source": "offline_capture",
        "session_dir": str(session_dir),
        "capture_files": _capture_file_entries(capture_files, errors),
        "protocol_counts": dict(protocols.most_common()),
        "protocol_decode": protocol_decode,
        "data_coverage": coverage,
        "capture_parse_errors": errors,
    }
    _set_export_verdict(report)
    return _persist_report(session_dir, report, "final")


def build_live_coverage(
    session_dir: Path,
    *,
    config_snapshot: ConfigSnapshot | None = None,
    expected_revision: tuple[tuple[str, int, int, int, int], ...] | None = None,
) -> dict[str, Any]:
    """Decode the current capture and atomically persist the live report."""
    session_dir = session_dir.resolve()
    resolved_snapshot = config_snapshot or load_config_snapshot_or_none()
    with _REPORT_BUILD_LOCK:
        with _session_report_lock(session_dir):
            existing = read_json(session_dir / REPORT_FILENAME, {})
            if isinstance(existing, dict):
                persistence = existing.get("persistence", {})
                if (
                    isinstance(persistence, dict)
                    and persistence.get("state") == "final"
                ):
                    return existing
        status = read_json(session_dir / "status.json", {})
        state = str(status.get("state") or "") if isinstance(status, dict) else ""
        if state not in _LIVE_CAPTURE_STATES:
            raise LiveReportSuperseded(f"采集状态已变更：{state or 'unknown'}")
        pcap_files, revision = _capture_snapshot(session_dir)
        if expected_revision is not None and not _capture_revision_covers(
            revision, expected_revision
        ):
            raise LiveReportSuperseded("抓包文件已被替换或回退")
        protocol_decode, data_coverage, decode_errors = _decode_game_traffic(
            pcap_files,
            resolved_snapshot,
        )
        report = {
            "schema_version": 3,
            "generated_at": now_iso(),
            "session_dir": str(session_dir),
            "protocol_decode": protocol_decode,
            "data_coverage": data_coverage,
            "capture_parse_errors": decode_errors,
        }
        _set_export_verdict(report)
        with _session_report_lock(session_dir):
            latest_status = read_json(session_dir / "status.json", {})
            latest_state = (
                str(latest_status.get("state") or "")
                if isinstance(latest_status, dict)
                else ""
            )
            _latest_files, latest_revision = _capture_snapshot(session_dir)
            latest_report = read_json(session_dir / REPORT_FILENAME, {})
            latest_persistence = (
                latest_report.get("persistence", {})
                if isinstance(latest_report, dict)
                else {}
            )
            if (
                latest_state not in _LIVE_CAPTURE_STATES
                or not _capture_revision_covers(latest_revision, revision)
                or (
                    isinstance(latest_persistence, dict)
                    and latest_persistence.get("state") == "final"
                )
            ):
                raise LiveReportSuperseded("实时报告已被更新的采集状态取代")
            return _persist_report(session_dir, report, "live")


def analyze_session(
    session_dir: Path,
    *,
    config_snapshot: ConfigSnapshot | None = None,
) -> dict[str, Any]:
    """Compatibility alias for the persistent final report builder."""
    return build_session_report(
        session_dir,
        config_snapshot=config_snapshot,
    )
