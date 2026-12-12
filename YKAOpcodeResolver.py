"""Profile-first game message resolver with content-based opcode fallback."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, replace

from YKACompatibility import CompatibilityProfile
from YKABusiness import (
    GP_ACTIVE_FASHION, GP_DIY_FASHION_DATA, GP_FASHION_EXPIRE,
    GP_FASHION_INFO_ACK, GP_FASHION_INFO, GP_FASHION_OBTAIN_SUIT,
    GP_FASHION_RENEW, GP_LUCKYDRAW_OPERATE_RE, GP_PHOTO_INFO,
    GP_PHOTO_OPERATE_RE,
    completed_draw_results,
)
from YKAProtocol import (
    CompactFrame, DecodedClientStream, DecodedServerStream, GameMessage, ProtocolDecodeError,
    parse_protobuf, protobuf_bytes, protobuf_varints, read_compact_uint,
    read_protobuf_varint,
)

SEMANTIC_IDS = {
    "fashion_info_ack": GP_FASHION_INFO_ACK,
    "fashion_info": GP_FASHION_INFO,
    "active_fashion": GP_ACTIVE_FASHION,
    "fashion_expire": GP_FASHION_EXPIRE,
    "fashion_renew": GP_FASHION_RENEW,
    "photo_info": GP_PHOTO_INFO,
    "diy_fashion_data": GP_DIY_FASHION_DATA,
    "fashion_obtain_suit": GP_FASHION_OBTAIN_SUIT,
    "luckydraw_operate_re": GP_LUCKYDRAW_OPERATE_RE,
    "photo_operate_re": GP_PHOTO_OPERATE_RE,
}
_WARDROBE = {"fashion_info", "active_fashion", "fashion_expire", "fashion_renew", "diy_fashion_data", "fashion_obtain_suit"}
_SERVER_FALLBACK_SEMANTICS = {"fashion_info", "luckydraw_operate_re", "photo_operate_re"}
_CLIENT_FALLBACK_SEMANTICS = {"fashion_info_ack"}
_STRONG_PROFILE_SEMANTICS = _SERVER_FALLBACK_SEMANTICS | _CLIENT_FALLBACK_SEMANTICS


@dataclass(frozen=True)
class ResolutionResult:
    messages: tuple[GameMessage, ...]
    ambiguous_observed_opcodes: frozenset[int]


def _complete(data: bytes):
    parsed = parse_protobuf(data)
    return parsed if parsed.complete else None


def _nested_has_id(data: bytes, field: int = 1) -> bool:
    parsed = _complete(data)
    return bool(parsed and protobuf_varints(parsed, field) and protobuf_varints(parsed, field)[0] > 0)


def _looks_like(semantic: str, payload: bytes, *, configured: bool = False) -> bool:
    parsed = _complete(payload)
    if parsed is None:
        return False
    if semantic == "fashion_info_ack":
        values = protobuf_varints(parsed, 2)
        return len(values) == len(parsed.fields) == 1 and (configured or values == (0,))
    if semantic == "fashion_info":
        details = protobuf_bytes(parsed, 2) or protobuf_bytes(parsed, 4)
        cursors = protobuf_varints(parsed, 32)
        return (len(cursors) == 1
                and not any((field.number == 32 and field.wire_type != 0)
                            or (field.number == 2 and field.wire_type != 2) for field in parsed.fields)
                and (bool(details) or (configured and cursors == (0,)))
                and all(_nested_has_id(item) for item in details))
    if semantic in {"active_fashion", "fashion_renew"}:
        return bool(protobuf_bytes(parsed, 2)) and all(_nested_has_id(item) for item in protobuf_bytes(parsed, 2)) and not protobuf_varints(parsed, 32)
    if semantic == "fashion_expire":
        return bool(protobuf_varints(parsed, 2)) and not protobuf_bytes(parsed, 2)
    if semantic == "fashion_obtain_suit":
        return protobuf_varints(parsed, 2) in ((), (0,)) and bool(protobuf_bytes(parsed, 4)) and all(_nested_has_id(item) for item in protobuf_bytes(parsed, 4))
    if semantic in {"luckydraw_operate_re", "photo_operate_re"} and (
        protobuf_varints(parsed, 2) != (1,)
        or protobuf_varints(parsed, 3) not in ((), (0,))
        or any(field.number in (2, 3) and field.wire_type != 0 for field in parsed.fields)
    ):
        return False
    if semantic == "luckydraw_operate_re":
        records = protobuf_bytes(parsed, 7)
        if any(field.number == 7 and field.wire_type != 2 for field in parsed.fields):
            return False
        if not records:
            return configured and not any(field.number == 6 for field in parsed.fields)
        seen = set()
        for item in records:
            nested = _complete(item)
            ids = protobuf_varints(nested, 1) if nested is not None else ()
            amounts = protobuf_varints(nested, 5) if nested is not None else ()
            if not ids or not amounts or not 0 < ids[0] <= 0x7FFFFFFF \
                    or ids[0] in seen or not 0 <= amounts[0] <= 0x7FFFFFFF:
                return False
            seen.add(ids[0])
        return True
    if semantic == "photo_operate_re":
        if any((field.number == 6 and field.wire_type not in (0, 2))
               or (field.number == 7 and field.wire_type != 0) for field in parsed.fields):
            return False
        minimum = 6 if not configured else 3 if protobuf_varints(parsed, 7) else 0
        values = list(protobuf_varints(parsed, 6))
        for packed in protobuf_bytes(parsed, 6):
            pos = 0
            try:
                while pos < len(packed):
                    value, pos = read_protobuf_varint(packed, pos)
                    values.append(value)
            except (EOFError, ProtocolDecodeError):
                return False
        triples = [tuple(values[i:i + 3]) for i in range(0, len(values) - 2, 3)]
        ids = [item[0] for item in triples]
        return (
            len(values) >= minimum
            and len(values) % 3 == 0
            and len(set(ids)) == len(ids)
            and all(0 < item[0] <= 0x7FFFFFFF and 0 <= item[1] <= 0x7FFFFFFF and 0 <= item[2] <= 0x7FFFFFFF for item in triples)
        )
    if semantic == "photo_info":
        return not protobuf_varints(parsed, 32) and bool(protobuf_bytes(parsed, 2)) and bool(protobuf_bytes(parsed, 3)) and all(_nested_has_id(item) for item in protobuf_bytes(parsed, 2) + protobuf_bytes(parsed, 3))
    if semantic == "diy_fashion_data":
        return not protobuf_varints(parsed, 32) and bool(protobuf_bytes(parsed, 3)) and all(
            bool(protobuf_varints(nested, 3)) for raw in protobuf_bytes(parsed, 3)
            if (nested := _complete(raw)) is not None
        )
    return False


def _unwrap(frame: CompactFrame, *, fallback: bool = False) -> tuple[int, bytes] | None:
    try:
        length, offset = read_compact_uint(frame.payload, 0)
    except (EOFError, ProtocolDecodeError):
        return None
    if length < 2 or offset + length != len(frame.payload):
        return None
    data = frame.payload[offset:offset + length]
    return int.from_bytes(data[:2], "little"), data[2:]


def _message(command: int, payload: bytes, frame: CompactFrame, source: str, stream_id: int | None, capture_id: str | None, *, mode: str, observed: int, wrapper: int | None) -> GameMessage:
    legacy_source = "gamedata_candidate" if wrapper is not None else "direct"
    return GameMessage(command, payload, frame.offset, legacy_source, stream_id, capture_id, mode, observed, wrapper)


def _without_ambiguous_observed_mappings(
    messages: list[GameMessage] | tuple[GameMessage, ...],
) -> ResolutionResult:
    mappings: defaultdict[int, set[int]] = defaultdict(set)
    for message in messages:
        if message.observed_opcode is not None:
            mappings[message.observed_opcode].add(message.command_id)
    ambiguous = {
        opcode for opcode, semantics in mappings.items() if len(semantics) > 1
    }
    fallback_opcodes: defaultdict[int, set[int]] = defaultdict(set)
    for message in messages:
        if message.resolution_mode == "content_fallback" and message.observed_opcode is not None:
            fallback_opcodes[message.command_id].add(message.observed_opcode)
    for opcodes in fallback_opcodes.values():
        if len(opcodes) > 1:
            ambiguous.update(opcodes)
    ambiguous_set = frozenset(ambiguous)
    return ResolutionResult(
        tuple(message for message in messages if message.observed_opcode not in ambiguous_set),
        ambiguous_set,
    )


def _profile_mode(semantic: str, payload: bytes) -> str:
    parsed = _complete(payload)
    if parsed is None:
        return "profile_malformed"
    if semantic in _STRONG_PROFILE_SEMANTICS and _looks_like(semantic, payload, configured=True):
        return "profile"
    if semantic in {"luckydraw_operate_re", "photo_operate_re"}:
        operations = protobuf_varints(parsed, 2)
        status = protobuf_varints(parsed, 3)
        if len(operations) == 1 and 0 < operations[0] <= 0x7FFFFFFF and len(status) <= 1 \
                and not any(field.number in (2, 3) and field.wire_type != 0 for field in parsed.fields):
            if status and status[0] != 0:
                return "profile_ignored_error"
            if operations[0] != 1 and (
                semantic == "photo_operate_re"
                or (operations[0] in (2, 4) and completed_draw_results(parsed) is not None)
            ):
                return "profile_operation"
    return "profile_unvalidated" if semantic in _STRONG_PROFILE_SEMANTICS else "profile"


def _prefer_validated_profile(messages: list[GameMessage]) -> list[GameMessage]:
    latest_profile = {message.command_id: message.frame_offset for message in messages
                      if message.resolution_mode == "profile"}
    latest_fallback = {message.command_id: message.frame_offset for message in messages
                       if message.resolution_mode == "content_fallback"}
    preferred = []
    for message in messages:
        profile_offset = latest_profile.get(message.command_id)
        fallback_offset = latest_fallback.get(message.command_id)
        if message.resolution_mode == "content_fallback" and profile_offset is not None:
            continue
        if message.resolution_mode == "profile_unvalidated":
            if profile_offset is not None and message.frame_offset < profile_offset:
                message = replace(message, resolution_mode="profile_recovered")
            elif profile_offset is None and fallback_offset is not None and message.frame_offset < fallback_offset:
                continue
        preferred.append(message)
    return preferred


def resolve_messages_with_diagnostics(
    stream: DecodedServerStream | DecodedClientStream,
    profile: CompatibilityProfile,
    *,
    capture_id: str | None = None,
) -> ResolutionResult:
    """Return normalized semantic messages; fallback is accepted only when unique."""
    client_direction = isinstance(stream, DecodedClientStream)
    allowed_profile_semantics = (
        _CLIENT_FALLBACK_SEMANTICS
        if client_direction
        else set(SEMANTIC_IDS) - _CLIENT_FALLBACK_SEMANTICS
    )
    configured = {
        opcode: name
        for name, values in profile.business_opcodes.items()
        if name in allowed_profile_semantics
        for opcode in values
    }
    fallback_semantics = (
        _CLIENT_FALLBACK_SEMANTICS
        if client_direction
        else _SERVER_FALLBACK_SEMANTICS
    )
    result: list[GameMessage] = []
    ambiguous: set[int] = set()
    for frame in stream.frames:
        candidates: list[tuple[int, bytes, str, int | None]] = []
        if frame.type_id in configured:
            candidates.append((frame.type_id, frame.payload, "profile", None))
        elif frame.type_id not in profile.server_business_wrapper_type_ids:
            candidates.append((frame.type_id, frame.payload, "content_fallback", None))
        if (
            frame.type_id in profile.server_business_wrapper_type_ids
            or frame.type_id not in configured
        ):
            wrapped = _unwrap(frame)
            if wrapped:
                candidates.append((wrapped[0], wrapped[1], "profile" if frame.type_id in profile.server_business_wrapper_type_ids else "content_fallback", frame.type_id))
        evidence: dict[str, tuple[int, bytes, str, int | None]] = {}
        for observed, payload, source, wrapper in candidates:
            configured_semantic = configured.get(observed)
            matches = [name for name in fallback_semantics if _looks_like(name, payload)]
            mode = _profile_mode(configured_semantic, payload) if configured_semantic else None
            if mode == "profile_malformed" and client_direction:
                continue
            if len(matches) > 1 and mode != "profile":
                ambiguous.add(observed)
            elif len(matches) == 1 and (mode is None or (
                mode == "profile_unvalidated" and matches[0] != configured_semantic
            )):
                evidence.setdefault(matches[0], (observed, payload, "content_fallback", wrapper))
            elif configured_semantic and mode is not None and (
                source == "profile" or mode == "profile"
            ):
                evidence.setdefault(configured_semantic, (
                    observed, payload, mode if source == "profile" else source, wrapper
                ))
        if len(evidence) == 1:
            semantic, (observed, payload, mode, wrapper) = next(iter(evidence.items()))
            result.append(_message(SEMANTIC_IDS[semantic], payload, frame, mode, stream.reassembly.stream_id, capture_id, mode=mode, observed=observed, wrapper=wrapper))
        elif len(evidence) > 1:
            ambiguous.update(observed for observed, _, _, _ in evidence.values())
    resolution = _without_ambiguous_observed_mappings(_prefer_validated_profile(result))
    return ResolutionResult(
        tuple(message for message in resolution.messages if message.observed_opcode not in ambiguous),
        resolution.ambiguous_observed_opcodes | frozenset(ambiguous),
    )


def resolve_messages(stream: DecodedServerStream | DecodedClientStream, profile: CompatibilityProfile, *, capture_id: str | None = None) -> tuple[GameMessage, ...]:
    resolution = resolve_messages_with_diagnostics(stream, profile, capture_id=capture_id)
    return tuple(message for message in resolution.messages
                 if message.resolution_mode != "profile_malformed")


def enforce_capture_mapping_consistency(
    messages: list[GameMessage] | tuple[GameMessage, ...],
) -> ResolutionResult:
    """Reject an observed opcode that maps to multiple semantics in one capture."""
    return _without_ambiguous_observed_mappings(messages)
