"""PC export-layer compatibility projection for partial wardrobe evidence."""

from __future__ import annotations

import copy
from typing import Any


COMPATIBILITY_EXPORT_POLICY = "COMPATIBILITY_ZERO_FILL"
COMPATIBILITY_DATA_QUALITY = "DEGRADED_COMPATIBILITY"
RELAXABLE_BLOCKERS = frozenset({
    "transport_capture_incomplete",
    "wardrobe_snapshot_incomplete",
    "standard_wardrobe_incomplete",
    "draw_evidence_conflicted_or_incomplete",
    "draw_count_unobserved",
    "shot_src_snapshot_incomplete",
    "background_ownership_unknown",
})


def _wardrobe(report: dict[str, Any]) -> dict[str, Any] | None:
    coverage = report.get("data_coverage")
    if not isinstance(coverage, dict):
        return None
    wardrobe = coverage.get("wardrobe_presence")
    return wardrobe if isinstance(wardrobe, dict) else None


def valid_standard_fashion(item: Any) -> bool:
    fashion_id = (
        item.get("fashion_index", item.get("fashion_id"))
        if isinstance(item, dict)
        else None
    )
    return bool(
        isinstance(item, dict)
        and item.get("kind") == "standard"
        and item.get("entry_present") is True
        and item.get("source_command") in (576, 577, 610, 734)
        and isinstance(fashion_id, int)
        and not isinstance(fashion_id, bool)
        and fashion_id > 0
        and type(item.get("owned")) is bool
        and (type(item.get("ui_owned")) is bool or item.get("ui_owned") is None)
        and isinstance(item.get("observed_fields"), list)
        and 1 in item["observed_fields"]
    )


def _valid_diy_fashion(item: Any) -> bool:
    return bool(
        isinstance(item, dict)
        and item.get("kind") == "diy_instance"
        and item.get("entry_present") is True
        and isinstance(item.get("source_command"), int)
        and not isinstance(item.get("source_command"), bool)
        and isinstance(item.get("diy_fashion_id"), int)
        and not isinstance(item.get("diy_fashion_id"), bool)
        and item["diy_fashion_id"] > 0
        and type(item.get("owned")) is bool
        and type(item.get("ui_owned")) is bool
        and isinstance(item.get("observed_fields"), list)
        and 3 in item["observed_fields"]
    )


def _valid_fashion_list(value: Any) -> bool:
    return isinstance(value, list) and any(
        valid_standard_fashion(item) for item in value
    )


def has_wardrobe_evidence(report: dict[str, Any]) -> bool:
    """Return true only for a decoded snapshot or at least one decoded fashion."""
    wardrobe = _wardrobe(report)
    if wardrobe is None:
        return False
    if wardrobe.get("snapshot_observed") is True:
        snapshot_messages = wardrobe.get("snapshot_messages")
        complete_messages = wardrobe.get("complete_snapshot_messages")
        fashions = wardrobe.get("fashions")
        standard_count = wardrobe.get("standard_fashion_count")
        diy_count = wardrobe.get("diy_fashion_count")
        return (
            type(snapshot_messages) is int
            and snapshot_messages > 0
            and type(complete_messages) is int
            and complete_messages > 0
            and isinstance(fashions, list)
            and type(standard_count) is int
            and standard_count >= 0
            and type(diy_count) is int
            and diy_count >= 0
            and standard_count
            == sum(valid_standard_fashion(item) for item in fashions)
            and diy_count == sum(_valid_diy_fashion(item) for item in fashions)
            and standard_count + diy_count == len(fashions)
        )
    return _valid_fashion_list(wardrobe.get("compatibility_fashions")) or _valid_fashion_list(
        wardrobe.get("fashions")
    )


def _object(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def report_blockers(report: dict[str, Any]) -> list[str]:
    """Derive export blockers from strict evidence, including older reports."""
    verdict = _object(report.get("verdict"))
    requirements = _object(verdict.get("requirements"))
    supplied = verdict.get("blockers", [])
    blockers = list(supplied) if isinstance(supplied, list) and all(
        isinstance(item, str) for item in supplied
    ) else ["invalid_export_verdict"]
    protocol = _object(report.get("protocol_decode"))
    profile = _object(protocol.get("compatibility_profile"))
    coverage = _object(report.get("data_coverage"))
    wardrobe = _object(coverage.get("wardrobe_presence"))
    catalog = _object(wardrobe.get("catalog"))
    draw = _object(coverage.get("draw_count"))
    pool = _object(coverage.get("pool_presence"))
    shot = _object(coverage.get("shot_src_unlocks"))
    conflicting_statuses = ("partial", "observed_error", "instrumentation_unreadable")
    conditions = (
        ("protocol_unreadable", protocol.get("status") in ("decode_error", "unreadable", "instrumentation_unreadable")
         or report.get("analysis_status") in ("unreadable", "instrumentation_unreadable")
         or verdict.get("status") in ("unreadable", "instrumentation_unreadable")),
        ("target_protocol_not_observed", protocol.get("status") == "unobserved"
         or "not_triggered" in (report.get("analysis_status"), verdict.get("status"))),
        ("opcode_mapping_ambiguous", bool(profile.get("ambiguous_observed_opcodes"))
         or requirements.get("opcode_mapping_unambiguous") is False),
        ("opcode_mapping_unvalidated", profile.get("resolution_mode") == "profile_unvalidated"
         or requirements.get("opcode_mapping_validated") is False),
        ("account_identity_conflicted", any(
            _object(source.get("account_identity")).get("status") == "conflict"
            for source in (report, protocol)
        ) or requirements.get("account_identity_consistent") is False),
        ("catalog_metadata_unavailable_or_incompatible", catalog.get("status") in ("ambiguous", "incompatible")
         or requirements.get("catalog_metadata_compatible") is False),
        ("protocol_unreadable", wardrobe.get("status") == "instrumentation_unreadable"),
        ("transport_capture_incomplete", protocol.get("status") == "partial"),
        ("wardrobe_snapshot_incomplete", wardrobe.get("snapshot_complete") is not True
         or wardrobe.get("status") in conflicting_statuses),
        ("standard_wardrobe_incomplete", wardrobe.get("standard_wardrobe_complete") is not True),
        ("draw_evidence_conflicted_or_incomplete", draw.get("status") in conflicting_statuses
         or pool.get("status") in conflicting_statuses
         or (type(draw.get("draws_after_snapshot")) is int and draw["draws_after_snapshot"] > 0)
         or (draw.get("snapshot_observed") is True and draw.get("snapshot_complete") is not True)),
        ("draw_count_unobserved", draw.get("snapshot_complete") is not True
         and draw.get("status") not in conflicting_statuses),
        ("shot_src_snapshot_incomplete", shot.get("snapshot_complete") is not True
         or shot.get("status") in conflicting_statuses),
        ("background_ownership_unknown", shot.get("snapshot_complete") is not True
         or shot.get("status") in conflicting_statuses),
    )
    for reason, blocked in conditions:
        if blocked and reason not in blockers:
            blockers.append(reason)
    return blockers


def apply_compatibility_mode(
    strict_report: dict[str, Any],
    enabled: bool = True,
) -> dict[str, Any]:
    """Project only the known incomplete-data blockers after decoding wardrobe evidence."""
    if not isinstance(strict_report, dict):
        raise TypeError("report must be an object")
    projected = copy.deepcopy(strict_report)
    marker: dict[str, Any] = {
        "enabled": bool(enabled),
        "applied": False,
        "zero_fill_missing": True,
        "missing_value": 0,
        "conflict_resolution": "last_successfully_decoded_value_with_canonical_source_priority",
        "strict_source_untouched": True,
        "strict_requirements_preserved": True,
        "account_identity_guard": "unchanged",
        "relaxed_blockers": [],
    }
    projected["compatibility_mode"] = marker
    if not enabled or not has_wardrobe_evidence(projected):
        return projected

    verdict = projected.get("verdict")
    if not isinstance(verdict, dict):
        verdict = {}
    blockers = report_blockers(strict_report)
    marker["relaxed_blockers"] = [reason for reason in blockers if reason in RELAXABLE_BLOCKERS]
    if "account_identity_conflicted" in blockers:
        marker["account_identity_guard"] = "blocked"
    verdict["blockers"] = [reason for reason in blockers if reason not in RELAXABLE_BLOCKERS]
    projected["verdict"] = verdict
    if verdict["blockers"]:
        projected["export_allowed"] = False
    if not marker["relaxed_blockers"] or verdict["blockers"]:
        return projected
    verdict["status"] = "readable"
    verdict["data_quality"] = COMPATIBILITY_DATA_QUALITY
    verdict["export_policy"] = COMPATIBILITY_EXPORT_POLICY
    limitations = verdict.get("limitations")
    if not isinstance(limitations, list):
        limitations = []
    if "compatibility_zero_fill_enabled" not in limitations:
        limitations.append("compatibility_zero_fill_enabled")
    verdict["limitations"] = limitations

    marker["applied"] = True
    projected["analysis_status"] = "readable"
    projected["export_allowed"] = True
    projected["verdict"] = verdict
    return projected


def is_compatibility_report(report: Any) -> bool:
    marker = report.get("compatibility_mode") if isinstance(report, dict) else None
    return isinstance(marker, dict) and marker.get("applied") is True


apply = apply_compatibility_mode
is_applied = is_compatibility_report
