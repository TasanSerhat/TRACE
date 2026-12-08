"""Status-coded audit timeline builder and formatter (ARCHITECTURE.md 4.2, FR-14, AC-07.2).

Maps audit findings onto non-overlapping per-source sequence intervals labeled:
  - GREEN  : Verified / consistent
  - YELLOW : Cross-source deviation
  - RED    : Integrity, continuity, or ingestion violation

When overlapping findings affect the same sequence range, higher severity wins:
RED > YELLOW > GREEN.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from trace_engine.contracts.codes import FindingCode, TimelineStatus
from trace_engine.contracts.models import AuditFinding

_STATUS_SEVERITY: dict[TimelineStatus, int] = {
    TimelineStatus.GREEN: 0,
    TimelineStatus.YELLOW: 1,
    TimelineStatus.RED: 2,
}

_FINDING_STATUS: dict[FindingCode, TimelineStatus] = {
    FindingCode.INTEGRITY_VERIFIED: TimelineStatus.GREEN,
    FindingCode.CONSISTENT: TimelineStatus.GREEN,
    FindingCode.CROSS_SOURCE_DIVERGENCE: TimelineStatus.YELLOW,
    FindingCode.SUSPECT_SOURCE: TimelineStatus.YELLOW,
    FindingCode.AMBIGUOUS_SOURCE_CONFLICT: TimelineStatus.YELLOW,
    FindingCode.HASH_CHAIN_MISMATCH: TimelineStatus.RED,
    FindingCode.CHECKPOINT_SIGNATURE_INVALID: TimelineStatus.RED,
    FindingCode.SEQUENCE_ORDER_ANOMALY: TimelineStatus.RED,
    FindingCode.TIMESTAMP_MONOTONICITY_ANOMALY: TimelineStatus.RED,
    FindingCode.DUPLICATE_RECORD_DETECTED: TimelineStatus.RED,
    FindingCode.SEQUENCE_GAP_DETECTED: TimelineStatus.RED,
    FindingCode.RECOVERABLE_FROM_SECONDARY: TimelineStatus.RED,
    FindingCode.UNRECOVERABLE_GAP: TimelineStatus.RED,
    FindingCode.SCHEMA_VALIDATION_ERROR: TimelineStatus.RED,
    FindingCode.UNSUPPORTED_FORMAT_ERROR: TimelineStatus.RED,
    FindingCode.INVALID_CONFIGURATION_PARAMETER: TimelineStatus.RED,
}

_ANSI_COLORS: dict[TimelineStatus, str] = {
    TimelineStatus.GREEN: "\033[32m",
    TimelineStatus.YELLOW: "\033[33m",
    TimelineStatus.RED: "\033[31m",
}
_ANSI_RESET = "\033[0m"


@dataclass(frozen=True)
class TimelineSegment:
    """A contiguous sequence range for one source with a single timeline status."""

    source_id: str
    start_seq: int
    end_seq: int
    status: TimelineStatus
    codes: tuple[str, ...]


def classify_finding(code: FindingCode) -> TimelineStatus:
    """Return the FR-14 timeline status (GREEN, YELLOW, RED) for a finding code."""
    return _FINDING_STATUS[code]


def _split_sources(source_id: str) -> list[str]:
    parts = [part.strip() for part in source_id.split(",") if part.strip()]
    return parts or ["SYSTEM"]


def build_timeline(findings: Sequence[AuditFinding]) -> list[TimelineSegment]:
    """Build deterministic non-overlapping status timeline segments from audit findings."""
    ranged: dict[str, list[tuple[int, int, TimelineStatus, str]]] = {}
    point_zero: dict[str, list[tuple[TimelineStatus, str]]] = {}

    for finding in findings:
        status = classify_finding(finding.finding_code)
        code = finding.finding_code.value
        for sid in _split_sources(finding.source_id):
            if finding.start_seq <= 0 and finding.end_seq <= 0:
                point_zero.setdefault(sid, []).append((status, code))
            else:
                start = min(finding.start_seq, finding.end_seq)
                end = max(finding.start_seq, finding.end_seq)
                ranged.setdefault(sid, []).append((start, end, status, code))

    segments: list[TimelineSegment] = []

    for sid in sorted(point_zero):
        entries = point_zero[sid]
        worst = max((st for st, _ in entries), key=lambda s: _STATUS_SEVERITY[s])
        codes = tuple(sorted({code for st, code in entries if st is worst}))
        segments.append(TimelineSegment(sid, 0, 0, worst, codes))

    for sid in sorted(ranged):
        intervals = ranged[sid]
        boundaries: set[int] = set()
        for start, end, _, _ in intervals:
            boundaries.add(start)
            boundaries.add(end + 1)
        points = sorted(boundaries)

        source_segments: list[TimelineSegment] = []
        for idx in range(len(points) - 1):
            seg_start = points[idx]
            seg_end = points[idx + 1] - 1
            active = [
                (status, code)
                for start, end, status, code in intervals
                if start <= seg_start and end >= seg_end
            ]
            if not active:
                continue
            worst = max((st for st, _ in active), key=lambda s: _STATUS_SEVERITY[s])
            codes = tuple(sorted({code for st, code in active if st is worst}))

            if (
                source_segments
                and source_segments[-1].end_seq + 1 == seg_start
                and source_segments[-1].status is worst
                and source_segments[-1].codes == codes
            ):
                prev = source_segments[-1]
                source_segments[-1] = TimelineSegment(
                    sid, prev.start_seq, seg_end, worst, codes
                )
            else:
                source_segments.append(TimelineSegment(sid, seg_start, seg_end, worst, codes))

        segments.extend(source_segments)

    return segments


def format_timeline(segments: Sequence[TimelineSegment], use_color: bool = True) -> str:
    """Render timeline segments into a human-readable status summary for CLI display."""
    if not segments:
        return "Timeline: (no audited record ranges)"

    lines = ["Status Timeline (FR-14):"]
    for seg in segments:
        label = f"[{seg.status.value:<6}]"
        if use_color:
            label = f"{_ANSI_COLORS[seg.status]}{label}{_ANSI_RESET}"
        seq_text = (
            "file/config"
            if seg.start_seq == 0 and seg.end_seq == 0
            else f"seq {seg.start_seq}-{seg.end_seq}"
        )
        reason = ", ".join(seg.codes)
        lines.append(f"  {label} {seg.source_id:<14} {seq_text:<18} ({reason})")
    return "\n".join(lines)
