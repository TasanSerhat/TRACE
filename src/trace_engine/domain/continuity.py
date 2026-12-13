"""ContinuityAnalyzer (ARCHITECTURE.md Sections 4.2 and 4.4).

Audit order (Section 4.4):
  step 3 - ``check_order`` runs on the raw stream, in original file order (FR-06);
  step 4 - ``normalize`` sorts by sequence number and removes duplicates, so that
           displaced records do not produce phantom gaps in the later gap analysis;
  step 5 - ``check_continuity`` finds missing ranges on the normalized stream (FR-07) and
           ``check_recoverability`` classifies them using backup sources (FR-08).
"""

from bisect import bisect_left, bisect_right
from itertools import pairwise

from trace_engine.contracts.codes import FindingCode
from trace_engine.contracts.models import AuditFinding, InternalRecord


def _group_by_source(records: list[InternalRecord]) -> dict[str, list[InternalRecord]]:
    """Split records per source, keeping file order and first-appearance order of sources."""
    streams: dict[str, list[InternalRecord]] = {}
    for record in records:
        streams.setdefault(record.source_id, []).append(record)
    return streams


def _check_stream_order(stream: list[InternalRecord]) -> list[AuditFinding]:
    findings: list[AuditFinding] = []
    seen: set[int] = set()
    last_in_order: InternalRecord | None = None  # record with the highest sequence_no so far

    for record in stream:
        seq = record.sequence_no

        if seq in seen:
            findings.append(
                AuditFinding(
                    finding_code=FindingCode.DUPLICATE_RECORD_DETECTED,
                    source_id=record.source_id,
                    start_seq=seq,
                    end_seq=seq,
                    event_timestamp=record.timestamp,
                    expected_value="single occurrence",
                    observed_value="repeated occurrence",
                    message=f"Duplicate record: sequence number {seq} appears more than once.",
                )
            )
            continue
        seen.add(seq)

        if last_in_order is not None and seq < last_in_order.sequence_no:
            findings.append(
                AuditFinding(
                    finding_code=FindingCode.SEQUENCE_ORDER_ANOMALY,
                    source_id=record.source_id,
                    start_seq=seq,
                    end_seq=last_in_order.sequence_no,
                    event_timestamp=record.timestamp,
                    expected_value=f"sequence_no > {last_in_order.sequence_no}",
                    observed_value=str(seq),
                    message=(
                        f"Order violation: record {seq} appears after record "
                        f"{last_in_order.sequence_no}."
                    ),
                )
            )
            continue

        # Time-flow is only checked between records that are in sequence order, so a
        # displaced record is reported once (as an order violation), not twice.
        if last_in_order is not None and record.timestamp < last_in_order.timestamp:
            findings.append(
                AuditFinding(
                    finding_code=FindingCode.TIMESTAMP_MONOTONICITY_ANOMALY,
                    source_id=record.source_id,
                    start_seq=last_in_order.sequence_no,
                    end_seq=seq,
                    event_timestamp=record.timestamp,
                    expected_value=f"timestamp >= {last_in_order.timestamp:.3f}",
                    observed_value=f"{record.timestamp:.3f}",
                    message=(
                        f"Time-flow violation: record {seq} has an earlier event time than "
                        f"record {last_in_order.sequence_no}."
                    ),
                )
            )
        last_in_order = record

    return findings


def check_order(records: list[InternalRecord]) -> list[AuditFinding]:
    """Detect order violations, time going backwards and duplicates (FR-06).

    Must be called on the raw stream in original file order. Each source is checked
    separately. Findings are returned in stream order, so the result is deterministic.
    """
    findings: list[AuditFinding] = []
    for stream in _group_by_source(records).values():
        findings.extend(_check_stream_order(stream))
    return findings


def normalize(records: list[InternalRecord]) -> list[InternalRecord]:
    """Sort each source by sequence number and drop duplicates (Section 4.4, step 4).

    The first occurrence of a duplicated sequence number (in file order) is kept.
    Sources stay in their first-appearance order. The input list is not modified.
    """
    normalized: list[InternalRecord] = []
    for stream in _group_by_source(records).values():
        unique: dict[int, InternalRecord] = {}
        for record in stream:
            unique.setdefault(record.sequence_no, record)
        normalized.extend(unique[seq] for seq in sorted(unique))
    return normalized


FIRST_SEQUENCE_NO = 1  # docs/SHARED_FORMATS.md section 1


def _gap_finding(
    source_id: str, start: int, end: int, timestamp: float, observed: str, where: str
) -> AuditFinding:
    return AuditFinding(
        finding_code=FindingCode.SEQUENCE_GAP_DETECTED,
        source_id=source_id,
        start_seq=start,
        end_seq=end,
        event_timestamp=timestamp,
        expected_value=f"sequence_no {start}",
        observed_value=observed,
        message=f"Missing record range {start}-{end} ({end - start + 1} records) {where}.",
    )


def check_continuity(
    records: list[InternalRecord], expected_last_seq: int | None = None
) -> list[AuditFinding]:
    """Report each missing record range per source with its start and end (FR-07).

    Must be called on the output of ``normalize`` so that displaced or duplicated
    records do not produce phantom gaps (Section 4.4). Detects missing records at the
    start of a stream (numbering starts at 1) and between records. A stream that was
    cut at the end can only be detected when ``expected_last_seq`` is given, for example
    the last sequence number seen in a backup source (Section 10, truncation).

    ``event_timestamp`` is the time of the last record before the gap (or of the first
    record after it, for a gap at the start of the stream).
    """
    findings: list[AuditFinding] = []
    for source_id, stream in _group_by_source(records).items():
        first = stream[0]
        if first.sequence_no > FIRST_SEQUENCE_NO:
            findings.append(
                _gap_finding(
                    source_id,
                    FIRST_SEQUENCE_NO,
                    first.sequence_no - 1,
                    first.timestamp,
                    f"stream starts at {first.sequence_no}",
                    "at the start of the stream",
                )
            )

        for prev, curr in pairwise(stream):
            if curr.sequence_no > prev.sequence_no + 1:
                findings.append(
                    _gap_finding(
                        source_id,
                        prev.sequence_no + 1,
                        curr.sequence_no - 1,
                        prev.timestamp,
                        f"{curr.sequence_no} follows {prev.sequence_no}",
                        f"between records {prev.sequence_no} and {curr.sequence_no}",
                    )
                )

        last = stream[-1]
        if expected_last_seq is not None and last.sequence_no < expected_last_seq:
            findings.append(
                _gap_finding(
                    source_id,
                    last.sequence_no + 1,
                    expected_last_seq,
                    last.timestamp,
                    f"stream ends at {last.sequence_no}",
                    "at the end of the stream",
                )
            )
    return findings


def _recoverability_finding(
    gap: AuditFinding, start: int, end: int, holders: tuple[str, ...]
) -> AuditFinding:
    if holders:
        names = ", ".join(holders)
        return AuditFinding(
            finding_code=FindingCode.RECOVERABLE_FROM_SECONDARY,
            source_id=gap.source_id,
            start_seq=start,
            end_seq=end,
            event_timestamp=gap.event_timestamp,
            expected_value="present in a backup source",
            observed_value=names,
            message=f"Missing range {start}-{end} is recoverable from backup source(s): {names}.",
        )
    return AuditFinding(
        finding_code=FindingCode.UNRECOVERABLE_GAP,
        source_id=gap.source_id,
        start_seq=start,
        end_seq=end,
        event_timestamp=gap.event_timestamp,
        expected_value="present in a backup source",
        observed_value="not found in any backup source",
        message=f"Missing range {start}-{end} is not present in any backup source.",
    )


def check_recoverability(
    gap_findings: list[AuditFinding], backup_streams: dict[str, list[InternalRecord]]
) -> list[AuditFinding]:
    """Classify each missing range as recoverable from backup or unrecoverable (FR-08).

    ``backup_streams`` maps source_id to that source's records; the caller passes only
    verified records (integrity is checked before this step, Section 4.4). A source is
    never used as a backup for its own gaps. Ranges are matched by sequence number,
    which all sources share (docs/SHARED_FORMATS.md section 1).

    If backups cover only part of a range, the range is split: each sub-range gets its
    own finding, naming the backup sources that hold it, or ``UNRECOVERABLE_GAP``.
    Findings that are not ``SEQUENCE_GAP_DETECTED`` are ignored.

    Work grows with the number of backup records inside a range, not with the range's
    width, so a forged huge sequence number (e.g. 10**9) cannot stall the audit.
    """
    available = {
        source_id: sorted({record.sequence_no for record in stream})
        for source_id, stream in sorted(backup_streams.items())
    }

    findings: list[AuditFinding] = []
    for gap in gap_findings:
        if gap.finding_code is not FindingCode.SEQUENCE_GAP_DETECTED:
            continue
        backups = {sid: seqs for sid, seqs in available.items() if sid != gap.source_id}

        # Holder sets can only change where a backup's coverage starts or stops, so only
        # those points (plus the start of the gap) need to be examined.
        inside: dict[str, set[int]] = {}
        boundaries = {gap.start_seq}
        for sid, seqs in backups.items():
            lo = bisect_left(seqs, gap.start_seq)
            hi = bisect_right(seqs, gap.end_seq)
            inside[sid] = set(seqs[lo:hi])
            for seq in seqs[lo:hi]:
                boundaries.update((seq, seq + 1))
        points = sorted(b for b in boundaries if b <= gap.end_seq)

        run_start = gap.start_seq
        run_holders: tuple[str, ...] | None = None
        for point in points:
            holders = tuple(sid for sid in backups if point in inside[sid])
            if holders != run_holders:
                if run_holders is not None:
                    findings.append(_recoverability_finding(gap, run_start, point - 1, run_holders))
                run_start, run_holders = point, holders
        if run_holders is not None:
            findings.append(_recoverability_finding(gap, run_start, gap.end_seq, run_holders))
    return findings
