"""ContinuityAnalyzer (ARCHITECTURE.md Sections 4.2 and 4.4).

Audit order (Section 4.4):
  step 3 - ``check_order`` runs on the raw stream, in original file order (FR-06);
  step 4 - ``normalize`` sorts by sequence number and removes duplicates, so that
           displaced records do not produce phantom gaps in the later gap analysis.
"""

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
