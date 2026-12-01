"""ConsistencyAnalyzer (ARCHITECTURE.md Sections 4.2, 4.4 step 5 and 4.6).

Compares values that independent sources report for the same quantity at the same moment.
Only sensor values are compared here; signatures and hash chains are IntegrityVerifier's job.

  FR-09 - records of different sources are paired when their timestamps differ by at most
          the permitted clock skew (``rules.clock_skew_ms``);
  FR-10 - a paired moment whose values differ by more than the tolerance raises
          ``CROSS_SOURCE_DIVERGENCE``; otherwise it is ``CONSISTENT``;
  FR-11 - with 3+ sources, the source(s) outside a strict majority that agrees within the
          tolerance are flagged ``SUSPECT_SOURCE``; with only two sources, or when no majority
          exists, the moment is an ``AMBIGUOUS_SOURCE_CONFLICT`` showing all values.
"""

from itertools import combinations

from trace_engine.contracts.codes import FindingCode
from trace_engine.contracts.models import AuditFinding, AuditRules, InternalRecord

# (data key, name of the tolerance field in AuditRules, unit). MVP: altitude and speed
# (ARCHITECTURE.md 4.6); engine RPM is a stretch goal.
QUANTITIES = (
    ("altitude_ft", "altitude_tolerance_ft", "ft"),
    ("speed_kt", "speed_tolerance_kt", "kt"),
)

Moment = dict[str, InternalRecord]  # source_id -> record paired at one moment


def _align(streams: dict[str, list[InternalRecord]], clock_skew_ms: float) -> list[Moment]:
    """Pair records of different sources that belong to the same moment (FR-09).

    The earliest unpaired record (ties broken by source_id) anchors a moment; from every other
    source, its next unpaired record joins if it lies within the skew window of the anchor.
    Each record is used at most once. Streams are expected sorted (output of ``normalize``).
    """
    window = clock_skew_ms / 1000.0 + 1e-9  # seconds; epsilon absorbs float rounding
    source_ids = sorted(sid for sid, stream in streams.items() if stream)
    position = dict.fromkeys(source_ids, 0)
    moments: list[Moment] = []

    while True:
        heads = {
            sid: streams[sid][position[sid]]
            for sid in source_ids
            if position[sid] < len(streams[sid])
        }
        if not heads:
            return moments
        anchor_sid = min(heads, key=lambda sid: (heads[sid].timestamp, sid))
        anchor_ts = heads[anchor_sid].timestamp
        moment = {
            sid: record
            for sid, record in heads.items()
            if abs(record.timestamp - anchor_ts) <= window
        }
        for sid in moment:
            position[sid] += 1
        moments.append(moment)


def _majority(values: dict[str, float], tolerance: float) -> tuple[str, ...] | None:
    """Return the unique largest group of sources that agree within ``tolerance`` and form a
    strict majority, or ``None`` if there is no such group (FR-11)."""
    sources = sorted(values)
    for size in range(len(sources) - 1, len(sources) // 2, -1):
        groups = [
            group
            for group in combinations(sources, size)
            if max(values[s] for s in group) - min(values[s] for s in group) <= tolerance
        ]
        if len(groups) == 1:
            return groups[0]
        if groups:
            return None  # two different majorities: cannot tell which one is right
    return None


def _fmt(values: dict[str, float]) -> str:
    return ", ".join(f"{sid}={values[sid]:g}" for sid in sorted(values))


def _check_moment(moment: Moment, rules: AuditRules) -> list[AuditFinding] | None:
    """Return divergence findings for one moment, ``[]`` if consistent, ``None`` if there was
    nothing to compare (fewer than two sources report any quantity)."""
    first = min(r.sequence_no for r in moment.values())
    last = max(r.sequence_no for r in moment.values())
    timestamp = min(r.timestamp for r in moment.values())
    compared = False
    findings: list[AuditFinding] = []

    for key, tolerance_field, unit in QUANTITIES:
        values = {sid: r.data[key] for sid, r in moment.items() if key in r.data}
        if len(values) < 2:
            continue
        compared = True
        tolerance = getattr(rules, tolerance_field)
        spread = max(values.values()) - min(values.values())
        if spread <= tolerance:
            continue

        involved = ",".join(sorted(values))
        expected = f"{key} difference <= {tolerance:g} {unit}"
        findings.append(
            AuditFinding(
                finding_code=FindingCode.CROSS_SOURCE_DIVERGENCE,
                source_id=involved,
                start_seq=first,
                end_seq=last,
                event_timestamp=timestamp,
                expected_value=expected,
                observed_value=_fmt(values),
                message=(
                    f"Cross-source disagreement on {key}: values differ by {spread:g} {unit} "
                    f"(limit {tolerance:g} {unit})."
                ),
            )
        )

        majority = _majority(values, tolerance) if len(values) >= 3 else None
        if majority is None:
            reason = (
                "only two sources" if len(values) == 2 else "no majority agrees within the limit"
            )
            findings.append(
                AuditFinding(
                    finding_code=FindingCode.AMBIGUOUS_SOURCE_CONFLICT,
                    source_id=involved,
                    start_seq=first,
                    end_seq=last,
                    event_timestamp=timestamp,
                    expected_value=expected,
                    observed_value=_fmt(values),
                    message=f"Ambiguous conflict on {key}: {reason}, the faulty source "
                    "cannot be determined.",
                )
            )
            continue

        reference = sum(values[s] for s in majority) / len(majority)
        for sid in sorted(set(values) - set(majority)):
            record = moment[sid]
            findings.append(
                AuditFinding(
                    finding_code=FindingCode.SUSPECT_SOURCE,
                    source_id=sid,
                    start_seq=record.sequence_no,
                    end_seq=record.sequence_no,
                    event_timestamp=record.timestamp,
                    expected_value=f"{key} ~ {reference:g} {unit} ({', '.join(majority)})",
                    observed_value=f"{values[sid]:g}",
                    message=(
                        f"Suspect source: {sid} reports {key}={values[sid]:g} {unit}, while "
                        f"{', '.join(majority)} agree on ~{reference:g} {unit}."
                    ),
                )
            )

    return findings if compared else None


def _consistent(sources: tuple[str, ...], moments: list[Moment]) -> AuditFinding:
    first = min(r.sequence_no for r in moments[0].values())
    last = max(r.sequence_no for r in moments[-1].values())
    return AuditFinding(
        finding_code=FindingCode.CONSISTENT,
        source_id=",".join(sources),
        start_seq=first,
        end_seq=last,
        event_timestamp=min(r.timestamp for r in moments[0].values()),
        expected_value="all differences within limits",
        observed_value=f"{len(moments)} paired moments consistent",
        message=f"Sources {', '.join(sources)} are consistent for records {first}-{last}.",
    )


def check_consistency(
    streams: dict[str, list[InternalRecord]], rules: AuditRules
) -> list[AuditFinding]:
    """Cross-source consistency analysis (FR-09 - FR-11).

    ``streams`` maps source_id to that source's normalized records. Moments where every
    compared quantity is within its limit are merged into ``CONSISTENT`` ranges (a range ends
    when a divergence occurs, a moment cannot be compared, or the set of sources changes), so
    the report stays small. Every divergent moment gets its own findings with full evidence.
    Records that could not be paired with any other source are not compared.
    """
    findings: list[AuditFinding] = []
    run: list[Moment] = []
    run_sources: tuple[str, ...] = ()

    def close_run() -> None:
        if run:
            findings.append(_consistent(run_sources, run))
            run.clear()

    for moment in _align(streams, rules.clock_skew_ms):
        result = _check_moment(moment, rules) if len(moment) >= 2 else None
        if result is None or result:
            close_run()
            findings.extend(result or [])
            continue
        sources = tuple(sorted(moment))
        if sources != run_sources:
            close_run()
            run_sources = sources
        run.append(moment)
    close_run()
    return findings
