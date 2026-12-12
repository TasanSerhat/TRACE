from trace_engine.contracts.codes import FindingCode
from trace_engine.contracts.hashing import GENESIS_HASH, compute_hash
from trace_engine.contracts.models import InternalRecord
from trace_engine.domain.continuity import (
    check_continuity,
    check_order,
    check_recoverability,
    normalize,
)

T0 = 1_700_000_000.0


def make_stream(seqs, source_id="FDR", timestamps=None):
    """Build a hash-chained stream; timestamps default to 1 Hz from T0 by sequence number."""
    records = []
    prev = GENESIS_HASH
    for i, seq in enumerate(seqs):
        ts = timestamps[i] if timestamps else T0 + seq
        data = {"altitude_ft": 10000.0, "speed_kt": 440.0}
        h = compute_hash(prev, seq, ts, source_id, data)
        records.append(InternalRecord(seq, ts, source_id, data, prev, h))
        prev = h
    return records


def codes(findings):
    return [f.finding_code for f in findings]


# --- check_order (FR-06) ---


def test_clean_stream_has_no_findings():
    assert check_order(make_stream(range(1, 101))) == []


def test_empty_stream_has_no_findings():
    assert check_order([]) == []


def test_order_violation_ac_03_1():
    findings = check_order(make_stream([1002, 1004, 1003, 1005]))
    assert codes(findings) == [FindingCode.SEQUENCE_ORDER_ANOMALY]
    f = findings[0]
    assert (f.source_id, f.start_seq, f.end_seq) == ("FDR", 1003, 1004)
    assert f.observed_value == "1003"


def test_swapped_records_do_not_also_raise_time_flow_violation():
    # Swapped records carry their original timestamps, so time also goes backwards;
    # this must be reported only once, as an order violation.
    findings = check_order(make_stream([1, 2, 4, 3, 5]))
    assert codes(findings) == [FindingCode.SEQUENCE_ORDER_ANOMALY]


def test_time_flow_violation_ac_03_2():
    findings = check_order(make_stream([1, 2, 3], timestamps=[T0 + 1, T0 + 2, T0 + 1.5]))
    assert codes(findings) == [FindingCode.TIMESTAMP_MONOTONICITY_ANOMALY]
    f = findings[0]
    assert (f.start_seq, f.end_seq, f.event_timestamp) == (2, 3, T0 + 1.5)


def test_equal_timestamps_are_not_a_violation():
    assert check_order(make_stream([1, 2], timestamps=[T0, T0])) == []


def test_duplicate_record_ac_03_3():
    findings = check_order(make_stream([1, 2, 3, 3, 4]))
    assert codes(findings) == [FindingCode.DUPLICATE_RECORD_DETECTED]
    assert (findings[0].start_seq, findings[0].end_seq) == (3, 3)


def test_non_adjacent_duplicate_is_not_reported_as_order_violation():
    findings = check_order(make_stream([1, 2, 3, 4, 2, 5]))
    assert codes(findings) == [FindingCode.DUPLICATE_RECORD_DETECTED]
    assert findings[0].start_seq == 2


def test_gap_alone_is_not_an_order_problem():
    # Missing ranges are FR-07 (check_continuity), not FR-06.
    assert check_order(make_stream([1, 2, 10, 11])) == []


def test_sources_are_checked_independently():
    fdr = make_stream([1, 2, 3], "FDR")
    tel = make_stream([1, 3, 2], "TELEMETRY")
    interleaved = [fdr[0], tel[0], fdr[1], tel[1], fdr[2], tel[2]]
    findings = check_order(interleaved)
    assert codes(findings) == [FindingCode.SEQUENCE_ORDER_ANOMALY]
    assert findings[0].source_id == "TELEMETRY"


def test_every_finding_has_nfr_06_evidence_fields():
    stream = make_stream([1, 3, 2, 2, 4], timestamps=[T0 + 1, T0 + 3, T0 + 2, T0 + 2, T0])
    for f in check_order(stream):
        assert f.source_id and f.message
        assert f.start_seq <= f.end_seq
        assert f.expected_value is not None and f.observed_value is not None


def test_check_order_is_deterministic():
    stream = make_stream([1, 3, 2, 2, 5, 4])
    assert check_order(stream) == check_order(stream)


# --- normalize (Section 4.4, step 4) ---


def test_normalize_sorts_by_sequence_number():
    result = normalize(make_stream([1002, 1004, 1003]))
    assert [r.sequence_no for r in result] == [1002, 1003, 1004]


def test_normalize_removes_duplicates_keeping_first_occurrence():
    stream = make_stream([1, 2, 3])
    dup = InternalRecord(2, T0 + 99, "FDR", {"altitude_ft": 1.0}, "x", "y")
    result = normalize([stream[0], stream[1], dup, stream[2]])
    assert [r.sequence_no for r in result] == [1, 2, 3]
    assert result[1] is stream[1]


def test_normalize_keeps_gaps():
    result = normalize(make_stream([1, 2, 10]))
    assert [r.sequence_no for r in result] == [1, 2, 10]


def test_normalize_groups_sources_in_first_appearance_order():
    fdr = make_stream([2, 1], "FDR")
    nav = make_stream([2, 1], "NAVIGATION")
    result = normalize([nav[0], fdr[0], nav[1], fdr[1]])
    assert [(r.source_id, r.sequence_no) for r in result] == [
        ("NAVIGATION", 1),
        ("NAVIGATION", 2),
        ("FDR", 1),
        ("FDR", 2),
    ]


def test_normalize_does_not_modify_input():
    stream = make_stream([3, 1, 2])
    before = list(stream)
    normalize(stream)
    assert stream == before


# --- check_continuity (FR-07) ---


def ranges(findings):
    return [(f.finding_code, f.source_id, f.start_seq, f.end_seq) for f in findings]


def test_continuous_stream_has_no_gaps():
    assert check_continuity(make_stream(range(1, 101))) == []


def test_empty_stream_has_no_gaps():
    assert check_continuity([]) == []


def test_missing_range_ac_04_1():
    stream = make_stream([1199, 1200, 1245, 1246])
    gaps = [f for f in check_continuity(stream) if f.start_seq > 1]
    assert ranges(gaps) == [(FindingCode.SEQUENCE_GAP_DETECTED, "FDR", 1201, 1244)]
    assert gaps[0].event_timestamp == T0 + 1200


def test_record_deletion_s_02():
    stream = make_stream(list(range(1, 1005)) + list(range(1021, 1031)))
    assert ranges(check_continuity(stream)) == [
        (FindingCode.SEQUENCE_GAP_DETECTED, "FDR", 1005, 1020)
    ]


def test_single_missing_record():
    assert ranges(check_continuity(make_stream([1, 2, 4]))) == [
        (FindingCode.SEQUENCE_GAP_DETECTED, "FDR", 3, 3)
    ]


def test_missing_records_at_start_of_stream():
    assert ranges(check_continuity(make_stream([5, 6, 7]))) == [
        (FindingCode.SEQUENCE_GAP_DETECTED, "FDR", 1, 4)
    ]


def test_truncation_needs_expected_last_seq():
    stream = make_stream(range(1, 1451))
    assert check_continuity(stream) == []
    assert ranges(check_continuity(stream, expected_last_seq=2000)) == [
        (FindingCode.SEQUENCE_GAP_DETECTED, "FDR", 1451, 2000)
    ]


def test_reordering_after_normalize_gives_no_phantom_gap_s_04():
    raw = make_stream([1, 2, 4, 3, 5, 5, 6])
    assert check_order(raw)  # the order problem is still reported
    assert check_continuity(normalize(raw)) == []


def test_gaps_are_reported_per_source():
    fdr = make_stream([1, 2, 5], "FDR")
    nav = make_stream([1, 3], "NAVIGATION")
    assert ranges(check_continuity(fdr + nav)) == [
        (FindingCode.SEQUENCE_GAP_DETECTED, "FDR", 3, 4),
        (FindingCode.SEQUENCE_GAP_DETECTED, "NAVIGATION", 2, 2),
    ]


# --- check_recoverability (FR-08) ---


def test_recoverable_from_backup_ac_04_2():
    primary = make_stream(list(range(1, 1201)) + list(range(1245, 1300)), "FDR")
    gaps = check_continuity(primary)
    backups = {"TELEMETRY": make_stream(range(1, 1300), "TELEMETRY")}
    result = check_recoverability(gaps, backups)
    assert ranges(result) == [(FindingCode.RECOVERABLE_FROM_SECONDARY, "FDR", 1201, 1244)]
    assert result[0].observed_value == "TELEMETRY"


def test_unrecoverable_ac_04_3():
    gaps = check_continuity(make_stream([1, 2, 10], "FDR"))
    backups = {"TELEMETRY": make_stream([1, 2, 10], "TELEMETRY")}
    assert ranges(check_recoverability(gaps, backups)) == [
        (FindingCode.UNRECOVERABLE_GAP, "FDR", 3, 9)
    ]


def test_no_backups_means_unrecoverable():
    gaps = check_continuity(make_stream([1, 3]))
    assert ranges(check_recoverability(gaps, {})) == [(FindingCode.UNRECOVERABLE_GAP, "FDR", 2, 2)]


def test_partial_data_loss_s_06():
    primary = make_stream(range(1, 1451), "FDR")
    secondary = make_stream(range(1, 2001), "TELEMETRY")
    gaps = check_continuity(primary, expected_last_seq=2000)
    assert ranges(check_recoverability(gaps, {"TELEMETRY": secondary})) == [
        (FindingCode.RECOVERABLE_FROM_SECONDARY, "FDR", 1451, 2000)
    ]


def test_partially_covered_range_is_split():
    gaps = check_continuity(make_stream([1, 11], "FDR"))  # gap 2..10
    backups = {
        "TELEMETRY": make_stream(range(1, 6), "TELEMETRY"),  # holds 2..5
        "NAVIGATION": make_stream(range(4, 8), "NAVIGATION"),  # holds 4..7
    }
    result = check_recoverability(gaps, backups)
    assert [(f.finding_code, f.start_seq, f.end_seq, f.observed_value) for f in result] == [
        (FindingCode.RECOVERABLE_FROM_SECONDARY, 2, 3, "TELEMETRY"),
        (FindingCode.RECOVERABLE_FROM_SECONDARY, 4, 5, "NAVIGATION, TELEMETRY"),
        (FindingCode.RECOVERABLE_FROM_SECONDARY, 6, 7, "NAVIGATION"),
        (FindingCode.UNRECOVERABLE_GAP, 8, 10, "not found in any backup source"),
    ]


def test_source_is_not_its_own_backup():
    fdr = make_stream([1, 3], "FDR")
    gaps = check_continuity(fdr)
    assert ranges(check_recoverability(gaps, {"FDR": fdr})) == [
        (FindingCode.UNRECOVERABLE_GAP, "FDR", 2, 2)
    ]


def test_non_gap_findings_are_ignored():
    findings = check_order(make_stream([1, 2, 2]))
    assert check_recoverability(findings, {}) == []


def test_recoverability_is_deterministic_regardless_of_backup_order():
    gaps = check_continuity(make_stream([1, 5], "FDR"))
    tel = make_stream(range(1, 6), "TELEMETRY")
    nav = make_stream(range(1, 6), "NAVIGATION")
    a = check_recoverability(gaps, {"TELEMETRY": tel, "NAVIGATION": nav})
    b = check_recoverability(gaps, {"NAVIGATION": nav, "TELEMETRY": tel})
    assert a == b


def test_huge_forged_sequence_number_does_not_stall_recoverability():
    # A single forged sequence number creates a gap of ~10**9 records; classifying it must
    # not walk the range number by number.
    fdr = make_stream([1, 2, 10**9], "FDR")
    tel = make_stream([3, 4, 6], "TELEMETRY")
    gaps = check_continuity(fdr)
    assert ranges(check_recoverability(gaps, {"TELEMETRY": tel})) == [
        (FindingCode.RECOVERABLE_FROM_SECONDARY, "FDR", 3, 4),
        (FindingCode.UNRECOVERABLE_GAP, "FDR", 5, 5),
        (FindingCode.RECOVERABLE_FROM_SECONDARY, "FDR", 6, 6),
        (FindingCode.UNRECOVERABLE_GAP, "FDR", 7, 10**9 - 1),
    ]


def test_recoverability_matches_per_record_reference():
    import random

    def reference(gap, backups):
        # One holder tuple per missing record, merged into runs.
        out = []
        for seq in range(gap.start_seq, gap.end_seq + 1):
            holders = tuple(s for s in sorted(backups) if seq in backups[s])
            if out and out[-1][2] == holders and out[-1][1] == seq - 1:
                out[-1][1] = seq
            else:
                out.append([seq, seq, holders])
        return [(a, b, h) for a, b, h in out]

    rng = random.Random(7)
    for _ in range(200):
        fdr = make_stream(sorted(rng.sample(range(1, 40), 8)), "FDR")
        backups = {
            sid: make_stream(sorted(rng.sample(range(1, 40), rng.randint(0, 25))), sid)
            for sid in ("TELEMETRY", "NAVIGATION")
        }
        gaps = check_continuity(fdr, expected_last_seq=40)
        seqs = {sid: {r.sequence_no for r in s} for sid, s in backups.items()}
        expected = [row for gap in gaps for row in reference(gap, seqs)]
        got = [
            (
                f.start_seq,
                f.end_seq,
                ()
                if f.finding_code is FindingCode.UNRECOVERABLE_GAP
                else tuple(f.observed_value.split(", ")),
            )
            for f in check_recoverability(gaps, backups)
        ]
        assert got == expected
