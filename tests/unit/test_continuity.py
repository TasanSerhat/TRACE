from trace_engine.contracts.codes import FindingCode
from trace_engine.contracts.hashing import GENESIS_HASH, compute_hash
from trace_engine.contracts.models import InternalRecord
from trace_engine.domain.continuity import check_order, normalize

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
