from trace_engine.contracts.codes import FindingCode
from trace_engine.contracts.models import AuditRules, InternalRecord
from trace_engine.domain.consistency import check_consistency

T0 = 1_700_000_000.0
RULES = AuditRules()  # altitude +-50 ft, speed +-5 kt, clock skew 500 ms


def rec(source_id, seq, altitude=10000.0, speed=440.0, offset=0.0):
    data = {"altitude_ft": altitude, "speed_kt": speed}
    return InternalRecord(seq, T0 + seq + offset, source_id, data, "p", "h")


def streams(n=10, overrides=None):
    """Three clean 1 Hz sources; overrides map (source_id, seq) -> dict of rec() kwargs."""
    overrides = overrides or {}
    result = {}
    for sid in ("FDR", "TELEMETRY", "NAVIGATION"):
        result[sid] = [rec(sid, seq, **overrides.get((sid, seq), {})) for seq in range(1, n + 1)]
    return result


def codes(findings):
    return [f.finding_code for f in findings]


def test_clean_sources_give_one_consistent_range_ac_05_1():
    findings = check_consistency(streams(100), RULES)
    assert codes(findings) == [FindingCode.CONSISTENT]
    f = findings[0]
    assert (f.source_id, f.start_seq, f.end_seq) == ("FDR,NAVIGATION,TELEMETRY", 1, 100)


def test_values_at_the_limit_are_consistent():
    s = streams(3, {("NAVIGATION", 2): {"altitude": 10050.0, "speed": 445.0}})
    assert codes(check_consistency(s, RULES)) == [FindingCode.CONSISTENT]


def test_suspect_source_with_three_sources_ac_05_2():
    s = {
        "FDR": [rec("FDR", 1, altitude=10020.0)],
        "TELEMETRY": [rec("TELEMETRY", 1, altitude=10018.0)],
        "NAVIGATION": [rec("NAVIGATION", 1, altitude=7420.0)],
    }
    findings = check_consistency(s, RULES)
    assert codes(findings) == [FindingCode.CROSS_SOURCE_DIVERGENCE, FindingCode.SUSPECT_SOURCE]
    divergence, suspect = findings
    assert divergence.observed_value == "FDR=10020, NAVIGATION=7420, TELEMETRY=10018"
    assert suspect.source_id == "NAVIGATION"
    assert suspect.observed_value == "7420"
    assert "FDR, TELEMETRY" in suspect.expected_value


def test_two_sources_give_ambiguous_conflict_ac_05_3():
    s = {
        "FDR": [rec("FDR", 1, altitude=10000.0)],
        "TELEMETRY": [rec("TELEMETRY", 1, altitude=9000.0)],
    }
    findings = check_consistency(s, RULES)
    assert codes(findings) == [
        FindingCode.CROSS_SOURCE_DIVERGENCE,
        FindingCode.AMBIGUOUS_SOURCE_CONFLICT,
    ]
    assert findings[1].source_id == "FDR,TELEMETRY"


def test_all_three_diverging_is_ambiguous():
    s = {
        "FDR": [rec("FDR", 1, altitude=10000.0)],
        "TELEMETRY": [rec("TELEMETRY", 1, altitude=9000.0)],
        "NAVIGATION": [rec("NAVIGATION", 1, altitude=8000.0)],
    }
    findings = check_consistency(s, RULES)
    assert codes(findings)[-1] == FindingCode.AMBIGUOUS_SOURCE_CONFLICT
    assert findings[-1].observed_value == "FDR=10000, NAVIGATION=8000, TELEMETRY=9000"


def test_speed_is_checked_separately():
    s = streams(1, {("TELEMETRY", 1): {"speed": 460.0}})
    findings = check_consistency(s, RULES)
    assert codes(findings) == [FindingCode.CROSS_SOURCE_DIVERGENCE, FindingCode.SUSPECT_SOURCE]
    assert "speed_kt" in findings[0].expected_value
    assert findings[1].source_id == "TELEMETRY"


def test_cross_source_contradiction_s_07():
    bad = {("NAVIGATION", seq): {"altitude": 7420.0} for seq in range(40, 46)}
    findings = check_consistency(streams(100, bad), RULES)
    assert codes(findings) == (
        [FindingCode.CONSISTENT]
        + [FindingCode.CROSS_SOURCE_DIVERGENCE, FindingCode.SUSPECT_SOURCE] * 6
        + [FindingCode.CONSISTENT]
    )
    assert (findings[0].start_seq, findings[0].end_seq) == (1, 39)
    assert (findings[-1].start_seq, findings[-1].end_seq) == (46, 100)
    suspects = [f for f in findings if f.finding_code is FindingCode.SUSPECT_SOURCE]
    assert {f.source_id for f in suspects} == {"NAVIGATION"}
    assert [f.start_seq for f in suspects] == list(range(40, 46))


def test_pairing_within_clock_skew_fr_09():
    s = {
        "FDR": [rec("FDR", 1)],
        "TELEMETRY": [rec("TELEMETRY", 1, altitude=9000.0, offset=0.5)],
    }
    assert FindingCode.CROSS_SOURCE_DIVERGENCE in codes(check_consistency(s, RULES))


def test_records_outside_clock_skew_are_not_paired():
    s = {
        "FDR": [rec("FDR", 1)],
        "TELEMETRY": [rec("TELEMETRY", 1, altitude=9000.0, offset=0.6)],
    }
    assert check_consistency(s, RULES) == []


def test_clock_skew_comes_from_rules():
    s = {
        "FDR": [rec("FDR", 1)],
        "TELEMETRY": [rec("TELEMETRY", 1, altitude=9000.0, offset=0.6)],
    }
    wide = AuditRules(clock_skew_ms=700.0)
    assert FindingCode.CROSS_SOURCE_DIVERGENCE in codes(check_consistency(s, wide))


def test_tolerance_comes_from_rules():
    s = streams(1, {("NAVIGATION", 1): {"altitude": 10080.0}})
    assert codes(check_consistency(s, AuditRules(altitude_tolerance_ft=100.0))) == [
        FindingCode.CONSISTENT
    ]


def test_missing_source_range_falls_back_to_two_sources():
    s = streams(4)
    s["NAVIGATION"] = [r for r in s["NAVIGATION"] if r.sequence_no != 3]
    s["TELEMETRY"][2] = rec("TELEMETRY", 3, altitude=9000.0)
    findings = check_consistency(s, RULES)
    assert codes(findings) == [
        FindingCode.CONSISTENT,
        FindingCode.CROSS_SOURCE_DIVERGENCE,
        FindingCode.AMBIGUOUS_SOURCE_CONFLICT,
        FindingCode.CONSISTENT,
    ]
    assert (findings[0].start_seq, findings[0].end_seq) == (1, 2)
    assert (findings[3].start_seq, findings[3].end_seq) == (4, 4)


def test_single_source_has_nothing_to_compare():
    assert check_consistency({"FDR": [rec("FDR", 1), rec("FDR", 2)]}, RULES) == []


def test_empty_input():
    assert check_consistency({}, RULES) == []
    assert check_consistency({"FDR": [], "TELEMETRY": []}, RULES) == []


def test_every_finding_has_nfr_06_evidence_fields():
    s = streams(5, {("NAVIGATION", 3): {"altitude": 1.0}})
    for f in check_consistency(s, RULES):
        assert f.source_id and f.message
        assert f.start_seq <= f.end_seq
        assert f.expected_value is not None and f.observed_value is not None


def test_result_does_not_depend_on_dict_order():
    s = streams(20, {("FDR", 7): {"altitude": 1.0}})
    reversed_s = dict(reversed(list(s.items())))
    assert check_consistency(s, RULES) == check_consistency(reversed_s, RULES)
