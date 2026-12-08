"""End-to-end file-based scenario tests (S-01..S-07 + clean baseline) via AuditOrchestrator."""

import json

import pytest

from trace_engine.application.orchestrator import run_audit
from trace_engine.contracts.codes import FindingCode, TimelineStatus
from trace_engine.contracts.models import AuditRules
from trace_engine.presentation.timeline import build_timeline, classify_finding
from trace_engine.simulation.generator import generate
from trace_engine.simulation.injector import (
    inject_s01_value_modification,
    inject_s02_record_deletion,
    inject_s03_forged_insertion,
    inject_s04_reordering,
    inject_s05_duplication,
    inject_s06_partial_loss,
    inject_s07_cross_source_contradiction,
    write_scenario_package,
)
from trace_engine.simulation.recorder import chain_and_checkpoint, generate_keypair


def _baseline(num_records: int = 1200):
    priv, pub_hex = generate_keypair()
    rules = AuditRules(checkpoint_interval_n=100, public_key_hex=pub_hex)
    streams, cps = chain_and_checkpoint(generate(num_records), rules, priv)
    return streams, cps, rules, priv


def _assert_nfr_06_evidence_complete(findings):
    assert findings, "Expected at least one finding"
    for f in findings:
        assert f.finding_code is not None
        assert f.source_id
        assert f.start_seq <= f.end_seq
        assert isinstance(f.event_timestamp, float)
        assert f.expected_value is not None
        assert f.observed_value is not None
        assert f.message


@pytest.mark.parametrize("prefer_format", ["json", "csv"])
def test_e2e_clean_package_has_zero_false_alarms(tmp_path, prefer_format):
    streams, cps, rules, _ = _baseline(300)
    write_scenario_package(tmp_path, streams, cps, [])
    report_path = tmp_path / f"report_{prefer_format}.json"

    findings = run_audit(
        tmp_path, rules, report_path=report_path, prefer_format=prefer_format
    )
    _assert_nfr_06_evidence_complete(findings)
    assert all(classify_finding(f.finding_code) is TimelineStatus.GREEN for f in findings)

    timeline = build_timeline(findings)
    assert timeline and all(seg.status is TimelineStatus.GREEN for seg in timeline)
    assert len(json.loads(report_path.read_text(encoding="utf-8"))) == len(findings)


@pytest.mark.parametrize(
    "scenario_id,expected_timeline_status",
    [
        ("s01", TimelineStatus.RED),
        ("s02", TimelineStatus.RED),
        ("s03", TimelineStatus.RED),
        ("s04", TimelineStatus.RED),
        ("s05", TimelineStatus.RED),
        ("s06", TimelineStatus.RED),
        ("s06-unrecoverable", TimelineStatus.RED),
        ("s07", TimelineStatus.YELLOW),
    ],
)
def test_e2e_all_scenarios_s01_to_s07_through_orchestrator(
    tmp_path, scenario_id, expected_timeline_status
):
    num = 2000 if scenario_id.startswith("s06") else 1200
    streams, cps, rules, priv = _baseline(num)

    if scenario_id == "s01":
        streams, labels = inject_s01_value_modification(streams, source_id="FDR", seq=1042)
    elif scenario_id == "s02":
        streams, labels = inject_s02_record_deletion(
            streams, source_id="FDR", start_seq=1005, end_seq=1020
        )
    elif scenario_id == "s03":
        streams, labels = inject_s03_forged_insertion(
            streams, cps, source_id="FDR", insert_seq=50, rechain=True
        )
    elif scenario_id == "s04":
        streams, labels = inject_s04_reordering(streams, source_id="FDR", seq=1003)
    elif scenario_id == "s05":
        streams, labels = inject_s05_duplication(streams, source_id="FDR", seq=1005)
    elif scenario_id == "s06":
        streams, labels = inject_s06_partial_loss(
            streams, primary_source="FDR", cut_from_seq=1451, unrecoverable=False
        )
    elif scenario_id == "s06-unrecoverable":
        streams, labels = inject_s06_partial_loss(
            streams, primary_source="FDR", cut_from_seq=1451, unrecoverable=True
        )
    elif scenario_id == "s07":
        streams, cps, labels = inject_s07_cross_source_contradiction(
            streams, cps, rules, priv, source_id="NAVIGATION", start_seq=40, end_seq=45
        )
    else:
        raise AssertionError(f"Unhandled scenario: {scenario_id}")

    write_scenario_package(tmp_path, streams, cps, labels)
    report_path = tmp_path / "report.json"

    findings = run_audit(tmp_path, rules, report_path=report_path)
    _assert_nfr_06_evidence_complete(findings)

    # Every ground-truth label must be detected in the orchestrator findings.
    for lbl in labels:
        matches = [
            f
            for f in findings
            if f.finding_code.value == lbl["expected_code"]
            and lbl["source_id"] in f.source_id.split(",")
            and f.end_seq >= lbl["start_seq"]
            and f.start_seq <= lbl["end_seq"]
        ]
        assert matches, f"Scenario {scenario_id} missed label {lbl}"

    # S-04 must NOT produce phantom SEQUENCE_GAP_DETECTED findings.
    if scenario_id == "s04":
        assert not any(f.finding_code is FindingCode.SEQUENCE_GAP_DETECTED for f in findings)

    # S-07 must pass cryptographic integrity checks on all sources before flagging YELLOW.
    if scenario_id == "s07":
        assert not any(classify_finding(f.finding_code) is TimelineStatus.RED for f in findings)

    # FR-14 timeline must reflect the expected severity status.
    timeline = build_timeline(findings)
    assert any(seg.status is expected_timeline_status for seg in timeline)
    assert report_path.is_file()
