"""Full-pipeline NFR verification tests (NFR-01, NFR-03, NFR-04, NFR-05)."""

import time

from trace_engine.application.orchestrator import run_audit
from trace_engine.contracts.codes import FindingCode
from trace_engine.contracts.models import AuditRules
from trace_engine.data.exporter import report_digest
from trace_engine.domain.consistency import check_consistency
from trace_engine.domain.continuity import (
    check_continuity,
    check_order,
    check_recoverability,
    normalize,
)
from trace_engine.domain.integrity import verify_integrity
from trace_engine.simulation.generator import generate
from trace_engine.simulation.injector import (
    inject_s07_cross_source_contradiction,
    write_scenario_package,
)
from trace_engine.simulation.recorder import chain_and_checkpoint, generate_keypair


def test_nfr_01_full_audit_pipeline_100k_records_under_3_seconds():
    priv, pub_hex = generate_keypair()
    rules = AuditRules(checkpoint_interval_n=100, public_key_hex=pub_hex)
    # 3 sources x 33,334 records = 100,002 records total.
    chained, checkpoints = chain_and_checkpoint(generate(33_334), rules, priv)
    raw = [record for stream in chained.values() for record in stream]
    assert len(raw) >= 100_000

    start = time.perf_counter()
    integrity = verify_integrity(raw, checkpoints, rules)
    order = check_order(raw)
    normalized = normalize(raw)
    streams = {}
    for rec in normalized:
        streams.setdefault(rec.source_id, []).append(rec)
    gaps = check_continuity(normalized, expected_last_seq=33_334)
    recovery = check_recoverability(gaps, streams)
    consistency = check_consistency(streams, rules)
    elapsed = time.perf_counter() - start

    assert all(f.finding_code is FindingCode.INTEGRITY_VERIFIED for f in integrity)
    assert order == []
    assert gaps == []
    assert recovery == []
    assert [f.finding_code for f in consistency] == [FindingCode.CONSISTENT]
    assert elapsed < 3.0, f"Full audit pipeline took {elapsed:.3f}s (limit: 3.0s)"


def test_nfr_03_100_runs_produce_identical_json_report_digest(tmp_path):
    priv, pub_hex = generate_keypair()
    rules = AuditRules(checkpoint_interval_n=50, public_key_hex=pub_hex)
    streams, cps = chain_and_checkpoint(generate(150), rules, priv)
    tampered, updated_cps, labels = inject_s07_cross_source_contradiction(
        streams, cps, rules, priv, source_id="NAVIGATION", start_seq=40, end_seq=45
    )
    write_scenario_package(tmp_path, tampered, updated_cps, labels)

    baseline_digest = report_digest(run_audit(tmp_path, rules))
    for _ in range(99):
        assert report_digest(run_audit(tmp_path, rules)) == baseline_digest
