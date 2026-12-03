from trace_engine.contracts.codes import FindingCode
from trace_engine.contracts.models import AuditRules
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
    inject_s01_value_modification,
    inject_s02_record_deletion,
    inject_s03_forged_insertion,
    inject_s04_reordering,
    inject_s05_duplication,
    inject_s06_partial_loss,
    inject_s07_cross_source_contradiction,
)
from trace_engine.simulation.recorder import chain_and_checkpoint, generate_keypair


def _build_baseline(num_records: int = 2000):
    priv, pub_hex = generate_keypair()
    rules = AuditRules(checkpoint_interval_n=100, public_key_hex=pub_hex)
    chained, checkpoints = chain_and_checkpoint(generate(num_records), rules, priv)
    return chained, checkpoints, rules, priv


def _flatten(streams):
    return [record for stream in streams.values() for record in stream]


def _stream_dict(records):
    grouped = {}
    for r in records:
        grouped.setdefault(r.source_id, []).append(r)
    return grouped


def test_clean_baseline_zero_false_alarms_nfr_05():
    streams, checkpoints, rules, _ = _build_baseline(500)
    raw = _flatten(streams)

    integrity = verify_integrity(raw, checkpoints, rules)
    assert all(f.finding_code is FindingCode.INTEGRITY_VERIFIED for f in integrity)
    assert check_order(raw) == []
    normalized = normalize(raw)
    assert check_continuity(normalized) == []
    consistency = check_consistency(_stream_dict(normalized), rules)
    assert [f.finding_code for f in consistency] == [FindingCode.CONSISTENT]


def test_s01_value_modification():
    streams, checkpoints, rules, _ = _build_baseline(1200)
    tampered, labels = inject_s01_value_modification(streams, source_id="FDR", seq=1042)
    findings = verify_integrity(_flatten(tampered), checkpoints, rules)

    mismatches = [f for f in findings if f.finding_code is FindingCode.HASH_CHAIN_MISMATCH]
    assert len(mismatches) == 1
    assert mismatches[0].source_id == labels[0]["source_id"]
    assert mismatches[0].start_seq == labels[0]["start_seq"] == 1042


def test_s02_record_deletion():
    streams, checkpoints, rules, _ = _build_baseline(1200)
    tampered, labels = inject_s02_record_deletion(
        streams, source_id="FDR", start_seq=1005, end_seq=1020
    )
    raw = _flatten(tampered)

    integrity = verify_integrity(raw, checkpoints, rules)
    assert any(f.finding_code is FindingCode.HASH_CHAIN_MISMATCH for f in integrity)
    assert any(f.finding_code is FindingCode.CHECKPOINT_SIGNATURE_INVALID for f in integrity)

    gaps = check_continuity(normalize(raw))
    fdr_gaps = [g for g in gaps if g.source_id == "FDR"]
    assert len(fdr_gaps) == 1
    assert fdr_gaps[0].finding_code.value == labels[0]["expected_code"]
    assert (fdr_gaps[0].start_seq, fdr_gaps[0].end_seq) == (1005, 1020)


def test_s03_forged_record_insertion_rechained():
    streams, checkpoints, rules, _ = _build_baseline(300)
    tampered, labels = inject_s03_forged_insertion(
        streams, checkpoints, source_id="FDR", insert_seq=50, rechain=True
    )
    findings = verify_integrity(_flatten(tampered), checkpoints, rules)

    # Re-chained hash links look intact, so only signed checkpoints catch the forgery.
    assert not any(f.finding_code is FindingCode.HASH_CHAIN_MISMATCH for f in findings)
    forgeries = [f for f in findings if f.finding_code is FindingCode.CHECKPOINT_SIGNATURE_INVALID]
    assert forgeries
    assert forgeries[0].source_id == labels[0]["source_id"]
    assert (forgeries[0].start_seq, forgeries[0].end_seq) == (
        labels[0]["start_seq"],
        labels[0]["end_seq"],
    )


def test_s04_reordering_without_phantom_gap():
    streams, checkpoints, rules, _ = _build_baseline(1100)
    tampered, labels = inject_s04_reordering(streams, source_id="FDR", seq=1003)
    raw = _flatten(tampered)

    integrity = verify_integrity(raw, checkpoints, rules)
    assert any(
        f.finding_code is FindingCode.HASH_CHAIN_MISMATCH and f.source_id == "FDR"
        for f in integrity
    )

    order_findings = check_order(raw)
    assert [(f.finding_code, f.source_id, f.start_seq, f.end_seq) for f in order_findings] == [
        (FindingCode.SEQUENCE_ORDER_ANOMALY, "FDR", 1003, 1004)
    ]
    assert order_findings[0].finding_code.value == labels[0]["expected_code"]

    # Step 4 normalization prevents phantom gaps after reordering.
    assert check_continuity(normalize(raw)) == []


def test_s05_duplication():
    streams, checkpoints, rules, _ = _build_baseline(1100)
    tampered, labels = inject_s05_duplication(streams, source_id="FDR", seq=1005)
    raw = _flatten(tampered)

    integrity = verify_integrity(raw, checkpoints, rules)
    assert any(f.finding_code is FindingCode.HASH_CHAIN_MISMATCH for f in integrity)

    order_findings = check_order(raw)
    assert [(f.finding_code, f.source_id, f.start_seq) for f in order_findings] == [
        (FindingCode.DUPLICATE_RECORD_DETECTED, "FDR", 1005)
    ]
    assert order_findings[0].finding_code.value == labels[0]["expected_code"]


def test_s06_partial_data_loss_recoverable_and_unrecoverable():
    streams, _checkpoints, _rules, _ = _build_baseline(2000)

    rec_streams, rec_labels = inject_s06_partial_loss(
        streams, primary_source="FDR", cut_from_seq=1451, unrecoverable=False
    )
    normalized = normalize(_flatten(rec_streams))
    gaps = check_continuity(normalized, expected_last_seq=2000)
    recovery = check_recoverability(gaps, _stream_dict(normalized))
    assert [(f.finding_code.value, f.start_seq, f.end_seq) for f in recovery] == [
        (rec_labels[0]["expected_code"], 1451, 2000)
    ]

    unrec_streams, unrec_labels = inject_s06_partial_loss(
        streams, primary_source="FDR", cut_from_seq=1451, unrecoverable=True
    )
    unrec_norm = normalize(_flatten(unrec_streams))
    unrec_gaps = [
        g
        for g in check_continuity(unrec_norm, expected_last_seq=2000)
        if g.source_id == "FDR"
    ]
    unrec_recovery = check_recoverability(unrec_gaps, _stream_dict(unrec_norm))
    assert [(f.finding_code.value, f.start_seq, f.end_seq) for f in unrec_recovery] == [
        (unrec_labels[0]["expected_code"], 1451, 2000)
    ]


def test_s07_cross_source_contradiction_passes_integrity_and_flags_suspect():
    streams, checkpoints, rules, priv = _build_baseline(200)
    tampered, updated_cps, labels = inject_s07_cross_source_contradiction(
        streams,
        checkpoints,
        rules,
        priv,
        source_id="NAVIGATION",
        start_seq=40,
        end_seq=45,
        altitude_offset_ft=-2600.0,
    )
    raw = _flatten(tampered)

    # S-07 requires records to pass security checks before consistency analysis catches them.
    integrity = verify_integrity(raw, updated_cps, rules)
    assert all(f.finding_code is FindingCode.INTEGRITY_VERIFIED for f in integrity)

    consistency = check_consistency(_stream_dict(normalize(raw)), rules)
    suspects = [f for f in consistency if f.finding_code is FindingCode.SUSPECT_SOURCE]
    assert len(suspects) == 6
    assert {f.source_id for f in suspects} == {labels[0]["source_id"]}
    assert [f.start_seq for f in suspects] == list(range(40, 46))
