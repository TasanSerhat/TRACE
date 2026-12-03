import json
import time
from dataclasses import asdict

from trace_engine.contracts.codes import FindingCode
from trace_engine.contracts.models import AuditRules
from trace_engine.domain.integrity import verify_integrity
from trace_engine.simulation.generator import generate
from trace_engine.simulation.recorder import chain_and_checkpoint, generate_keypair


def test_nfr_01_verify_100k_records_under_3_seconds():
    priv, pub_hex = generate_keypair()
    rules = AuditRules(checkpoint_interval_n=100, public_key_hex=pub_hex)
    # 3 sources x 33,334 records = 100,002 records total.
    raw = generate(33_334)
    chained, checkpoints = chain_and_checkpoint(raw, rules, priv)
    flat = [record for stream in chained.values() for record in stream]
    assert len(flat) >= 100_000

    start = time.perf_counter()
    findings = verify_integrity(flat, checkpoints, rules)
    elapsed = time.perf_counter() - start

    assert all(f.finding_code is FindingCode.INTEGRITY_VERIFIED for f in findings)
    assert elapsed < 3.0, f"Integrity verification took {elapsed:.3f}s (limit: 3.0s)"


def test_nfr_02_storage_overhead_within_160_bytes_per_record():
    priv, pub_hex = generate_keypair()
    rules = AuditRules(checkpoint_interval_n=100, public_key_hex=pub_hex)
    raw = generate(1000, sources=("FDR",))
    chained, checkpoints = chain_and_checkpoint(raw["FDR"], rules, priv)

    # Security metadata per record: 64-byte prev_hash hex + 64-byte hash hex +
    # amortized checkpoint (64-byte merkle_root + 128-byte signature_hex) / 100.
    total_security_bytes = sum(
        len(r.prev_hash.encode("utf-8")) + len(r.hash.encode("utf-8")) for r in chained
    ) + sum(
        len(cp.merkle_root.encode("utf-8")) + len(cp.signature_hex.encode("utf-8"))
        for cp in checkpoints
    )
    avg_overhead = total_security_bytes / len(chained)
    assert avg_overhead <= 160.0

    # Also verify serialized JSON delta stays compact.
    cp_json_bytes = len(json.dumps([asdict(cp) for cp in checkpoints]).encode("utf-8"))
    assert cp_json_bytes / len(chained) < 5.0


def test_nfr_03_integrity_verification_repeatability():
    priv, pub_hex = generate_keypair()
    rules = AuditRules(checkpoint_interval_n=100, public_key_hex=pub_hex)
    raw = generate(300)
    chained, checkpoints = chain_and_checkpoint(raw, rules, priv)
    flat = [record for stream in chained.values() for record in stream]

    baseline = verify_integrity(flat, checkpoints, rules)
    for _ in range(20):
        assert verify_integrity(flat, checkpoints, rules) == baseline
