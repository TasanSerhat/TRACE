from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from trace_engine.contracts.codes import FindingCode
from trace_engine.contracts.hashing import GENESIS_HASH, compute_hash
from trace_engine.contracts.models import AuditRules, InternalRecord, SignedCheckpoint
from trace_engine.domain.integrity import compute_merkle_root, verify_integrity

T0 = 1_700_000_000.0


def _make_keypair() -> tuple[Ed25519PrivateKey, str]:
    priv = Ed25519PrivateKey.generate()
    pub_hex = (
        priv.public_key()
        .public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        .hex()
    )
    return priv, pub_hex


def _make_chained(count: int = 10, source_id: str = "FDR") -> list[InternalRecord]:
    records: list[InternalRecord] = []
    prev = GENESIS_HASH
    for seq in range(1, count + 1):
        ts = T0 + seq
        data = {"altitude_ft": 10000.0, "speed_kt": 440.0}
        digest = compute_hash(prev, seq, ts, source_id, data)
        records.append(InternalRecord(seq, ts, source_id, data, prev, digest))
        prev = digest
    return records


def _sign_checkpoints(
    stream: list[InternalRecord],
    interval_n: int,
    priv: Ed25519PrivateKey,
) -> list[SignedCheckpoint]:
    cps: list[SignedCheckpoint] = []
    for start in range(0, len(stream) - (len(stream) % interval_n), interval_n):
        chunk = stream[start : start + interval_n]
        root = compute_merkle_root([r.hash for r in chunk])
        sig_hex = priv.sign(bytes.fromhex(root)).hex()
        cps.append(
            SignedCheckpoint(
                source_id=chunk[0].source_id,
                start_seq=chunk[0].sequence_no,
                end_seq=chunk[-1].sequence_no,
                merkle_root=root,
                signature_hex=sig_hex,
            )
        )
    return cps


def _codes(findings):
    return [f.finding_code for f in findings]


def test_empty_inputs_return_no_findings():
    assert verify_integrity([], [], AuditRules()) == []


def test_clean_chain_without_checkpoints_is_verified():
    stream = _make_chained(50)
    findings = verify_integrity(stream, [], AuditRules())
    assert _codes(findings) == [FindingCode.INTEGRITY_VERIFIED]
    f = findings[0]
    assert (f.source_id, f.start_seq, f.end_seq) == ("FDR", 1, 50)


def test_clean_package_with_checkpoints_ac_02_1_and_ac_06_1():
    priv, pub_hex = _make_keypair()
    rules = AuditRules(checkpoint_interval_n=100, public_key_hex=pub_hex)
    chained = _make_chained(1000)
    checkpoints = _sign_checkpoints(chained, 100, priv)
    assert len(checkpoints) == 10

    findings = verify_integrity(chained, checkpoints, rules)
    assert _codes(findings) == [FindingCode.INTEGRITY_VERIFIED]
    assert (findings[0].start_seq, findings[0].end_seq) == (1, 1000)


def test_value_modification_detects_first_tampered_record_ac_02_2():
    priv, pub_hex = _make_keypair()
    rules = AuditRules(checkpoint_interval_n=100, public_key_hex=pub_hex)
    chained = _make_chained(1100)
    checkpoints = _sign_checkpoints(chained, 100, priv)

    target = chained[1041]  # seq 1042
    tampered_data = dict(target.data)
    tampered_data["altitude_ft"] = 7000.0
    chained[1041] = InternalRecord(
        target.sequence_no,
        target.timestamp,
        target.source_id,
        tampered_data,
        target.prev_hash,
        target.hash,
    )

    findings = verify_integrity(chained, checkpoints, rules)
    assert _codes(findings) == [FindingCode.HASH_CHAIN_MISMATCH]
    f = findings[0]
    assert (f.source_id, f.start_seq, f.end_seq, f.event_timestamp) == (
        "FDR",
        1042,
        1042,
        target.timestamp,
    )


def test_multiple_modifications_are_all_detected():
    stream = _make_chained(20)
    for idx in (3, 14):
        rec = stream[idx]
        stream[idx] = InternalRecord(
            rec.sequence_no,
            rec.timestamp,
            rec.source_id,
            {"altitude_ft": 1.0, "speed_kt": 440.0},
            rec.prev_hash,
            rec.hash,
        )
    findings = verify_integrity(stream, [], AuditRules())
    assert [f.start_seq for f in findings] == [4, 15]
    assert all(f.finding_code is FindingCode.HASH_CHAIN_MISMATCH for f in findings)


def test_broken_genesis_prev_hash_is_detected():
    stream = _make_chained(5)
    first = stream[0]
    new_hash = compute_hash(
        "1" * 64, first.sequence_no, first.timestamp, first.source_id, first.data
    )
    stream[0] = InternalRecord(
        first.sequence_no, first.timestamp, first.source_id, first.data, "1" * 64, new_hash
    )
    findings = verify_integrity(stream, [], AuditRules())
    assert _codes(findings) == [FindingCode.HASH_CHAIN_MISMATCH, FindingCode.HASH_CHAIN_MISMATCH]
    assert findings[0].start_seq == 1


def test_rechained_forgery_caught_by_checkpoint_ac_02_3():
    priv, pub_hex = _make_keypair()
    rules = AuditRules(checkpoint_interval_n=10, public_key_hex=pub_hex)
    chained = _make_chained(20)
    checkpoints = _sign_checkpoints(chained, 10, priv)

    # Attacker modifies record 5 and recomputes the entire hash chain from scratch.
    rechained: list[InternalRecord] = []
    prev = GENESIS_HASH
    for idx, rec in enumerate(chained):
        data = dict(rec.data)
        if idx == 4:
            data["altitude_ft"] = 7000.0
        digest = compute_hash(prev, rec.sequence_no, rec.timestamp, rec.source_id, data)
        rechained.append(
            InternalRecord(rec.sequence_no, rec.timestamp, rec.source_id, data, prev, digest)
        )
        prev = digest

    # Original trusted checkpoints are kept; hash chain alone looks valid, FR-05 catches it.
    findings = verify_integrity(rechained, checkpoints, rules)
    assert all(f.finding_code is FindingCode.CHECKPOINT_SIGNATURE_INVALID for f in findings)
    assert (findings[0].start_seq, findings[0].end_seq) == (1, 10)


def test_invalid_signature_or_wrong_public_key_raises_forgery():
    priv, _ = _make_keypair()
    _, other_pub_hex = _make_keypair()
    rules = AuditRules(checkpoint_interval_n=10, public_key_hex=other_pub_hex)
    chained = _make_chained(10)
    checkpoints = _sign_checkpoints(chained, 10, priv)

    findings = verify_integrity(chained, checkpoints, rules)
    assert _codes(findings) == [FindingCode.CHECKPOINT_SIGNATURE_INVALID]


def test_missing_public_key_when_checkpoints_present_is_flagged():
    priv, _ = _make_keypair()
    rules = AuditRules(checkpoint_interval_n=10, public_key_hex="")
    chained = _make_chained(10)
    checkpoints = _sign_checkpoints(chained, 10, priv)

    findings = verify_integrity(chained, checkpoints, rules)
    assert _codes(findings) == [FindingCode.CHECKPOINT_SIGNATURE_INVALID]


def test_checkpoint_for_missing_records_is_flagged():
    priv, pub_hex = _make_keypair()
    rules = AuditRules(checkpoint_interval_n=10, public_key_hex=pub_hex)
    chained = _make_chained(10)
    checkpoints = _sign_checkpoints(chained, 10, priv)

    findings = verify_integrity([], checkpoints, rules)
    assert _codes(findings) == [FindingCode.CHECKPOINT_SIGNATURE_INVALID]


def test_invalid_checkpoint_range_is_flagged():
    _priv, pub_hex = _make_keypair()
    rules = AuditRules(checkpoint_interval_n=10, public_key_hex=pub_hex)
    chained = _make_chained(10)
    bad_cp = SignedCheckpoint("FDR", 10, 1, "00" * 32, "00" * 64)
    findings = verify_integrity(chained, [bad_cp], rules)
    assert _codes(findings) == [FindingCode.CHECKPOINT_SIGNATURE_INVALID]


def test_merkle_root_handles_single_and_odd_leaf_counts():
    leaves = [r.hash for r in _make_chained(3)]
    assert len(compute_merkle_root(leaves[:1])) == 64
    assert len(compute_merkle_root(leaves)) == 64


def test_sources_are_verified_independently():
    priv, pub_hex = _make_keypair()
    rules = AuditRules(checkpoint_interval_n=10, public_key_hex=pub_hex)
    fdr = _make_chained(20, "FDR")
    tel = _make_chained(20, "TELEMETRY")
    checkpoints = _sign_checkpoints(fdr, 10, priv) + _sign_checkpoints(tel, 10, priv)

    bad = fdr[5]
    fdr[5] = InternalRecord(
        bad.sequence_no,
        bad.timestamp,
        bad.source_id,
        {"altitude_ft": 1.0, "speed_kt": 440.0},
        bad.prev_hash,
        bad.hash,
    )
    findings = verify_integrity(fdr + tel, checkpoints, rules)
    assert [(f.source_id, f.finding_code) for f in findings] == [
        ("FDR", FindingCode.HASH_CHAIN_MISMATCH),
        ("TELEMETRY", FindingCode.INTEGRITY_VERIFIED),
    ]


def test_every_integrity_finding_has_nfr_06_evidence_fields():
    priv, pub_hex = _make_keypair()
    rules = AuditRules(checkpoint_interval_n=5, public_key_hex=pub_hex)
    chained = _make_chained(10)
    checkpoints = _sign_checkpoints(chained, 5, priv)
    chained[2] = InternalRecord(
        chained[2].sequence_no,
        chained[2].timestamp,
        chained[2].source_id,
        {"altitude_ft": 1.0, "speed_kt": 440.0},
        chained[2].prev_hash,
        chained[2].hash,
    )
    checkpoints[1] = SignedCheckpoint(
        checkpoints[1].source_id,
        checkpoints[1].start_seq,
        checkpoints[1].end_seq,
        checkpoints[1].merkle_root,
        "00" * 64,
    )
    for f in verify_integrity(chained, checkpoints, rules):
        assert f.source_id and f.message
        assert f.start_seq <= f.end_seq
        assert f.expected_value is not None and f.observed_value is not None


def test_verify_integrity_is_deterministic():
    priv, pub_hex = _make_keypair()
    rules = AuditRules(checkpoint_interval_n=10, public_key_hex=pub_hex)
    fdr = _make_chained(30, "FDR")
    tel = _make_chained(30, "TELEMETRY")
    cps = _sign_checkpoints(fdr, 10, priv) + _sign_checkpoints(tel, 10, priv)
    flat = fdr + tel
    assert verify_integrity(flat, cps, rules) == verify_integrity(flat, cps, rules)
