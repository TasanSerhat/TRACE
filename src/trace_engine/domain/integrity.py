"""IntegrityVerifier (ARCHITECTURE.md Sections 4.2, 4.4 step 3 and 4.6).

Verifies cryptographic integrity of event record streams:
  FR-04 - per-source SHA-256 hash chain verification in original file order;
  FR-05 - binary Merkle tree checkpoint and Ed25519 signature verification.
"""

import hashlib
from collections.abc import Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from trace_engine.contracts.codes import FindingCode
from trace_engine.contracts.hashing import GENESIS_HASH, compute_hash
from trace_engine.contracts.models import (
    AuditFinding,
    AuditRules,
    InternalRecord,
    SignedCheckpoint,
)


def compute_merkle_root(leaf_hashes: Sequence[str]) -> str:
    """Compute the binary SHA-256 Merkle root hex digest from hex leaf hashes.

    Follows docs/SHARED_FORMATS.md Section 3: leaves are raw bytes of record hashes,
    parent = sha256(left_bytes + right_bytes), odd levels duplicate the last node.
    """
    if not leaf_hashes:
        raise ValueError("Cannot compute Merkle root of an empty leaf list.")

    level = [bytes.fromhex(h) for h in leaf_hashes]
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        level = [
            hashlib.sha256(level[i] + level[i + 1]).digest()
            for i in range(0, len(level), 2)
        ]
    return level[0].hex()


def _group_records_by_source(
    records: Sequence[InternalRecord],
) -> dict[str, list[InternalRecord]]:
    streams: dict[str, list[InternalRecord]] = {}
    for record in records:
        streams.setdefault(record.source_id, []).append(record)
    return streams


def _group_checkpoints_by_source(
    checkpoints: Sequence[SignedCheckpoint],
) -> dict[str, list[SignedCheckpoint]]:
    grouped: dict[str, list[SignedCheckpoint]] = {}
    for cp in checkpoints:
        grouped.setdefault(cp.source_id, []).append(cp)
    for cps in grouped.values():
        cps.sort(key=lambda c: (c.start_seq, c.end_seq))
    return grouped


def _load_public_key(public_key_hex: str) -> Ed25519PublicKey | None:
    if not public_key_hex:
        return None
    try:
        key_bytes = bytes.fromhex(public_key_hex)
        return Ed25519PublicKey.from_public_bytes(key_bytes)
    except (ValueError, TypeError):
        return None


def _verify_hash_chain(stream: Sequence[InternalRecord]) -> list[AuditFinding]:
    findings: list[AuditFinding] = []
    for idx, record in enumerate(stream):
        expected_prev = GENESIS_HASH if idx == 0 else stream[idx - 1].hash
        prev_ok = record.prev_hash == expected_prev
        expected_hash = compute_hash(
            record.prev_hash,
            record.sequence_no,
            record.timestamp,
            record.source_id,
            record.data,
        )
        hash_ok = record.hash == expected_hash

        if hash_ok and prev_ok:
            continue

        if not hash_ok and not prev_ok:
            expected_val = f"prev_hash={expected_prev}, hash={expected_hash}"
            observed_val = f"prev_hash={record.prev_hash}, hash={record.hash}"
            msg = (
                f"Integrity violation at record {record.sequence_no}: "
                "both prev_hash link and record digest failed."
            )
        elif not hash_ok:
            expected_val = expected_hash
            observed_val = record.hash
            msg = (
                f"Integrity violation at record {record.sequence_no}: "
                "record content does not match stored hash."
            )
        else:
            expected_val = expected_prev
            observed_val = record.prev_hash
            msg = (
                f"Hash chain broken at record {record.sequence_no}: "
                "prev_hash does not match preceding record."
            )

        findings.append(
            AuditFinding(
                finding_code=FindingCode.HASH_CHAIN_MISMATCH,
                source_id=record.source_id,
                start_seq=record.sequence_no,
                end_seq=record.sequence_no,
                event_timestamp=record.timestamp,
                expected_value=expected_val,
                observed_value=observed_val,
                message=msg,
            )
        )
    return findings


def _checkpoint_failure(
    cp: SignedCheckpoint,
    timestamp: float,
    expected_value: str,
    observed_value: str,
    message: str,
) -> AuditFinding:
    start_seq = min(cp.start_seq, cp.end_seq)
    end_seq = max(cp.start_seq, cp.end_seq)
    return AuditFinding(
        finding_code=FindingCode.CHECKPOINT_SIGNATURE_INVALID,
        source_id=cp.source_id,
        start_seq=start_seq,
        end_seq=end_seq,
        event_timestamp=timestamp,
        expected_value=expected_value,
        observed_value=observed_value,
        message=message,
    )


def _verify_checkpoints(
    stream: Sequence[InternalRecord],
    checkpoints: Sequence[SignedCheckpoint],
    public_key: Ed25519PublicKey | None,
) -> list[AuditFinding]:
    if not checkpoints:
        return []

    by_seq: dict[int, list[InternalRecord]] = {}
    for record in stream:
        by_seq.setdefault(record.sequence_no, []).append(record)
    fallback_ts = stream[0].timestamp if stream else 0.0

    findings: list[AuditFinding] = []
    for cp in checkpoints:
        if cp.end_seq < cp.start_seq:
            findings.append(
                _checkpoint_failure(
                    cp,
                    fallback_ts,
                    "start_seq <= end_seq",
                    f"{cp.start_seq}..{cp.end_seq}",
                    f"Invalid checkpoint range {cp.start_seq}-{cp.end_seq} for {cp.source_id}.",
                )
            )
            continue

        group: list[InternalRecord] = []
        missing_or_dup = False
        for seq in range(cp.start_seq, cp.end_seq + 1):
            matches = by_seq.get(seq)
            if not matches or len(matches) != 1:
                missing_or_dup = True
            else:
                group.append(matches[0])

        event_ts = group[0].timestamp if group else fallback_ts

        if public_key is None:
            findings.append(
                _checkpoint_failure(
                    cp,
                    event_ts,
                    f"valid Ed25519 signature for root {cp.merkle_root}",
                    "missing or invalid public_key_hex",
                    (
                        f"Checkpoint {cp.start_seq}-{cp.end_seq} for {cp.source_id} "
                        "cannot be verified without a valid trusted public key."
                    ),
                )
            )
            continue

        try:
            root_bytes = bytes.fromhex(cp.merkle_root)
            sig_bytes = bytes.fromhex(cp.signature_hex)
            public_key.verify(sig_bytes, root_bytes)
        except (ValueError, InvalidSignature):
            observed_sig = cp.signature_hex[:16] + "..." if cp.signature_hex else "empty signature"
            findings.append(
                _checkpoint_failure(
                    cp,
                    event_ts,
                    f"valid Ed25519 signature for root {cp.merkle_root}",
                    observed_sig,
                    (
                        f"Forgery warning: checkpoint signature invalid for {cp.source_id} "
                        f"records {cp.start_seq}-{cp.end_seq}."
                    ),
                )
            )
            continue

        if missing_or_dup:
            findings.append(
                _checkpoint_failure(
                    cp,
                    event_ts,
                    f"complete records {cp.start_seq}-{cp.end_seq} matching {cp.merkle_root}",
                    (
                        f"{len(group)} unique records in range "
                        f"(expected {cp.end_seq - cp.start_seq + 1})"
                    ),
                    (
                        f"Checkpoint mismatch for {cp.source_id} records "
                        f"{cp.start_seq}-{cp.end_seq}: missing or duplicate records."
                    ),
                )
            )
            continue

        try:
            actual_root = compute_merkle_root([r.hash for r in group])
        except ValueError:
            findings.append(
                _checkpoint_failure(
                    cp,
                    event_ts,
                    cp.merkle_root,
                    "malformed record hash",
                    (
                        f"Checkpoint mismatch for {cp.source_id} records "
                        f"{cp.start_seq}-{cp.end_seq}: record hash is not valid hex."
                    ),
                )
            )
            continue

        if actual_root != cp.merkle_root:
            findings.append(
                _checkpoint_failure(
                    cp,
                    event_ts,
                    cp.merkle_root,
                    actual_root,
                    (
                        f"Forgery warning: Merkle root mismatch for {cp.source_id} "
                        f"records {cp.start_seq}-{cp.end_seq}."
                    ),
                )
            )

    return findings


def verify_integrity(
    records: list[InternalRecord],
    checkpoints: list[SignedCheckpoint],
    rules: AuditRules,
) -> list[AuditFinding]:
    """Verify hash chains (FR-04) and signed Merkle checkpoints (FR-05).

    Must be called on the raw stream in original file order (Section 4.4 step 3).
    Each source is verified independently. Clean sources receive an
    ``INTEGRITY_VERIFIED`` finding; tampered sources receive all detected
    ``HASH_CHAIN_MISMATCH`` and ``CHECKPOINT_SIGNATURE_INVALID`` findings.
    """
    streams = _group_records_by_source(records)
    cp_by_source = _group_checkpoints_by_source(checkpoints)
    all_sources = list(streams.keys()) + [
        sid for sid in sorted(cp_by_source) if sid not in streams
    ]
    public_key = _load_public_key(rules.public_key_hex)

    findings: list[AuditFinding] = []
    for source_id in all_sources:
        stream = streams.get(source_id, [])
        source_cps = cp_by_source.get(source_id, [])

        source_findings: list[AuditFinding] = []
        source_findings.extend(_verify_hash_chain(stream))
        source_findings.extend(_verify_checkpoints(stream, source_cps, public_key))

        if source_findings:
            findings.extend(source_findings)
        elif stream:
            first_seq = min(r.sequence_no for r in stream)
            last_seq = max(r.sequence_no for r in stream)
            findings.append(
                AuditFinding(
                    finding_code=FindingCode.INTEGRITY_VERIFIED,
                    source_id=source_id,
                    start_seq=first_seq,
                    end_seq=last_seq,
                    event_timestamp=stream[0].timestamp,
                    expected_value="valid hash chain and checkpoints",
                    observed_value=(
                        f"{len(stream)} records verified ({len(source_cps)} checkpoints)"
                    ),
                    message=(
                        f"Integrity verified for {source_id} records {first_seq}-{last_seq}."
                    ),
                )
            )
    return findings
