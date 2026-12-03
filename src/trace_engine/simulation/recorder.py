"""Secure recording simulator: hash chain writer and signed Merkle checkpoints."""

import hashlib
from collections.abc import Sequence
from typing import overload

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from trace_engine.contracts.hashing import GENESIS_HASH, compute_hash
from trace_engine.contracts.models import AuditRules, InternalRecord, SignedCheckpoint


def generate_keypair() -> tuple[Ed25519PrivateKey, str]:
    """Generate an Ed25519 private key and its raw hex-encoded public key."""
    private_key = Ed25519PrivateKey.generate()
    return private_key, public_key_hex(private_key)


def public_key_hex(private_key: Ed25519PrivateKey) -> str:
    """Return the raw 32-byte Ed25519 public key as lowercase hex."""
    return (
        private_key.public_key()
        .public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        .hex()
    )


def compute_merkle_root(leaf_hashes: Sequence[str]) -> str:
    """Compute binary SHA-256 Merkle root hex (docs/SHARED_FORMATS.md Section 3)."""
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


def _chain_source(
    source_id: str,
    stream: Sequence[InternalRecord],
    interval_n: int,
    private_key: Ed25519PrivateKey,
) -> tuple[list[InternalRecord], list[SignedCheckpoint]]:
    chained: list[InternalRecord] = []
    checkpoints: list[SignedCheckpoint] = []
    prev_hash = GENESIS_HASH

    for record in stream:
        data_copy = dict(record.data)
        digest = compute_hash(
            prev_hash,
            record.sequence_no,
            record.timestamp,
            source_id,
            data_copy,
        )
        chained.append(
            InternalRecord(
                sequence_no=record.sequence_no,
                timestamp=record.timestamp,
                source_id=source_id,
                data=data_copy,
                prev_hash=prev_hash,
                hash=digest,
            )
        )
        prev_hash = digest

    for start_idx in range(0, len(chained) - (len(chained) % interval_n), interval_n):
        chunk = chained[start_idx : start_idx + interval_n]
        merkle_root = compute_merkle_root([r.hash for r in chunk])
        signature_hex = private_key.sign(bytes.fromhex(merkle_root)).hex()
        checkpoints.append(
            SignedCheckpoint(
                source_id=source_id,
                start_seq=chunk[0].sequence_no,
                end_seq=chunk[-1].sequence_no,
                merkle_root=merkle_root,
                signature_hex=signature_hex,
            )
        )

    return chained, checkpoints


@overload
def chain_and_checkpoint(
    records: dict[str, list[InternalRecord]],
    rules: AuditRules,
    private_key: Ed25519PrivateKey,
) -> tuple[dict[str, list[InternalRecord]], list[SignedCheckpoint]]: ...


@overload
def chain_and_checkpoint(
    records: list[InternalRecord],
    rules: AuditRules,
    private_key: Ed25519PrivateKey,
) -> tuple[list[InternalRecord], list[SignedCheckpoint]]: ...


def chain_and_checkpoint(
    records: dict[str, list[InternalRecord]] | list[InternalRecord],
    rules: AuditRules,
    private_key: Ed25519PrivateKey,
) -> tuple[dict[str, list[InternalRecord]] | list[InternalRecord], list[SignedCheckpoint]]:
    """Build per-source SHA-256 hash chains and Ed25519-signed Merkle checkpoints.

    Accepts either a ``dict[source_id, list[InternalRecord]]`` (from
    ``generator.generate``) or a flat ``list[InternalRecord]``, returning chained
    records in the same container shape alongside all ``SignedCheckpoint`` objects.
    """
    interval_n = rules.checkpoint_interval_n
    if interval_n <= 0:
        raise ValueError("checkpoint_interval_n must be greater than 0.")

    if isinstance(records, dict):
        chained_dict: dict[str, list[InternalRecord]] = {}
        all_checkpoints: list[SignedCheckpoint] = []
        for source_id, stream in records.items():
            chained_stream, cps = _chain_source(source_id, stream, interval_n, private_key)
            chained_dict[source_id] = chained_stream
            all_checkpoints.extend(cps)
        return chained_dict, all_checkpoints

    grouped: dict[str, list[InternalRecord]] = {}
    for record in records:
        grouped.setdefault(record.source_id, []).append(record)

    chained_list: list[InternalRecord] = []
    all_checkpoints = []
    for source_id, stream in grouped.items():
        chained_stream, cps = _chain_source(source_id, stream, interval_n, private_key)
        chained_list.extend(chained_stream)
        all_checkpoints.extend(cps)
    return chained_list, all_checkpoints
