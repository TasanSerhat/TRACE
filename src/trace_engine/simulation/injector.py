"""Fault / attack injector for scenarios S-01..S-07 and label/package writers."""

import csv
import json
from dataclasses import asdict
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from trace_engine.contracts.codes import FindingCode
from trace_engine.contracts.hashing import GENESIS_HASH, compute_hash
from trace_engine.contracts.models import AuditRules, InternalRecord, SignedCheckpoint
from trace_engine.simulation.recorder import chain_and_checkpoint


def _copy_streams(
    streams: dict[str, list[InternalRecord]],
) -> dict[str, list[InternalRecord]]:
    return {
        sid: [
            InternalRecord(
                sequence_no=r.sequence_no,
                timestamp=r.timestamp,
                source_id=r.source_id,
                data=dict(r.data),
                prev_hash=r.prev_hash,
                hash=r.hash,
            )
            for r in stream
        ]
        for sid, stream in streams.items()
    }


def _rechain_stream(stream: list[InternalRecord]) -> list[InternalRecord]:
    rechained: list[InternalRecord] = []
    prev_hash = GENESIS_HASH
    for r in stream:
        digest = compute_hash(prev_hash, r.sequence_no, r.timestamp, r.source_id, r.data)
        rechained.append(
            InternalRecord(
                sequence_no=r.sequence_no,
                timestamp=r.timestamp,
                source_id=r.source_id,
                data=dict(r.data),
                prev_hash=prev_hash,
                hash=digest,
            )
        )
        prev_hash = digest
    return rechained


def _make_label(
    scenario: str,
    source_id: str,
    start_seq: int,
    end_seq: int,
    expected_code: FindingCode,
) -> dict[str, Any]:
    return {
        "scenario": scenario,
        "source_id": source_id,
        "start_seq": start_seq,
        "end_seq": end_seq,
        "expected_code": expected_code.value,
    }


def inject_s01_value_modification(
    streams: dict[str, list[InternalRecord]],
    source_id: str = "FDR",
    seq: int = 1042,
    new_altitude_ft: float = 7000.0,
) -> tuple[dict[str, list[InternalRecord]], list[dict[str, Any]]]:
    """S-01: Modify a record's altitude value without updating its hash (FR-04)."""
    if source_id not in streams:
        raise ValueError(f"Unknown source_id: {source_id}")
    out = _copy_streams(streams)
    stream = out[source_id]
    for idx, rec in enumerate(stream):
        if rec.sequence_no == seq:
            updated_data = dict(rec.data)
            updated_data["altitude_ft"] = new_altitude_ft
            stream[idx] = InternalRecord(
                sequence_no=rec.sequence_no,
                timestamp=rec.timestamp,
                source_id=rec.source_id,
                data=updated_data,
                prev_hash=rec.prev_hash,
                hash=rec.hash,
            )
            label = _make_label("S-01", source_id, seq, seq, FindingCode.HASH_CHAIN_MISMATCH)
            return out, [label]
    raise ValueError(f"Sequence number {seq} not found in {source_id}.")


def inject_s02_record_deletion(
    streams: dict[str, list[InternalRecord]],
    source_id: str = "FDR",
    start_seq: int = 1005,
    end_seq: int = 1020,
) -> tuple[dict[str, list[InternalRecord]], list[dict[str, Any]]]:
    """S-02: Delete a contiguous range of records from a source stream (FR-07)."""
    if source_id not in streams:
        raise ValueError(f"Unknown source_id: {source_id}")
    if end_seq < start_seq:
        raise ValueError("end_seq must be >= start_seq.")
    out = _copy_streams(streams)
    before = len(out[source_id])
    out[source_id] = [
        r for r in out[source_id] if not (start_seq <= r.sequence_no <= end_seq)
    ]
    if len(out[source_id]) == before:
        raise ValueError(f"No records in {start_seq}..{end_seq} found in {source_id}.")
    label = _make_label("S-02", source_id, start_seq, end_seq, FindingCode.SEQUENCE_GAP_DETECTED)
    return out, [label]


def inject_s03_forged_insertion(
    streams: dict[str, list[InternalRecord]],
    checkpoints: list[SignedCheckpoint] | None = None,
    source_id: str = "FDR",
    insert_seq: int = 50,
    forged_altitude_ft: float = 7000.0,
    rechain: bool = True,
) -> tuple[dict[str, list[InternalRecord]], list[dict[str, Any]]]:
    """S-03: Insert a forged record and optionally re-chain from scratch (FR-05).

    Existing records at or after ``insert_seq`` are shifted by +1 in sequence_no
    (and +1.0s in timestamp) so the forged record sits cleanly in the stream without
    producing sequence gaps or duplicates. When ``rechain=True``, the entire hash
    chain is recomputed so only signed checkpoint verification (FR-05) catches it.
    """
    if source_id not in streams:
        raise ValueError(f"Unknown source_id: {source_id}")
    out = _copy_streams(streams)
    stream = out[source_id]
    insert_idx = next((i for i, r in enumerate(stream) if r.sequence_no >= insert_seq), None)
    if insert_idx is None:
        raise ValueError(f"Sequence position {insert_seq} not found in {source_id}.")

    anchor = stream[insert_idx]
    forged_data = dict(anchor.data)
    forged_data["altitude_ft"] = forged_altitude_ft
    forged_record = InternalRecord(
        sequence_no=insert_seq,
        timestamp=anchor.timestamp,
        source_id=source_id,
        data=forged_data,
        prev_hash="0" * 64,
        hash="f" * 64,
    )

    shifted_tail = [
        InternalRecord(
            sequence_no=r.sequence_no + 1,
            timestamp=round(r.timestamp + 1.0, 3),
            source_id=r.source_id,
            data=dict(r.data),
            prev_hash=r.prev_hash,
            hash=r.hash,
        )
        for r in stream[insert_idx:]
    ]
    combined = stream[:insert_idx] + [forged_record] + shifted_tail
    out[source_id] = _rechain_stream(combined) if rechain else combined

    label_start, label_end = insert_seq, insert_seq
    if checkpoints:
        for cp in checkpoints:
            if cp.source_id == source_id and cp.start_seq <= insert_seq <= cp.end_seq:
                label_start, label_end = cp.start_seq, cp.end_seq
                break

    label = _make_label(
        "S-03",
        source_id,
        label_start,
        label_end,
        FindingCode.CHECKPOINT_SIGNATURE_INVALID,
    )
    return out, [label]


def inject_s04_reordering(
    streams: dict[str, list[InternalRecord]],
    source_id: str = "FDR",
    seq: int = 1003,
) -> tuple[dict[str, list[InternalRecord]], list[dict[str, Any]]]:
    """S-04: Swap two adjacent records in the raw stream (FR-06, FR-04)."""
    if source_id not in streams:
        raise ValueError(f"Unknown source_id: {source_id}")
    out = _copy_streams(streams)
    stream = out[source_id]
    idx = next((i for i, r in enumerate(stream) if r.sequence_no == seq), None)
    if idx is None or idx + 1 >= len(stream):
        raise ValueError(f"Cannot swap record {seq} with next record in {source_id}.")

    stream[idx], stream[idx + 1] = stream[idx + 1], stream[idx]
    low = min(stream[idx].sequence_no, stream[idx + 1].sequence_no)
    high = max(stream[idx].sequence_no, stream[idx + 1].sequence_no)
    label = _make_label("S-04", source_id, low, high, FindingCode.SEQUENCE_ORDER_ANOMALY)
    return out, [label]


def inject_s05_duplication(
    streams: dict[str, list[InternalRecord]],
    source_id: str = "FDR",
    seq: int = 1005,
) -> tuple[dict[str, list[InternalRecord]], list[dict[str, Any]]]:
    """S-05: Duplicate a record in the stream (FR-06)."""
    if source_id not in streams:
        raise ValueError(f"Unknown source_id: {source_id}")
    out = _copy_streams(streams)
    stream = out[source_id]
    idx = next((i for i, r in enumerate(stream) if r.sequence_no == seq), None)
    if idx is None:
        raise ValueError(f"Sequence number {seq} not found in {source_id}.")

    orig = stream[idx]
    dup = InternalRecord(
        sequence_no=orig.sequence_no,
        timestamp=orig.timestamp,
        source_id=orig.source_id,
        data=dict(orig.data),
        prev_hash=orig.prev_hash,
        hash=orig.hash,
    )
    stream.insert(idx + 1, dup)
    label = _make_label("S-05", source_id, seq, seq, FindingCode.DUPLICATE_RECORD_DETECTED)
    return out, [label]


def inject_s06_partial_loss(
    streams: dict[str, list[InternalRecord]],
    primary_source: str = "FDR",
    cut_from_seq: int = 1451,
    unrecoverable: bool = False,
) -> tuple[dict[str, list[InternalRecord]], list[dict[str, Any]]]:
    """S-06: Truncate the primary stream from ``cut_from_seq`` onward (FR-07, FR-08)."""
    if primary_source not in streams:
        raise ValueError(f"Unknown primary_source: {primary_source}")
    if not streams[primary_source]:
        raise ValueError(f"Source {primary_source} is empty.")

    out = _copy_streams(streams)
    end_seq = max(r.sequence_no for r in out[primary_source])
    if cut_from_seq > end_seq:
        raise ValueError(f"cut_from_seq ({cut_from_seq}) exceeds max seq ({end_seq}).")

    out[primary_source] = [r for r in out[primary_source] if r.sequence_no < cut_from_seq]
    if unrecoverable:
        for sid in out:
            if sid != primary_source:
                out[sid] = [r for r in out[sid] if r.sequence_no < cut_from_seq]
        expected_code = FindingCode.UNRECOVERABLE_GAP
    else:
        expected_code = FindingCode.RECOVERABLE_FROM_SECONDARY

    label = _make_label("S-06", primary_source, cut_from_seq, end_seq, expected_code)
    return out, [label]


def inject_s07_cross_source_contradiction(
    streams: dict[str, list[InternalRecord]],
    checkpoints: list[SignedCheckpoint],
    rules: AuditRules,
    private_key: Ed25519PrivateKey,
    source_id: str = "NAVIGATION",
    start_seq: int = 40,
    end_seq: int = 45,
    altitude_offset_ft: float = -2600.0,
    speed_offset_kt: float = 0.0,
) -> tuple[dict[str, list[InternalRecord]], list[SignedCheckpoint], list[dict[str, Any]]]:
    """S-07: Alter sensor values in one source and re-chain/re-sign it cleanly (FR-10, FR-11)."""
    if source_id not in streams:
        raise ValueError(f"Unknown source_id: {source_id}")
    if end_seq < start_seq:
        raise ValueError("end_seq must be >= start_seq.")

    out = _copy_streams(streams)
    modified = 0
    for idx, rec in enumerate(out[source_id]):
        if start_seq <= rec.sequence_no <= end_seq:
            data = dict(rec.data)
            if "altitude_ft" in data:
                data["altitude_ft"] = round(data["altitude_ft"] + altitude_offset_ft, 2)
            if speed_offset_kt and "speed_kt" in data:
                data["speed_kt"] = round(data["speed_kt"] + speed_offset_kt, 2)
            out[source_id][idx] = InternalRecord(
                sequence_no=rec.sequence_no,
                timestamp=rec.timestamp,
                source_id=rec.source_id,
                data=data,
                prev_hash=rec.prev_hash,
                hash=rec.hash,
            )
            modified += 1

    if modified == 0:
        raise ValueError(f"No records in {start_seq}..{end_seq} found in {source_id}.")

    rechained_stream, new_cps = chain_and_checkpoint(out[source_id], rules, private_key)
    out[source_id] = rechained_stream
    updated_checkpoints = [cp for cp in checkpoints if cp.source_id != source_id] + new_cps

    expected_code = (
        FindingCode.SUSPECT_SOURCE
        if len(out) >= 3
        else FindingCode.AMBIGUOUS_SOURCE_CONFLICT
    )
    label = _make_label("S-07", source_id, start_seq, end_seq, expected_code)
    return out, updated_checkpoints, [label]


def write_labels(labels: list[dict[str, Any]], path: Path) -> None:
    """Write ground-truth scenario labels to JSON (docs/SHARED_FORMATS.md Section 4)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(labels, indent=2) + "\n", encoding="utf-8")


def write_checkpoints(checkpoints: list[SignedCheckpoint], path: Path) -> None:
    """Write signed checkpoints to JSON (docs/SHARED_FORMATS.md Section 4)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = [asdict(cp) for cp in checkpoints]
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def write_records_json(records: list[InternalRecord], path: Path) -> None:
    """Write records for one source as JSON (docs/SHARED_FORMATS.md Section 4)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = [asdict(r) for r in records]
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def write_records_csv(records: list[InternalRecord], path: Path) -> None:
    """Write records for one source as CSV (docs/SHARED_FORMATS.md Section 4)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "sequence_no",
        "timestamp",
        "source_id",
        "altitude_ft",
        "speed_kt",
        "prev_hash",
        "hash",
    ]
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for r in records:
            writer.writerow(
                {
                    "sequence_no": r.sequence_no,
                    "timestamp": f"{r.timestamp:.3f}",
                    "source_id": r.source_id,
                    "altitude_ft": r.data.get("altitude_ft", ""),
                    "speed_kt": r.data.get("speed_kt", ""),
                    "prev_hash": r.prev_hash,
                    "hash": r.hash,
                }
            )


def write_scenario_package(
    output_dir: Path,
    streams: dict[str, list[InternalRecord]],
    checkpoints: list[SignedCheckpoint],
    labels: list[dict[str, Any]],
) -> None:
    """Write JSON + CSV streams, checkpoints.json, and labels.json into ``output_dir``."""
    output_dir.mkdir(parents=True, exist_ok=True)
    for source_id, stream in streams.items():
        stem = source_id.lower()
        write_records_json(stream, output_dir / f"{stem}.json")
        write_records_csv(stream, output_dir / f"{stem}.csv")
    write_checkpoints(checkpoints, output_dir / "checkpoints.json")
    write_labels(labels, output_dir / "labels.json")
