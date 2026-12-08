"""RecordIngestor and file adapters (ARCHITECTURE.md Sections 4.2, 4.3, 4.6; FR-01..FR-03, NFR-07).

Isolates all file-format parsing behind a ``RecordAdapter`` interface so adding a new
record schema (e.g. industrial PLC/SCADA CSV) requires zero changes to the domain modules.
"""

from __future__ import annotations

import csv
import json
import math
from pathlib import Path
from typing import Any, Protocol

from trace_engine.contracts.codes import FindingCode
from trace_engine.contracts.models import AuditFinding, AuditRules, InternalRecord, SignedCheckpoint

MANDATORY_RECORD_FIELDS = ("sequence_no", "timestamp", "source_id", "data", "prev_hash", "hash")
MANDATORY_CSV_META_COLUMNS = ("sequence_no", "timestamp", "source_id", "prev_hash", "hash")
MANDATORY_CHECKPOINT_FIELDS = ("source_id", "start_seq", "end_seq", "merkle_root", "signature_hex")
INDUSTRIAL_CSV_META_COLUMNS = ("seq", "epoch_ts", "device_id", "prev_hash", "hash")


class IngestionError(ValueError):
    """Raised by ``load_records`` / ``load_checkpoints`` when loading yields error findings."""

    def __init__(self, findings: list[AuditFinding]) -> None:
        self.findings = findings
        summary = "; ".join(f.message for f in findings[:3])
        if len(findings) > 3:
            summary += f" (+{len(findings) - 3} more)"
        super().__init__(summary or "Ingestion failed.")


class RecordAdapter(Protocol):
    """Adapter interface for reading a record file into ``InternalRecord`` objects (NFR-07)."""

    def can_load(self, path: Path) -> bool:
        """Return True if this adapter supports ``path``."""
        ...

    def load(self, path: Path) -> tuple[list[InternalRecord], list[AuditFinding]]:
        """Read ``path`` and return ``(valid_records, error_findings)``."""
        ...


def _unsupported_finding(path: Path, expected: str, observed: str, message: str) -> AuditFinding:
    return AuditFinding(
        finding_code=FindingCode.UNSUPPORTED_FORMAT_ERROR,
        source_id=path.name,
        start_seq=0,
        end_seq=0,
        event_timestamp=0.0,
        expected_value=expected,
        observed_value=observed,
        message=message,
    )


def _schema_finding(
    source_id: str,
    seq: int,
    timestamp: float,
    expected: str,
    observed: str,
    message: str,
) -> AuditFinding:
    return AuditFinding(
        finding_code=FindingCode.SCHEMA_VALIDATION_ERROR,
        source_id=source_id,
        start_seq=seq,
        end_seq=seq,
        event_timestamp=timestamp,
        expected_value=expected,
        observed_value=observed,
        message=message,
    )


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_finite_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _parse_int_str(raw: str | None) -> int | None:
    if raw is None:
        return None
    text = raw.strip()
    if not text:
        return None
    try:
        return int(text)
    except ValueError:
        return None


def _parse_float_str(raw: str | None) -> float | None:
    if raw is None:
        return None
    text = raw.strip()
    if not text:
        return None
    try:
        val = float(text)
    except ValueError:
        return None
    return val if math.isfinite(val) else None


def _validate_record_dict(
    raw: Any, index: int, fallback_source: str
) -> tuple[InternalRecord | None, AuditFinding | None]:
    if not isinstance(raw, dict):
        return None, _schema_finding(
            fallback_source,
            index,
            0.0,
            "JSON object with mandatory record fields",
            type(raw).__name__,
            f"Record at index {index} in {fallback_source} is not an object.",
        )

    missing = [f for f in MANDATORY_RECORD_FIELDS if f not in raw or raw[f] is None]
    source_hint = (
        raw["source_id"]
        if isinstance(raw.get("source_id"), str) and raw["source_id"].strip()
        else fallback_source
    )
    seq_hint = raw["sequence_no"] if _is_int(raw.get("sequence_no")) else index
    ts_hint = float(raw["timestamp"]) if _is_finite_number(raw.get("timestamp")) else 0.0

    if missing:
        return None, _schema_finding(
            source_hint,
            seq_hint,
            ts_hint,
            ", ".join(MANDATORY_RECORD_FIELDS),
            f"missing: {', '.join(missing)}",
            (
                f"Incomplete record at index {index} in {source_hint}: "
                f"missing {', '.join(missing)}."
            ),
        )

    invalid: list[str] = []
    if not _is_int(raw["sequence_no"]) or raw["sequence_no"] < 0:
        invalid.append("sequence_no (expected non-negative int)")
    if not _is_finite_number(raw["timestamp"]):
        invalid.append("timestamp (expected finite number)")
    if not isinstance(raw["source_id"], str) or not raw["source_id"].strip():
        invalid.append("source_id (expected non-empty string)")
    if not isinstance(raw["prev_hash"], str) or not raw["prev_hash"]:
        invalid.append("prev_hash (expected non-empty string)")
    if not isinstance(raw["hash"], str) or not raw["hash"]:
        invalid.append("hash (expected non-empty string)")

    data_raw = raw["data"]
    data_clean: dict[str, float] = {}
    if not isinstance(data_raw, dict) or not data_raw:
        invalid.append("data (expected non-empty dict of numeric values)")
    else:
        for k, v in data_raw.items():
            if not isinstance(k, str) or not k.strip() or not _is_finite_number(v):
                invalid.append(f"data.{k} (expected finite number)")
            else:
                data_clean[k] = float(v)

    if invalid:
        return None, _schema_finding(
            source_hint,
            seq_hint,
            ts_hint,
            "valid record field types",
            "; ".join(invalid),
            f"Invalid record at index {index} in {source_hint}: {'; '.join(invalid)}.",
        )

    return (
        InternalRecord(
            sequence_no=int(raw["sequence_no"]),
            timestamp=float(raw["timestamp"]),
            source_id=raw["source_id"].strip(),
            data=data_clean,
            prev_hash=raw["prev_hash"],
            hash=raw["hash"],
        ),
        None,
    )


class JsonRecordAdapter:
    """Adapter for TRACE JSON record files (docs/SHARED_FORMATS.md Section 4)."""

    def can_load(self, path: Path) -> bool:
        return path.suffix.lower() == ".json"

    def load(self, path: Path) -> tuple[list[InternalRecord], list[AuditFinding]]:
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            return [], [
                _unsupported_finding(
                    path,
                    "readable UTF-8 JSON file",
                    type(exc).__name__,
                    f"Cannot read file {path.name}: {exc}",
                )
            ]

        try:
            payload = json.loads(text)
        except json.JSONDecodeError as exc:
            return [], [
                _unsupported_finding(
                    path,
                    "valid JSON array of records",
                    f"JSONDecodeError: {exc.msg}",
                    f"Corrupted JSON file {path.name}: {exc.msg} (line {exc.lineno}).",
                )
            ]

        if not isinstance(payload, list):
            return [], [
                _unsupported_finding(
                    path,
                    "JSON array of record objects",
                    type(payload).__name__,
                    f"Unsupported JSON structure in {path.name}: expected a list of records.",
                )
            ]

        records: list[InternalRecord] = []
        findings: list[AuditFinding] = []
        for idx, item in enumerate(payload):
            rec, err = _validate_record_dict(item, idx, path.stem.upper())
            if err is not None:
                findings.append(err)
            elif rec is not None:
                records.append(rec)
        return records, findings


class CsvRecordAdapter:
    """Adapter for TRACE CSV record files (docs/SHARED_FORMATS.md Section 4)."""

    def can_load(self, path: Path) -> bool:
        return path.suffix.lower() == ".csv"

    def load(self, path: Path) -> tuple[list[InternalRecord], list[AuditFinding]]:
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            return [], [
                _unsupported_finding(
                    path,
                    "readable UTF-8 CSV file",
                    type(exc).__name__,
                    f"Cannot read file {path.name}: {exc}",
                )
            ]

        lines = text.splitlines()
        if not lines:
            return [], [
                _unsupported_finding(
                    path,
                    "non-empty CSV file with header row",
                    "empty file",
                    f"CSV file {path.name} is empty.",
                )
            ]

        try:
            reader = csv.DictReader(lines)
            fieldnames = reader.fieldnames or []
        except csv.Error as exc:
            return [], [
                _unsupported_finding(
                    path,
                    "valid CSV format",
                    f"csv.Error: {exc}",
                    f"Corrupted CSV file {path.name}: {exc}",
                )
            ]

        missing_cols = [c for c in MANDATORY_CSV_META_COLUMNS if c not in fieldnames]
        data_cols = [c for c in fieldnames if c and c not in MANDATORY_CSV_META_COLUMNS]
        if missing_cols or not data_cols:
            expected = ", ".join(MANDATORY_CSV_META_COLUMNS) + " + >=1 measurement column"
            observed = ", ".join(fieldnames) if fieldnames else "no header"
            return [], [
                _schema_finding(
                    path.stem.upper(),
                    0,
                    0.0,
                    expected,
                    observed,
                    (
                        f"CSV header in {path.name} is incomplete: "
                        f"missing columns {missing_cols or ['measurement columns']}."
                    ),
                )
            ]

        records: list[InternalRecord] = []
        findings: list[AuditFinding] = []
        for row_idx, row in enumerate(reader, start=1):
            seq = _parse_int_str(row.get("sequence_no"))
            ts = _parse_float_str(row.get("timestamp"))
            source_raw = (row.get("source_id") or "").strip()
            prev_hash = (row.get("prev_hash") or "").strip()
            rec_hash = (row.get("hash") or "").strip()
            source_hint = source_raw or path.stem.upper()

            missing_fields: list[str] = []
            if seq is None or seq < 0:
                missing_fields.append("sequence_no")
            if ts is None:
                missing_fields.append("timestamp")
            if not source_raw:
                missing_fields.append("source_id")
            if not prev_hash:
                missing_fields.append("prev_hash")
            if not rec_hash:
                missing_fields.append("hash")

            data: dict[str, float] = {}
            for col in data_cols:
                raw_val = row.get(col)
                if raw_val is None or not raw_val.strip():
                    missing_fields.append(col)
                else:
                    parsed = _parse_float_str(raw_val)
                    if parsed is None:
                        missing_fields.append(f"{col} (invalid float)")
                    else:
                        data[col] = parsed

            if missing_fields or not data:
                findings.append(
                    _schema_finding(
                        source_hint,
                        seq if seq is not None and seq >= 0 else row_idx,
                        ts if ts is not None else 0.0,
                        "all mandatory CSV columns with valid values",
                        f"invalid/missing: {', '.join(missing_fields)}",
                        (
                            f"Incomplete or invalid CSV row {row_idx} in {path.name}: "
                            f"{', '.join(missing_fields)}."
                        ),
                    )
                )
                continue

            assert seq is not None and ts is not None
            records.append(
                InternalRecord(
                    sequence_no=seq,
                    timestamp=ts,
                    source_id=source_raw,
                    data=data,
                    prev_hash=prev_hash,
                    hash=rec_hash,
                )
            )
        return records, findings


class IndustrialCsvAdapter:
    """Second schema adapter for industrial PLC/SCADA sensor CSV logs (NFR-07).

    Demonstrates extensibility: adapts a different column schema
    (``seq,epoch_ts,device_id,<sensor_cols...>,prev_hash,hash``) into ``InternalRecord``
    objects so the core audit modules audit industrial records with zero code changes.
    """

    def can_load(self, path: Path) -> bool:
        return path.suffix.lower() in {".csv", ".icsv"}

    def load(self, path: Path) -> tuple[list[InternalRecord], list[AuditFinding]]:
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            return [], [
                _unsupported_finding(
                    path,
                    "readable UTF-8 industrial CSV file",
                    type(exc).__name__,
                    f"Cannot read file {path.name}: {exc}",
                )
            ]

        lines = text.splitlines()
        if not lines:
            return [], [
                _unsupported_finding(
                    path,
                    "non-empty industrial CSV file",
                    "empty file",
                    f"Industrial CSV file {path.name} is empty.",
                )
            ]

        reader = csv.DictReader(lines)
        fieldnames = reader.fieldnames or []
        missing_cols = [c for c in INDUSTRIAL_CSV_META_COLUMNS if c not in fieldnames]
        sensor_cols = [c for c in fieldnames if c and c not in INDUSTRIAL_CSV_META_COLUMNS]
        if missing_cols or not sensor_cols:
            return [], [
                _schema_finding(
                    path.stem.upper(),
                    0,
                    0.0,
                    ", ".join(INDUSTRIAL_CSV_META_COLUMNS) + " + >=1 sensor column",
                    ", ".join(fieldnames) if fieldnames else "no header",
                    (
                        f"Industrial CSV header in {path.name} is incomplete: "
                        f"missing {missing_cols or ['sensor columns']}."
                    ),
                )
            ]

        records: list[InternalRecord] = []
        findings: list[AuditFinding] = []
        for row_idx, row in enumerate(reader, start=1):
            seq = _parse_int_str(row.get("seq"))
            ts = _parse_float_str(row.get("epoch_ts"))
            device_id = (row.get("device_id") or "").strip()
            prev_hash = (row.get("prev_hash") or "").strip()
            rec_hash = (row.get("hash") or "").strip()

            errors: list[str] = []
            if seq is None or seq < 0:
                errors.append("seq")
            if ts is None:
                errors.append("epoch_ts")
            if not device_id:
                errors.append("device_id")
            if not prev_hash:
                errors.append("prev_hash")
            if not rec_hash:
                errors.append("hash")

            data: dict[str, float] = {}
            for col in sensor_cols:
                parsed = _parse_float_str(row.get(col))
                if parsed is None:
                    errors.append(col)
                else:
                    data[col] = parsed

            if errors or not data:
                findings.append(
                    _schema_finding(
                        device_id or path.stem.upper(),
                        seq if seq is not None and seq >= 0 else row_idx,
                        ts if ts is not None else 0.0,
                        "valid industrial CSV row",
                        f"invalid/missing: {', '.join(errors)}",
                        f"Invalid industrial CSV row {row_idx} in {path.name}: {', '.join(errors)}.",
                    )
                )
                continue

            assert seq is not None and ts is not None
            records.append(
                InternalRecord(
                    sequence_no=seq,
                    timestamp=ts,
                    source_id=device_id,
                    data=data,
                    prev_hash=prev_hash,
                    hash=rec_hash,
                )
            )
        return records, findings


DEFAULT_ADAPTERS: tuple[RecordAdapter, ...] = (JsonRecordAdapter(), CsvRecordAdapter())


def load_records_with_findings(
    path: Path | str,
    adapter: RecordAdapter | None = None,
    adapters: tuple[RecordAdapter, ...] = DEFAULT_ADAPTERS,
) -> tuple[list[InternalRecord], list[AuditFinding]]:
    """Load event records from ``path`` without crashing on unsupported or incomplete files.

    Returns ``(valid_records, error_findings)`` for FR-01..FR-03 and NFR-04 fault isolation.
    """
    file_path = Path(path)
    if not file_path.exists():
        return [], [
            _unsupported_finding(
                file_path,
                "existing record file",
                "file not found",
                f"Record file not found: {file_path}",
            )
        ]
    if not file_path.is_file():
        return [], [
            _unsupported_finding(
                file_path,
                "regular file",
                "not a file",
                f"Path is not a regular file: {file_path}",
            )
        ]

    selected = adapter
    if selected is None:
        for candidate in adapters:
            if candidate.can_load(file_path):
                selected = candidate
                break

    if selected is None:
        return [], [
            _unsupported_finding(
                file_path,
                "supported file format (.json, .csv)",
                file_path.suffix or "no extension",
                f"Unsupported file format for {file_path.name}: '{file_path.suffix or 'none'}'.",
            )
        ]

    return selected.load(file_path)


def load_records(
    path: Path | str,
    adapter: RecordAdapter | None = None,
) -> list[InternalRecord]:
    """Load event records from ``path`` (docs/SHARED_FORMATS.md Section 5).

    Raises ``IngestionError`` carrying ``UNSUPPORTED_FORMAT_ERROR`` or
    ``SCHEMA_VALIDATION_ERROR`` findings if the file cannot be read or contains invalid records.
    """
    records, findings = load_records_with_findings(path, adapter=adapter)
    if findings:
        raise IngestionError(findings)
    return records


def load_checkpoints_with_findings(
    path: Path | str,
) -> tuple[list[SignedCheckpoint], list[AuditFinding]]:
    """Load signed checkpoints from a JSON file, returning ``(checkpoints, findings)``."""
    file_path = Path(path)
    if not file_path.exists() or not file_path.is_file():
        return [], [
            _unsupported_finding(
                file_path,
                "existing checkpoints JSON file",
                "file not found",
                f"Checkpoints file not found: {file_path}",
            )
        ]
    if file_path.suffix.lower() != ".json":
        return [], [
            _unsupported_finding(
                file_path,
                "JSON checkpoints file (.json)",
                file_path.suffix or "no extension",
                f"Unsupported checkpoints format for {file_path.name}.",
            )
        ]

    try:
        payload = json.loads(file_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return [], [
            _unsupported_finding(
                file_path,
                "valid UTF-8 JSON checkpoints array",
                type(exc).__name__,
                f"Cannot parse checkpoints file {file_path.name}: {exc}",
            )
        ]

    if not isinstance(payload, list):
        return [], [
            _unsupported_finding(
                file_path,
                "JSON array of checkpoint objects",
                type(payload).__name__,
                f"Invalid checkpoints structure in {file_path.name}: expected a list.",
            )
        ]

    checkpoints: list[SignedCheckpoint] = []
    findings: list[AuditFinding] = []
    for idx, item in enumerate(payload):
        if not isinstance(item, dict):
            findings.append(
                _schema_finding(
                    file_path.name,
                    idx,
                    0.0,
                    "checkpoint object",
                    type(item).__name__,
                    f"Checkpoint entry at index {idx} in {file_path.name} is not an object.",
                )
            )
            continue

        missing = [f for f in MANDATORY_CHECKPOINT_FIELDS if f not in item or item[f] is None]
        if missing:
            findings.append(
                _schema_finding(
                    str(item.get("source_id") or file_path.name),
                    idx,
                    0.0,
                    ", ".join(MANDATORY_CHECKPOINT_FIELDS),
                    f"missing: {', '.join(missing)}",
                    f"Incomplete checkpoint at index {idx}: missing {', '.join(missing)}.",
                )
            )
            continue

        invalid: list[str] = []
        if not isinstance(item["source_id"], str) or not item["source_id"].strip():
            invalid.append("source_id")
        if not _is_int(item["start_seq"]):
            invalid.append("start_seq")
        if not _is_int(item["end_seq"]):
            invalid.append("end_seq")
        if not isinstance(item["merkle_root"], str) or not item["merkle_root"]:
            invalid.append("merkle_root")
        if not isinstance(item["signature_hex"], str):
            invalid.append("signature_hex")

        if invalid:
            findings.append(
                _schema_finding(
                    str(item.get("source_id") or file_path.name),
                    item["start_seq"] if _is_int(item.get("start_seq")) else idx,
                    0.0,
                    "valid checkpoint field types",
                    f"invalid: {', '.join(invalid)}",
                    f"Invalid checkpoint at index {idx}: {', '.join(invalid)}.",
                )
            )
            continue

        checkpoints.append(
            SignedCheckpoint(
                source_id=item["source_id"].strip(),
                start_seq=int(item["start_seq"]),
                end_seq=int(item["end_seq"]),
                merkle_root=item["merkle_root"],
                signature_hex=item["signature_hex"],
            )
        )
    return checkpoints, findings


def load_checkpoints(path: Path | str) -> list[SignedCheckpoint]:
    """Load signed checkpoints from ``path`` (docs/SHARED_FORMATS.md Section 5)."""
    checkpoints, findings = load_checkpoints_with_findings(path)
    if findings:
        raise IngestionError(findings)
    return checkpoints


def load_rules(path: Path | str) -> AuditRules:
    """Load ``AuditRules`` from a JSON configuration file (e.g. ``configs/default_rules.json``)."""
    file_path = Path(path)
    raw = json.loads(file_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise TypeError(f"Rules file {file_path.name} must contain a JSON object.")

    defaults = AuditRules()
    return AuditRules(
        checkpoint_interval_n=raw.get("checkpoint_interval_n", defaults.checkpoint_interval_n),
        public_key_hex=raw.get("public_key_hex", defaults.public_key_hex),
        clock_skew_ms=raw.get("clock_skew_ms", defaults.clock_skew_ms),
        altitude_tolerance_ft=raw.get("altitude_tolerance_ft", defaults.altitude_tolerance_ft),
        speed_tolerance_kt=raw.get("speed_tolerance_kt", defaults.speed_tolerance_kt),
    )
