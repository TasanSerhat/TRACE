"""AuditOrchestrator (ARCHITECTURE.md Sections 4.2, 4.4; FR-12, NFR-03, NFR-04).

Coordinates the deterministic 6-step audit workflow:
  1. Rule and key validation (FR-12) — stops before reading data if invalid.
  2. Isolated data reading via RecordIngestor (FR-01..FR-03, NFR-04).
  3. Integrity (FR-04, FR-05) and order/duplicate (FR-06) checks on the raw stream.
  4. Stream normalization — sort by sequence number and de-duplicate (Section 4.4 step 4).
  5. Gap (FR-07), recoverability from verified backups (FR-08), and cross-source
     consistency (FR-09..FR-11) analysis on the normalized stream.
  6. Structured JSON forensic report export (FR-13).
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from trace_engine.contracts.codes import FindingCode
from trace_engine.contracts.models import (
    AuditFinding,
    AuditRules,
    InternalRecord,
    SignedCheckpoint,
)
from trace_engine.data.exporter import export_report, report_digest
from trace_engine.data.ingestor import (
    IndustrialCsvAdapter,
    RecordAdapter,
    load_checkpoints_with_findings,
    load_records_with_findings,
    load_rules,
)
from trace_engine.domain.consistency import check_consistency
from trace_engine.domain.continuity import (
    check_continuity,
    check_order,
    check_recoverability,
    normalize,
)
from trace_engine.domain.integrity import verify_integrity

METADATA_FILENAMES = frozenset({"checkpoints.json", "labels.json", "report.json", "rules.json"})
SUPPORTED_RECORD_EXTENSIONS = (".json", ".csv", ".icsv")


def _config_finding(
    param: str, expected: str, observed: Any, message: str
) -> AuditFinding:
    return AuditFinding(
        finding_code=FindingCode.INVALID_CONFIGURATION_PARAMETER,
        source_id="CONFIG",
        start_seq=0,
        end_seq=0,
        event_timestamp=0.0,
        expected_value=f"{param}: {expected}",
        observed_value=repr(observed),
        message=message,
    )


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_finite_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def validate_rules(rules: AuditRules) -> list[AuditFinding]:
    """Validate ``AuditRules`` before starting an audit (FR-12, AC-06.2)."""
    findings: list[AuditFinding] = []

    if not _is_int(rules.checkpoint_interval_n) or rules.checkpoint_interval_n <= 0:
        findings.append(
            _config_finding(
                "checkpoint_interval_n",
                "integer > 0",
                rules.checkpoint_interval_n,
                "Invalid setting: checkpoint_interval_n must be a positive integer.",
            )
        )

    if not _is_finite_number(rules.clock_skew_ms) or rules.clock_skew_ms < 0:
        findings.append(
            _config_finding(
                "clock_skew_ms",
                "finite number >= 0",
                rules.clock_skew_ms,
                "Invalid setting: clock_skew_ms must be non-negative.",
            )
        )

    if not _is_finite_number(rules.altitude_tolerance_ft) or rules.altitude_tolerance_ft < 0:
        findings.append(
            _config_finding(
                "altitude_tolerance_ft",
                "finite number >= 0",
                rules.altitude_tolerance_ft,
                "Invalid setting: altitude_tolerance_ft must be non-negative.",
            )
        )

    if not _is_finite_number(rules.speed_tolerance_kt) or rules.speed_tolerance_kt < 0:
        findings.append(
            _config_finding(
                "speed_tolerance_kt",
                "finite number >= 0",
                rules.speed_tolerance_kt,
                "Invalid setting: speed_tolerance_kt must be non-negative.",
            )
        )

    if not isinstance(rules.public_key_hex, str):
        findings.append(
            _config_finding(
                "public_key_hex",
                "hex string (empty or 32-byte Ed25519 public key)",
                rules.public_key_hex,
                "Invalid setting: public_key_hex must be a string.",
            )
        )
    elif rules.public_key_hex:
        try:
            key_bytes = bytes.fromhex(rules.public_key_hex)
            Ed25519PublicKey.from_public_bytes(key_bytes)
        except (ValueError, TypeError):
            findings.append(
                _config_finding(
                    "public_key_hex",
                    "64-char hex Ed25519 public key",
                    rules.public_key_hex,
                    "Invalid setting: public_key_hex is not a valid 32-byte Ed25519 public key.",
                )
            )

    return findings


def discover_package_files(
    directory: Path | str,
    prefer_format: str = "json",
) -> tuple[list[Path], Path | None]:
    """Discover source record files and optional ``checkpoints.json`` in a package directory.

    When both ``<source>.json`` and ``<source>.csv`` exist (as written by
    ``simulation.injector.write_scenario_package``), selects one file per source stem using
    ``prefer_format`` (``"json"`` or ``"csv"``) to avoid loading the same source twice.
    """
    folder = Path(directory)
    preferred_ext = f".{prefer_format.lstrip('.').lower()}"
    checkpoints_candidate = folder / "checkpoints.json"
    checkpoints_path = checkpoints_candidate if checkpoints_candidate.is_file() else None

    by_stem: dict[str, list[Path]] = {}
    for entry in sorted(folder.iterdir(), key=lambda p: p.name.lower()):
        if not entry.is_file():
            continue
        if entry.name.lower() in METADATA_FILENAMES:
            continue
        if entry.suffix.lower() in SUPPORTED_RECORD_EXTENSIONS:
            by_stem.setdefault(entry.stem.lower(), []).append(entry)

    selected: list[Path] = []
    for stem in sorted(by_stem):
        candidates = by_stem[stem]
        preferred = [p for p in candidates if p.suffix.lower() == preferred_ext]
        selected.append(preferred[0] if preferred else candidates[0])

    return selected, checkpoints_path


def _group_by_source(records: Sequence[InternalRecord]) -> dict[str, list[InternalRecord]]:
    streams: dict[str, list[InternalRecord]] = {}
    for record in records:
        streams.setdefault(record.source_id, []).append(record)
    return streams


def _infer_expected_last_seq(
    records: Sequence[InternalRecord],
    checkpoints: Sequence[SignedCheckpoint],
) -> int | None:
    candidates: list[int] = []
    if records:
        candidates.append(max(r.sequence_no for r in records))
    valid_cp_ends = [cp.end_seq for cp in checkpoints if cp.end_seq >= cp.start_seq]
    if valid_cp_ends:
        candidates.append(max(valid_cp_ends))
    return max(candidates) if candidates else None


def run_audit_with_stats(
    paths: Path | str | Sequence[Path | str],
    rules: AuditRules,
    checkpoints_path: Path | str | None = None,
    report_path: Path | str | None = None,
    adapter: RecordAdapter | None = None,
    prefer_format: str = "json",
    expected_last_seq: int | None = None,
) -> tuple[list[AuditFinding], dict[str, int]]:
    """Run the 6-step audit pipeline and also return per-source loaded record counts (AC-01.1)."""
    # Step 1: Rule and key validation (FR-12).
    config_findings = validate_rules(rules)
    if config_findings:
        if report_path is not None:
            export_report(config_findings, report_path)
        return config_findings, {}

    # Step 2: Isolated data reading (FR-01..FR-03, NFR-04).
    resolved_checkpoints_path = Path(checkpoints_path) if checkpoints_path is not None else None
    if isinstance(paths, (str, Path)):
        single = Path(paths)
        if single.is_dir():
            record_paths, discovered_cp = discover_package_files(
                single, prefer_format=prefer_format
            )
            if resolved_checkpoints_path is None:
                resolved_checkpoints_path = discovered_cp
        else:
            record_paths = [single]
    else:
        record_paths = [Path(p) for p in paths]

    ingestion_findings: list[AuditFinding] = []
    raw_records: list[InternalRecord] = []
    for path in record_paths:
        loaded, file_findings = load_records_with_findings(path, adapter=adapter)
        raw_records.extend(loaded)
        ingestion_findings.extend(file_findings)

    source_counts: dict[str, int] = {}
    for rec in raw_records:
        source_counts[rec.source_id] = source_counts.get(rec.source_id, 0) + 1

    checkpoints: list[SignedCheckpoint] = []
    if resolved_checkpoints_path is not None:
        loaded_cps, cp_findings = load_checkpoints_with_findings(resolved_checkpoints_path)
        checkpoints.extend(loaded_cps)
        ingestion_findings.extend(cp_findings)

    # Step 3: Integrity, order and duplicate check on the raw stream (FR-04, FR-05, FR-06).
    integrity_findings = verify_integrity(raw_records, checkpoints, rules)
    order_findings = check_order(raw_records)

    verified_sources = {
        f.source_id
        for f in integrity_findings
        if f.finding_code is FindingCode.INTEGRITY_VERIFIED
    }

    # Step 4: Normalization — sort by sequence_no and drop duplicates (Section 4.4 step 4).
    normalized_records = normalize(raw_records)
    normalized_streams = _group_by_source(normalized_records)

    # Step 5: Gap, recoverability and cross-source consistency on normalized stream (FR-07..FR-11).
    effective_last_seq = (
        expected_last_seq
        if expected_last_seq is not None
        else _infer_expected_last_seq(normalized_records, checkpoints)
    )
    gap_findings = check_continuity(normalized_records, expected_last_seq=effective_last_seq)

    verified_backups = {
        sid: stream for sid, stream in normalized_streams.items() if sid in verified_sources
    }
    recoverability_findings = check_recoverability(gap_findings, verified_backups)
    consistency_findings = check_consistency(normalized_streams, rules)

    # Step 6: Merge all findings and export structured JSON report (FR-13).
    all_findings = (
        ingestion_findings
        + integrity_findings
        + order_findings
        + gap_findings
        + recoverability_findings
        + consistency_findings
    )
    if report_path is not None:
        export_report(all_findings, report_path)
    return all_findings, source_counts


def run_audit(
    paths: Path | str | Sequence[Path | str],
    rules: AuditRules,
    checkpoints_path: Path | str | None = None,
    report_path: Path | str | None = None,
    adapter: RecordAdapter | None = None,
    prefer_format: str = "json",
    expected_last_seq: int | None = None,
) -> list[AuditFinding]:
    """Run the complete deterministic 6-step TRACE audit pipeline (ARCHITECTURE.md 4.4)."""
    findings, _ = run_audit_with_stats(
        paths,
        rules,
        checkpoints_path=checkpoints_path,
        report_path=report_path,
        adapter=adapter,
        prefer_format=prefer_format,
        expected_last_seq=expected_last_seq,
    )
    return findings


def load_audit_rules(path: Path | str) -> AuditRules:
    """Facade for Presentation layer to load ``AuditRules`` from JSON."""
    return load_rules(path)


def compute_report_digest(findings: Sequence[AuditFinding]) -> str:
    """Facade for Presentation layer to compute deterministic JSON report SHA-256."""
    return report_digest(findings)


def resolve_adapter(name: str) -> RecordAdapter | None:
    """Resolve a named ingestion adapter (``default`` or ``industrial``)."""
    normalized = name.strip().lower()
    if normalized in {"", "default"}:
        return None
    if normalized == "industrial":
        return IndustrialCsvAdapter()
    raise ValueError(f"Unknown adapter: {name!r}. Supported: default, industrial.")

