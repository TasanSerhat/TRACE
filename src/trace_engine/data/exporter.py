"""ReportExporter (ARCHITECTURE.md Sections 4.2, 4.6; FR-13, NFR-03, NFR-06).

Exports audit findings as a deterministic, structured JSON forensic report matching
docs/SHARED_FORMATS.md Section 4 (``report.json``).
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from trace_engine.contracts.models import AuditFinding


def finding_to_dict(finding: AuditFinding) -> dict[str, Any]:
    """Convert an ``AuditFinding`` to a plain JSON-serializable dictionary."""
    return {
        "finding_code": finding.finding_code.value,
        "source_id": finding.source_id,
        "start_seq": finding.start_seq,
        "end_seq": finding.end_seq,
        "event_timestamp": finding.event_timestamp,
        "expected_value": finding.expected_value,
        "observed_value": finding.observed_value,
        "message": finding.message,
    }


def serialize_report(findings: Sequence[AuditFinding]) -> str:
    """Serialize findings into deterministic UTF-8 JSON text."""
    payload = [finding_to_dict(finding) for finding in findings]
    return json.dumps(payload, indent=2) + "\n"


def report_digest(findings: Sequence[AuditFinding]) -> str:
    """Return the SHA-256 hex digest of the serialized JSON report (NFR-03 repeatability)."""
    return hashlib.sha256(serialize_report(findings).encode("utf-8")).hexdigest()


def export_report(findings: Sequence[AuditFinding], path: Path | str) -> None:
    """Export audit findings as a structured JSON report (FR-13, SHARED_FORMATS Section 5)."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(serialize_report(findings), encoding="utf-8")
