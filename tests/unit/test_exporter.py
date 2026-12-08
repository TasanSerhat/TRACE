import json

from trace_engine.contracts.codes import FindingCode
from trace_engine.contracts.models import AuditFinding
from trace_engine.data.exporter import export_report, report_digest, serialize_report


def _sample_findings() -> list[AuditFinding]:
    return [
        AuditFinding(
            finding_code=FindingCode.HASH_CHAIN_MISMATCH,
            source_id="FDR",
            start_seq=1042,
            end_seq=1042,
            event_timestamp=1700001042.0,
            expected_value="aaa",
            observed_value="bbb",
            message="Integrity violation at record 1042.",
        ),
        AuditFinding(
            finding_code=FindingCode.SUSPECT_SOURCE,
            source_id="NAVIGATION",
            start_seq=40,
            end_seq=40,
            event_timestamp=1700000040.0,
            expected_value="altitude_ft ~ 10020 ft",
            observed_value="7420",
            message="Suspect source: NAVIGATION.",
        ),
    ]


def test_export_report_writes_structured_json_fr_13_and_nfr_06(tmp_path):
    findings = _sample_findings()
    out = tmp_path / "nested" / "report.json"
    export_report(findings, out)

    data = json.loads(out.read_text(encoding="utf-8"))
    assert isinstance(data, list)
    assert len(data) == 2
    assert data[0]["finding_code"] == "HASH_CHAIN_MISMATCH"
    assert data[0]["source_id"] == "FDR"
    assert (data[0]["start_seq"], data[0]["end_seq"]) == (1042, 1042)
    assert data[0]["event_timestamp"] == 1700001042.0
    assert data[0]["expected_value"] == "aaa"
    assert data[0]["observed_value"] == "bbb"
    assert data[0]["message"]


def test_report_digest_is_deterministic_nfr_03():
    findings = _sample_findings()
    d1 = report_digest(findings)
    d2 = report_digest(_sample_findings())
    assert d1 == d2
    assert len(d1) == 64
    assert serialize_report(findings) == serialize_report(_sample_findings())
