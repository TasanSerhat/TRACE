import csv
import json

import pytest

from trace_engine.contracts.codes import FindingCode
from trace_engine.contracts.hashing import GENESIS_HASH, compute_hash
from trace_engine.contracts.models import AuditRules, InternalRecord
from trace_engine.data.ingestor import (
    IndustrialCsvAdapter,
    IngestionError,
    load_checkpoints,
    load_checkpoints_with_findings,
    load_records,
    load_records_with_findings,
    load_rules,
)
from trace_engine.simulation.generator import generate
from trace_engine.simulation.injector import (
    write_checkpoints,
    write_records_csv,
    write_records_json,
)
from trace_engine.simulation.recorder import chain_and_checkpoint, generate_keypair


def _sample_records(n: int = 5):
    priv, pub_hex = generate_keypair()
    rules = AuditRules(checkpoint_interval_n=5, public_key_hex=pub_hex)
    streams, cps = chain_and_checkpoint(generate(n), rules, priv)
    return streams, cps, rules


def test_load_records_json_and_csv_roundtrip(tmp_path):
    streams, _, _ = _sample_records(10)
    json_path = tmp_path / "fdr.json"
    csv_path = tmp_path / "fdr.csv"
    write_records_json(streams["FDR"], json_path)
    write_records_csv(streams["FDR"], csv_path)

    from_json = load_records(json_path)
    from_csv = load_records(csv_path)
    assert from_json == streams["FDR"]
    assert from_csv == streams["FDR"]


def test_load_records_rejects_unsupported_extension_fr_03(tmp_path):
    bad = tmp_path / "records.xml"
    bad.write_text("<records/>", encoding="utf-8")

    records, findings = load_records_with_findings(bad)
    assert records == []
    assert [f.finding_code for f in findings] == [FindingCode.UNSUPPORTED_FORMAT_ERROR]

    with pytest.raises(IngestionError) as exc_info:
        load_records(bad)
    assert exc_info.value.findings[0].finding_code is FindingCode.UNSUPPORTED_FORMAT_ERROR


def test_load_records_rejects_corrupted_json_and_missing_file_fr_03(tmp_path):
    corrupt = tmp_path / "broken.json"
    corrupt.write_text("{not valid json", encoding="utf-8")
    _, findings = load_records_with_findings(corrupt)
    assert [f.finding_code for f in findings] == [FindingCode.UNSUPPORTED_FORMAT_ERROR]

    not_list = tmp_path / "obj.json"
    not_list.write_text('{"a": 1}', encoding="utf-8")
    _, findings2 = load_records_with_findings(not_list)
    assert [f.finding_code for f in findings2] == [FindingCode.UNSUPPORTED_FORMAT_ERROR]

    _, missing_findings = load_records_with_findings(tmp_path / "does_not_exist.json")
    assert [f.finding_code for f in missing_findings] == [FindingCode.UNSUPPORTED_FORMAT_ERROR]


def test_load_records_reports_incomplete_json_record_fr_02(tmp_path):
    streams, _, _ = _sample_records(3)
    valid = streams["FDR"][0]
    payload = [
        {
            "sequence_no": valid.sequence_no,
            "timestamp": valid.timestamp,
            "source_id": valid.source_id,
            "data": valid.data,
            "prev_hash": valid.prev_hash,
            "hash": valid.hash,
        },
        {
            "sequence_no": 2,
            "source_id": "FDR",
            "data": {"altitude_ft": 10000.0},
            "prev_hash": valid.hash,
            "hash": "abc",
            # missing timestamp
        },
    ]
    path = tmp_path / "partial.json"
    path.write_text(json.dumps(payload), encoding="utf-8")

    records, findings = load_records_with_findings(path)
    assert len(records) == 1
    assert len(findings) == 1
    assert findings[0].finding_code is FindingCode.SCHEMA_VALIDATION_ERROR
    assert "timestamp" in findings[0].observed_value


def test_load_records_reports_incomplete_csv_row_and_header_fr_02(tmp_path):
    bad_header = tmp_path / "bad_header.csv"
    bad_header.write_text("sequence_no,timestamp\n1,100.0\n", encoding="utf-8")
    _, header_findings = load_records_with_findings(bad_header)
    assert [f.finding_code for f in header_findings] == [FindingCode.SCHEMA_VALIDATION_ERROR]

    bad_row = tmp_path / "bad_row.csv"
    bad_row.write_text(
        "sequence_no,timestamp,source_id,altitude_ft,speed_kt,prev_hash,hash\n"
        f"1,1700000001.000,FDR,10000.0,440.0,{GENESIS_HASH},abc\n"
        f"2,not_a_float,FDR,,440.0,abc,def\n",
        encoding="utf-8",
    )
    records, row_findings = load_records_with_findings(bad_row)
    assert len(records) == 1
    assert [f.finding_code for f in row_findings] == [FindingCode.SCHEMA_VALIDATION_ERROR]


def test_load_checkpoints_roundtrip_and_errors(tmp_path):
    _, cps, _ = _sample_records(10)
    cp_path = tmp_path / "checkpoints.json"
    write_checkpoints(cps, cp_path)
    assert load_checkpoints(cp_path) == cps

    bad_cp = tmp_path / "bad_cp.json"
    bad_cp.write_text('[{"source_id": "FDR"}]', encoding="utf-8")
    loaded, findings = load_checkpoints_with_findings(bad_cp)
    assert loaded == []
    assert [f.finding_code for f in findings] == [FindingCode.SCHEMA_VALIDATION_ERROR]


def test_load_rules_reads_json_and_applies_defaults(tmp_path):
    rules_path = tmp_path / "rules.json"
    rules_path.write_text(json.dumps({"checkpoint_interval_n": 50, "clock_skew_ms": 250.0}))
    rules = load_rules(rules_path)
    assert rules.checkpoint_interval_n == 50
    assert rules.clock_skew_ms == 250.0
    assert rules.altitude_tolerance_ft == 50.0


def test_industrial_csv_adapter_nfr_07(tmp_path):
    path = tmp_path / "plc_line1.csv"
    prev = GENESIS_HASH
    rows = []
    for seq in range(1, 4):
        ts = 1_700_000_000.0 + seq
        data = {"pressure_bar": 6.5, "temperature_c": 72.0 + seq}
        digest = compute_hash(prev, seq, ts, "PLC_01", data)
        rows.append(
            {
                "seq": seq,
                "epoch_ts": f"{ts:.3f}",
                "device_id": "PLC_01",
                "temperature_c": data["temperature_c"],
                "pressure_bar": data["pressure_bar"],
                "prev_hash": prev,
                "hash": digest,
            }
        )
        prev = digest

    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)

    records = load_records(path, adapter=IndustrialCsvAdapter())
    assert len(records) == 3
    assert all(isinstance(r, InternalRecord) for r in records)
    assert records[0].source_id == "PLC_01"
    assert records[0].data == {"temperature_c": 73.0, "pressure_bar": 6.5}
