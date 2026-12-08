import csv
import json

from trace_engine.application.orchestrator import discover_package_files, run_audit, validate_rules
from trace_engine.contracts.codes import FindingCode
from trace_engine.contracts.hashing import GENESIS_HASH, compute_hash
from trace_engine.contracts.models import AuditRules
from trace_engine.data.ingestor import IndustrialCsvAdapter
from trace_engine.simulation.generator import generate
from trace_engine.simulation.injector import (
    inject_s01_value_modification,
    inject_s06_partial_loss,
    write_checkpoints,
    write_records_json,
    write_scenario_package,
)
from trace_engine.simulation.recorder import chain_and_checkpoint, generate_keypair


def test_validate_rules_accepts_valid_and_rejects_invalid_fr_12():
    _, pub_hex = generate_keypair()
    assert validate_rules(AuditRules()) == []
    assert validate_rules(AuditRules(checkpoint_interval_n=100, public_key_hex=pub_hex)) == []

    bad = AuditRules(
        checkpoint_interval_n=0,
        public_key_hex="not-a-valid-key",
        clock_skew_ms=-1.0,
        altitude_tolerance_ft=-5.0,
        speed_tolerance_kt=-0.1,
    )
    findings = validate_rules(bad)
    assert len(findings) == 5
    assert all(f.finding_code is FindingCode.INVALID_CONFIGURATION_PARAMETER for f in findings)


def test_run_audit_stops_before_reading_when_rules_invalid_ac_06_2(tmp_path):
    # Even with a non-existent path, Step 1 must fail fast with config error only.
    findings = run_audit(
        [tmp_path / "missing.json"],
        AuditRules(checkpoint_interval_n=-10),
    )
    assert [f.finding_code for f in findings] == [FindingCode.INVALID_CONFIGURATION_PARAMETER]


def test_discover_package_files_avoids_double_loading_json_and_csv(tmp_path):
    priv, pub_hex = generate_keypair()
    rules = AuditRules(checkpoint_interval_n=50, public_key_hex=pub_hex)
    streams, cps = chain_and_checkpoint(generate(100), rules, priv)
    write_scenario_package(tmp_path, streams, cps, [])

    json_paths, cp_path = discover_package_files(tmp_path, prefer_format="json")
    assert [p.name for p in json_paths] == ["fdr.json", "navigation.json", "telemetry.json"]
    assert cp_path == tmp_path / "checkpoints.json"

    csv_paths, _ = discover_package_files(tmp_path, prefer_format="csv")
    assert [p.name for p in csv_paths] == ["fdr.csv", "navigation.csv", "telemetry.csv"]


def test_fault_isolation_continues_with_healthy_sources_nfr_04(tmp_path):
    priv, pub_hex = generate_keypair()
    rules = AuditRules(checkpoint_interval_n=50, public_key_hex=pub_hex)
    streams, cps = chain_and_checkpoint(generate(100), rules, priv)

    tel_path = tmp_path / "telemetry.json"
    nav_path = tmp_path / "navigation.json"
    corrupt_fdr = tmp_path / "fdr.json"
    unsupported = tmp_path / "extra.xml"
    cp_path = tmp_path / "checkpoints.json"

    write_records_json(streams["TELEMETRY"], tel_path)
    write_records_json(streams["NAVIGATION"], nav_path)
    corrupt_fdr.write_text("{corrupt json!!!", encoding="utf-8")
    unsupported.write_text("<xml/>", encoding="utf-8")
    write_checkpoints([c for c in cps if c.source_id != "FDR"], cp_path)

    report_path = tmp_path / "report.json"
    findings = run_audit(
        [corrupt_fdr, unsupported, tel_path, nav_path],
        rules,
        checkpoints_path=cp_path,
        report_path=report_path,
    )

    codes = [f.finding_code for f in findings]
    assert codes.count(FindingCode.UNSUPPORTED_FORMAT_ERROR) == 2
    verified = {f.source_id for f in findings if f.finding_code is FindingCode.INTEGRITY_VERIFIED}
    assert verified == {"TELEMETRY", "NAVIGATION"}
    assert FindingCode.CONSISTENT in codes
    assert json.loads(report_path.read_text(encoding="utf-8"))


def test_tampered_backup_source_is_not_trusted_for_recovery_fr_08(tmp_path):
    priv, pub_hex = generate_keypair()
    rules = AuditRules(checkpoint_interval_n=100, public_key_hex=pub_hex)
    streams, cps = chain_and_checkpoint(generate(200, sources=("FDR", "TELEMETRY")), rules, priv)

    # Cut FDR from 151..200 AND tamper TELEMETRY so TELEMETRY fails integrity verification.
    cut_streams, _ = inject_s06_partial_loss(
        streams, primary_source="FDR", cut_from_seq=151, unrecoverable=False
    )
    tampered_streams, _ = inject_s01_value_modification(
        cut_streams, source_id="TELEMETRY", seq=160
    )
    write_scenario_package(tmp_path, tampered_streams, cps, [])

    findings = run_audit(tmp_path, rules)
    rec_findings = [
        f
        for f in findings
        if f.finding_code
        in {FindingCode.RECOVERABLE_FROM_SECONDARY, FindingCode.UNRECOVERABLE_GAP}
    ]
    assert len(rec_findings) == 1
    assert rec_findings[0].finding_code is FindingCode.UNRECOVERABLE_GAP


def test_second_schema_adapter_audits_industrial_logs_without_domain_changes_nfr_07(tmp_path):
    csv_path = tmp_path / "plc_01.csv"
    prev = GENESIS_HASH
    rows = []
    for seq in range(1, 6):
        ts = 1_700_000_000.0 + seq
        data = {"pressure_bar": 6.5, "temperature_c": 70.0 + seq}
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

    with csv_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)

    clean_findings = run_audit([csv_path], AuditRules(), adapter=IndustrialCsvAdapter())
    assert [f.finding_code for f in clean_findings] == [FindingCode.INTEGRITY_VERIFIED]

    # Tamper temperature in row 3 without updating hash -> must catch HASH_CHAIN_MISMATCH!
    rows[2]["temperature_c"] = 999.0
    with csv_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)

    tampered_findings = run_audit([csv_path], AuditRules(), adapter=IndustrialCsvAdapter())
    assert [f.finding_code for f in tampered_findings] == [FindingCode.HASH_CHAIN_MISMATCH]
    assert tampered_findings[0].start_seq == 3
