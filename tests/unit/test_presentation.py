import csv
import json
import subprocess
import sys

from trace_engine.contracts.codes import FindingCode, TimelineStatus
from trace_engine.contracts.hashing import GENESIS_HASH, compute_hash
from trace_engine.contracts.models import AuditFinding
from trace_engine.presentation.cli import main
from trace_engine.presentation.dashboard import render_html_dashboard
from trace_engine.presentation.timeline import build_timeline, classify_finding, format_timeline


def test_every_finding_code_maps_to_timeline_status_fr_14():
    for code in FindingCode:
        assert classify_finding(code) in {
            TimelineStatus.GREEN,
            TimelineStatus.YELLOW,
            TimelineStatus.RED,
        }


def test_timeline_precedence_and_interval_splitting_ac_07_2():
    findings = [
        AuditFinding(
            FindingCode.INTEGRITY_VERIFIED,
            "NAVIGATION",
            1,
            100,
            1700000001.0,
            "valid",
            "100 verified",
            "ok",
        ),
        AuditFinding(
            FindingCode.SUSPECT_SOURCE,
            "NAVIGATION",
            40,
            45,
            1700000040.0,
            "~10000",
            "7400",
            "deviation",
        ),
        AuditFinding(
            FindingCode.HASH_CHAIN_MISMATCH,
            "NAVIGATION",
            42,
            42,
            1700000042.0,
            "h1",
            "h2",
            "tampered",
        ),
    ]
    segments = build_timeline(findings)
    assert [(s.start_seq, s.end_seq, s.status) for s in segments] == [
        (1, 39, TimelineStatus.GREEN),
        (40, 41, TimelineStatus.YELLOW),
        (42, 42, TimelineStatus.RED),
        (43, 45, TimelineStatus.YELLOW),
        (46, 100, TimelineStatus.GREEN),
    ]
    rendered = format_timeline(segments, use_color=False)
    assert "[GREEN ]" in rendered
    assert "[YELLOW]" in rendered
    assert "[RED   ]" in rendered


def test_cli_simulate_audit_and_evaluate_end_to_end(tmp_path, capsys):
    pkg = tmp_path / "s07_pkg"
    report = pkg / "report.json"

    assert main(["simulate", "--scenario", "s07", "-o", str(pkg), "-n", "200"]) == 0
    assert (pkg / "rules.json").is_file()
    assert (pkg / "labels.json").is_file()

    assert main(["audit", str(pkg), "-o", str(report), "--no-color"]) == 0
    out = capsys.readouterr().out
    assert "Sources loaded:" in out
    assert "total: 600 records" in out
    assert "SUSPECT_SOURCE" in out
    assert "[YELLOW]" in out
    assert report.is_file()
    assert isinstance(json.loads(report.read_text(encoding="utf-8")), list)

    assert main(["evaluate", str(pkg)]) == 0
    eval_out = capsys.readouterr().out
    assert "Detection rate: 1/1 (100.0%)" in eval_out


def test_cli_benchmark_quick(capsys):
    assert main(["benchmark", "--quick"]) == 0
    out = capsys.readouterr().out
    assert "Storage overhead (NFR-02):" in out
    assert "Detection rate (S-01..S-07): 7/7 (100.0%)" in out
    assert "Clean-data false alarms (NFR-05): 0" in out


def test_cli_combined_scenario_and_html_dashboard(tmp_path, capsys):
    pkg = tmp_path / "combined_pkg"
    report = pkg / "report.json"
    html_out = pkg / "dashboard.html"

    assert main(["simulate", "--scenario", "combined", "-o", str(pkg), "-n", "400"]) == 0
    assert (
        main(
            [
                "audit",
                str(pkg),
                "-o",
                str(report),
                "--html-report",
                str(html_out),
                "--no-color",
            ]
        )
        == 0
    )
    out = capsys.readouterr().out
    assert "[RED   ]" in out
    assert "[YELLOW]" in out
    assert "[GREEN ]" in out

    assert main(["evaluate", str(pkg)]) == 0
    eval_out = capsys.readouterr().out
    assert "Detection rate: 5/5 (100.0%)" in eval_out

    html_text = html_out.read_text(encoding="utf-8")
    assert "TRACE Forensic Audit Report" in html_text
    assert "HASH_CHAIN_MISMATCH" in html_text
    assert "SUSPECT_SOURCE" in html_text
    assert "SEQUENCE_GAP_DETECTED" in html_text
    assert "<!DOCTYPE html>" in render_html_dashboard([])


def test_subprocess_cli_exit_codes_nfr_04_and_nfr_07(tmp_path):
    pkg = tmp_path / "sub_pkg"
    res_sim = subprocess.run(
        [sys.executable, "-m", "trace_engine", "simulate", "--scenario", "clean", "-o", str(pkg), "-n", "100"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_sim.returncode == 0

    # Corrupt one source -> process exit code MUST be 0 (NFR-04).
    (pkg / "fdr.json").write_text("{corrupt", encoding="utf-8")
    res_audit = subprocess.run(
        [sys.executable, "-m", "trace_engine", "audit", str(pkg), "--no-color"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_audit.returncode == 0
    assert "UNSUPPORTED_FORMAT_ERROR" in res_audit.stdout
    assert "INTEGRITY_VERIFIED" in res_audit.stdout

    # Industrial CSV adapter via CLI (--adapter industrial, NFR-07).
    plc = tmp_path / "plc.csv"
    prev = GENESIS_HASH
    rows = []
    for seq in range(1, 4):
        ts = 1_700_000_000.0 + seq
        data = {"pressure_bar": 6.2, "temperature_c": 75.0}
        digest = compute_hash(prev, seq, ts, "PLC_A", data)
        rows.append(
            {
                "seq": seq,
                "epoch_ts": f"{ts:.3f}",
                "device_id": "PLC_A",
                "temperature_c": 75.0,
                "pressure_bar": 6.2,
                "prev_hash": prev,
                "hash": digest,
            }
        )
        prev = digest
    with plc.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)

    res_ind = subprocess.run(
        [
            sys.executable,
            "-m",
            "trace_engine",
            "audit",
            str(plc),
            "--adapter",
            "industrial",
            "--no-color",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_ind.returncode == 0
    assert "INTEGRITY_VERIFIED" in res_ind.stdout


def test_cli_exit_code_zero_on_corrupted_source_nfr_04(tmp_path):
    pkg = tmp_path / "clean_pkg"
    assert main(["simulate", "--scenario", "clean", "-o", str(pkg), "-n", "100"]) == 0
    # Deliberately corrupt FDR file to verify NFR-04 exit code 0.
    (pkg / "fdr.json").write_text("{broken", encoding="utf-8")
    assert main(["audit", str(pkg), "--no-color"]) == 0


def test_cli_exit_code_nonzero_on_invalid_rules_fr_12(tmp_path):
    pkg = tmp_path / "pkg"
    assert main(["simulate", "--scenario", "clean", "-o", str(pkg), "-n", "50"]) == 0
    bad_rules = tmp_path / "bad_rules.json"
    bad_rules.write_text(json.dumps({"checkpoint_interval_n": -5}), encoding="utf-8")
    assert main(["audit", str(pkg), "--rules", str(bad_rules), "--no-color"]) == 2
