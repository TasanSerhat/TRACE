"""Local interactive Web UI server for TRACE (ARCHITECTURE.md 4.2, DashboardView).

Zero external dependencies: built on Python's stdlib ``http.server.ThreadingHTTPServer``.
Launch with ``python -m trace_engine ui`` (opens http://127.0.0.1:8000).
"""

from __future__ import annotations

import json
import threading
import time
import webbrowser
from dataclasses import asdict
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from trace_engine.application.orchestrator import (
    compute_report_digest,
    discover_package_files,
    load_audit_rules,
    resolve_adapter,
    run_audit,
    run_audit_with_stats,
)
from trace_engine.contracts.codes import FindingCode, TimelineStatus
from trace_engine.contracts.models import AuditFinding, AuditRules
from trace_engine.presentation.timeline import build_timeline, classify_finding
from trace_engine.presentation.web_assets import INDEX_HTML

DEFAULT_SESSION_DIR = Path("output") / "ui_session"
MAX_CHART_POINTS = 240


def _finding_payload(finding: AuditFinding) -> dict[str, Any]:
    return {
        "finding_code": finding.finding_code.value,
        "status": classify_finding(finding.finding_code).value,
        "source_id": finding.source_id,
        "start_seq": finding.start_seq,
        "end_seq": finding.end_seq,
        "event_timestamp": finding.event_timestamp,
        "expected_value": finding.expected_value,
        "observed_value": finding.observed_value,
        "message": finding.message,
    }


def _rules_from_dict(raw: dict[str, Any] | None, fallback: AuditRules) -> AuditRules:
    if not raw:
        return fallback
    return AuditRules(
        checkpoint_interval_n=raw.get("checkpoint_interval_n", fallback.checkpoint_interval_n),
        public_key_hex=raw.get("public_key_hex", fallback.public_key_hex),
        clock_skew_ms=raw.get("clock_skew_ms", fallback.clock_skew_ms),
        altitude_tolerance_ft=raw.get("altitude_tolerance_ft", fallback.altitude_tolerance_ft),
        speed_tolerance_kt=raw.get("speed_tolerance_kt", fallback.speed_tolerance_kt),
    )


def _sample_chart_series(session_dir: Path, prefer_format: str = "json") -> dict[str, list[dict[str, float]]]:
    """Load downsampled per-source altitude/speed series for visual plotting."""
    from trace_engine.data.ingestor import load_records_with_findings

    record_paths, _ = discover_package_files(session_dir, prefer_format=prefer_format)
    by_source: dict[str, list[dict[str, float]]] = {}
    for path in record_paths:
        records, _ = load_records_with_findings(path)
        for rec in records:
            point: dict[str, float] = {"seq": float(rec.sequence_no)}
            if "altitude_ft" in rec.data:
                point["altitude_ft"] = float(rec.data["altitude_ft"])
            if "speed_kt" in rec.data:
                point["speed_kt"] = float(rec.data["speed_kt"])
            by_source.setdefault(rec.source_id, []).append(point)

    sampled: dict[str, list[dict[str, float]]] = {}
    for sid, pts in sorted(by_source.items()):
        pts.sort(key=lambda p: p["seq"])
        if len(pts) <= MAX_CHART_POINTS:
            sampled[sid] = pts
        else:
            step = max(1, len(pts) // MAX_CHART_POINTS)
            subset = pts[::step]
            if subset[-1] is not pts[-1]:
                subset.append(pts[-1])
            sampled[sid] = subset
    return sampled


def _overall_verdict(findings: list[AuditFinding]) -> str:
    statuses = {classify_finding(f.finding_code) for f in findings}
    if TimelineStatus.RED in statuses:
        return "RED"
    if TimelineStatus.YELLOW in statuses:
        return "YELLOW"
    return "GREEN"


def _audit_directory_response(
    session_dir: Path,
    rules: AuditRules,
    adapter_name: str = "default",
    prefer_format: str = "json",
    scenario: str | None = None,
) -> dict[str, Any]:
    adapter = resolve_adapter(adapter_name)
    report_path = session_dir / "report.json"

    t0 = time.perf_counter()
    findings, source_counts = run_audit_with_stats(
        session_dir,
        rules,
        report_path=report_path,
        adapter=adapter,
        prefer_format=prefer_format,
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    segments = build_timeline(findings)
    counts = {
        "RED": sum(1 for f in findings if classify_finding(f.finding_code) is TimelineStatus.RED),
        "YELLOW": sum(
            1 for f in findings if classify_finding(f.finding_code) is TimelineStatus.YELLOW
        ),
        "GREEN": sum(
            1 for f in findings if classify_finding(f.finding_code) is TimelineStatus.GREEN
        ),
    }

    series = (
        _sample_chart_series(session_dir, prefer_format=prefer_format)
        if adapter is None
        else {}
    )

    return {
        "ok": True,
        "scenario": scenario,
        "session_dir": str(session_dir),
        "verdict": _overall_verdict(findings),
        "elapsed_ms": round(elapsed_ms, 2),
        "source_counts": source_counts,
        "total_records": sum(source_counts.values()),
        "counts": counts,
        "report_sha256": compute_report_digest(findings),
        "rules": asdict(rules),
        "timeline": [
            {
                "source_id": s.source_id,
                "start_seq": s.start_seq,
                "end_seq": s.end_seq,
                "status": s.status.value,
                "codes": list(s.codes),
            }
            for s in segments
        ],
        "findings": [_finding_payload(f) for f in findings],
        "series": series,
    }


def _generate_scenario_into_dir(
    session_dir: Path,
    scenario: str,
    num_records: int,
    seed: int,
    rules_override: dict[str, Any] | None,
) -> dict[str, Any]:
    from trace_engine.simulation.generator import generate
    from trace_engine.simulation.injector import (
        inject_s01_value_modification,
        inject_s02_record_deletion,
        inject_s03_forged_insertion,
        inject_s04_reordering,
        inject_s05_duplication,
        inject_s06_partial_loss,
        inject_s07_cross_source_contradiction,
        write_scenario_package,
    )
    from trace_engine.simulation.recorder import chain_and_checkpoint, generate_keypair

    # Clean previous session files so stale sources never leak across runs.
    session_dir.mkdir(parents=True, exist_ok=True)
    for old in session_dir.iterdir():
        if old.is_file():
            old.unlink()

    priv_key, pub_hex = generate_keypair()
    base_rules = AuditRules(checkpoint_interval_n=100, public_key_hex=pub_hex)
    rules = _rules_from_dict(rules_override, base_rules)
    # Keep generated public key unless user explicitly supplied one.
    if not rules_override or not rules_override.get("public_key_hex"):
        rules = AuditRules(
            checkpoint_interval_n=rules.checkpoint_interval_n,
            public_key_hex=pub_hex,
            clock_skew_ms=rules.clock_skew_ms,
            altitude_tolerance_ft=rules.altitude_tolerance_ft,
            speed_tolerance_kt=rules.speed_tolerance_kt,
        )

    rec_interval = (
        rules.checkpoint_interval_n
        if isinstance(rules.checkpoint_interval_n, int) and rules.checkpoint_interval_n > 0
        else 100
    )
    rec_rules = AuditRules(checkpoint_interval_n=rec_interval, public_key_hex=pub_hex)
    streams, checkpoints = chain_and_checkpoint(generate(num_records, seed=seed), rec_rules, priv_key)
    labels: list[dict[str, Any]] = []

    if scenario == "s01":
        seq = min(150, max(1, num_records // 2))
        streams, labels = inject_s01_value_modification(streams, source_id="FDR", seq=seq)
    elif scenario == "s02":
        start_seq = min(120, max(2, num_records // 3))
        end_seq = min(start_seq + 15, num_records - 1)
        streams, labels = inject_s02_record_deletion(
            streams, source_id="FDR", start_seq=start_seq, end_seq=end_seq
        )
    elif scenario == "s03":
        insert_seq = min(50, max(2, num_records // 4))
        streams, labels = inject_s03_forged_insertion(
            streams, checkpoints, source_id="FDR", insert_seq=insert_seq, rechain=True
        )
    elif scenario == "s04":
        seq = min(120, max(2, num_records - 2))
        streams, labels = inject_s04_reordering(streams, source_id="FDR", seq=seq)
    elif scenario == "s05":
        seq = min(120, max(2, num_records - 2))
        streams, labels = inject_s05_duplication(streams, source_id="FDR", seq=seq)
    elif scenario in {"s06", "s06-unrecoverable"}:
        cut_from = max(2, int(num_records * 0.75))
        streams, labels = inject_s06_partial_loss(
            streams,
            primary_source="FDR",
            cut_from_seq=cut_from,
            unrecoverable=(scenario == "s06-unrecoverable"),
        )
    elif scenario == "s07":
        start_seq = min(40, max(1, num_records // 5))
        end_seq = min(start_seq + 12, num_records)
        streams, checkpoints, labels = inject_s07_cross_source_contradiction(
            streams,
            checkpoints,
            rec_rules,
            priv_key,
            source_id="NAVIGATION",
            start_seq=start_seq,
            end_seq=end_seq,
        )
    elif scenario == "combined":
        s7_start = min(40, max(1, num_records // 8))
        s7_end = min(s7_start + 10, num_records)
        streams, checkpoints, l7 = inject_s07_cross_source_contradiction(
            streams,
            checkpoints,
            rec_rules,
            priv_key,
            source_id="NAVIGATION",
            start_seq=s7_start,
            end_seq=s7_end,
        )
        s1_seq = min(110, max(10, num_records // 3))
        streams, l1 = inject_s01_value_modification(streams, source_id="FDR", seq=s1_seq)
        s4_seq = min(170, max(20, num_records // 2))
        streams, l4 = inject_s04_reordering(streams, source_id="FDR", seq=s4_seq)
        s5_seq = min(210, max(30, int(num_records * 0.65)))
        streams, l5 = inject_s05_duplication(streams, source_id="FDR", seq=s5_seq)
        s2_start = min(240, max(40, int(num_records * 0.78)))
        s2_end = min(s2_start + 10, num_records - 1)
        streams, l2 = inject_s02_record_deletion(
            streams, source_id="FDR", start_seq=s2_start, end_seq=s2_end
        )
        labels = l7 + l1 + l4 + l5 + l2

    write_scenario_package(session_dir, streams, checkpoints, labels)
    (session_dir / "rules.json").write_text(
        json.dumps(asdict(rules), indent=2) + "\n", encoding="utf-8"
    )
    return _audit_directory_response(session_dir, rules, scenario=scenario)


def _apply_live_tamper(
    session_dir: Path,
    action: str,
    source_id: str,
    seq: int,
    new_altitude: float,
    rules_override: dict[str, Any] | None,
) -> dict[str, Any]:
    target_file = session_dir / f"{source_id.lower()}.json"
    if not target_file.is_file():
        return {"ok": False, "error": f"Source file not found: {target_file.name}. Generate first."}

    if action == "corrupt_file":
        target_file.write_text("{corrupted_json_by_live_sabotage!!!", encoding="utf-8")
    else:
        try:
            records = json.loads(target_file.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            return {"ok": False, "error": f"{target_file.name} is already corrupted. Reset clean first."}

        if action == "modify_altitude":
            matched = False
            for rec in records:
                if rec.get("sequence_no") == seq and isinstance(rec.get("data"), dict):
                    rec["data"]["altitude_ft"] = float(new_altitude)
                    matched = True
                    break
            if not matched:
                return {"ok": False, "error": f"Sequence {seq} not found in {source_id}."}
            target_file.write_text(json.dumps(records, indent=2) + "\n", encoding="utf-8")
        elif action == "delete_range":
            end_seq = seq + 14
            filtered = [r for r in records if not (seq <= r.get("sequence_no", -1) <= end_seq)]
            if len(filtered) == len(records):
                return {"ok": False, "error": f"No records in {seq}-{end_seq} found in {source_id}."}
            target_file.write_text(json.dumps(filtered, indent=2) + "\n", encoding="utf-8")
        else:
            return {"ok": False, "error": f"Unknown tamper action: {action}"}

    rules_file = session_dir / "rules.json"
    stored_rules = load_audit_rules(rules_file) if rules_file.is_file() else AuditRules()
    rules = _rules_from_dict(rules_override, stored_rules)
    return _audit_directory_response(session_dir, rules, scenario=f"manual:{action}")


def _run_quick_benchmark() -> dict[str, Any]:
    import tempfile

    from trace_engine.domain.consistency import check_consistency
    from trace_engine.domain.continuity import (
        check_continuity,
        check_order,
        check_recoverability,
        normalize,
    )
    from trace_engine.domain.integrity import verify_integrity
    from trace_engine.simulation.generator import generate
    from trace_engine.simulation.injector import (
        inject_s01_value_modification,
        inject_s02_record_deletion,
        inject_s03_forged_insertion,
        inject_s04_reordering,
        inject_s05_duplication,
        inject_s06_partial_loss,
        inject_s07_cross_source_contradiction,
        write_scenario_package,
    )
    from trace_engine.simulation.recorder import chain_and_checkpoint, generate_keypair

    priv, pub_hex = generate_keypair()
    rules = AuditRules(checkpoint_interval_n=100, public_key_hex=pub_hex)

    timings: list[dict[str, Any]] = []
    for target in (10_000, 100_000):
        per_source = (target + 2) // 3
        chained, cps = chain_and_checkpoint(generate(per_source), rules, priv)
        flat = [r for s in chained.values() for r in s]

        t0 = time.perf_counter()
        verify_integrity(flat, cps, rules)
        integrity_s = time.perf_counter() - t0

        t1 = time.perf_counter()
        check_order(flat)
        norm = normalize(flat)
        by_src: dict[str, list[Any]] = {}
        for r in norm:
            by_src.setdefault(r.source_id, []).append(r)
        gaps = check_continuity(norm, expected_last_seq=per_source)
        check_recoverability(gaps, by_src)
        check_consistency(by_src, rules)
        analytics_s = time.perf_counter() - t1

        timings.append(
            {
                "records": len(flat),
                "total_s": round(integrity_s + analytics_s, 3),
                "integrity_s": round(integrity_s, 3),
                "analytics_s": round(analytics_s, 3),
            }
        )

    sample_chained, sample_cps = chain_and_checkpoint(
        generate(1000, sources=("FDR",))["FDR"], rules, priv
    )
    sec_bytes = sum(len(r.prev_hash) + len(r.hash) for r in sample_chained) + sum(
        len(cp.merkle_root) + len(cp.signature_hex) for cp in sample_cps
    )
    overhead_b = round(sec_bytes / len(sample_chained), 2)

    base_streams, base_cps = chain_and_checkpoint(generate(600), rules, priv)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        clean_dir = root / "clean"
        write_scenario_package(clean_dir, base_streams, base_cps, [])
        clean_findings = run_audit(clean_dir, rules)
        false_alarms = sum(
            1 for f in clean_findings if classify_finding(f.finding_code) is not TimelineStatus.GREEN
        )

        s07_st, s07_cps, s07_lbl = inject_s07_cross_source_contradiction(
            base_streams, base_cps, rules, priv, start_seq=40, end_seq=45
        )
        cases = [
            ("S-01", *inject_s01_value_modification(base_streams, seq=150), base_cps),
            ("S-02", *inject_s02_record_deletion(base_streams, start_seq=105, end_seq=120), base_cps),
            ("S-03", *inject_s03_forged_insertion(base_streams, base_cps, insert_seq=50), base_cps),
            ("S-04", *inject_s04_reordering(base_streams, seq=103), base_cps),
            ("S-05", *inject_s05_duplication(base_streams, seq=105), base_cps),
            ("S-06", *inject_s06_partial_loss(base_streams, cut_from_seq=451), base_cps),
            ("S-07", s07_st, s07_lbl, s07_cps),
        ]
        detected = 0
        for name, st, lbls, cps in cases:
            sdir = root / name.lower()
            write_scenario_package(sdir, st, cps, lbls)
            res = run_audit(sdir, rules)
            if all(
                any(
                    f.finding_code.value == lbl["expected_code"]
                    and lbl["source_id"] in f.source_id.split(",")
                    for f in res
                )
                for lbl in lbls
            ):
                detected += 1

    return {
        "ok": True,
        "timings": timings,
        "storage_overhead_bytes": overhead_b,
        "storage_limit_bytes": 160.0,
        "detection_passed": detected,
        "detection_total": len(cases),
        "false_alarms": false_alarms,
    }


def create_server(
    host: str = "127.0.0.1",
    port: int = 8000,
    session_dir: Path | str = DEFAULT_SESSION_DIR,
) -> ThreadingHTTPServer:
    """Create a configured TRACE Web UI ``ThreadingHTTPServer``."""
    base_dir = Path(session_dir)
    lock = threading.Lock()

    class TraceHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, payload: dict[str, Any], status: int = HTTPStatus.OK) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b"{}"
            data = json.loads(raw.decode("utf-8"))
            return data if isinstance(data, dict) else {}

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            if parsed.path in {"/", "/index.html"}:
                body = INDEX_HTML.encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if parsed.path == "/api/report":
                report_file = base_dir / "report.json"
                if not report_file.is_file():
                    self._send_json({"ok": False, "error": "No report yet."}, HTTPStatus.NOT_FOUND)
                    return
                body = report_file.read_bytes()
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header(
                    "Content-Disposition", 'attachment; filename="trace_forensic_report.json"'
                )
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            self._send_json({"ok": False, "error": "Not found"}, HTTPStatus.NOT_FOUND)

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            try:
                body = self._read_json()
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                self._send_json({"ok": False, "error": f"Invalid JSON: {exc}"}, HTTPStatus.BAD_REQUEST)
                return

            with lock:
                try:
                    if parsed.path == "/api/simulate":
                        scenario = str(body.get("scenario", "clean"))
                        num_records = max(30, min(5000, int(body.get("records", 300))))
                        seed = int(body.get("seed", 42))
                        resp = _generate_scenario_into_dir(
                            base_dir, scenario, num_records, seed, body.get("rules")
                        )
                        self._send_json(resp)
                        return

                    if parsed.path == "/api/tamper":
                        resp = _apply_live_tamper(
                            base_dir,
                            action=str(body.get("action", "")),
                            source_id=str(body.get("source_id", "FDR")),
                            seq=int(body.get("seq", 150)),
                            new_altitude=float(body.get("new_altitude", 7000.0)),
                            rules_override=body.get("rules"),
                        )
                        status = HTTPStatus.OK if resp.get("ok") else HTTPStatus.BAD_REQUEST
                        self._send_json(resp, status)
                        return

                    if parsed.path == "/api/reaudit":
                        if not base_dir.is_dir():
                            self._send_json(
                                {"ok": False, "error": "No active session directory yet."},
                                HTTPStatus.BAD_REQUEST,
                            )
                            return
                        rules_file = base_dir / "rules.json"
                        stored = load_audit_rules(rules_file) if rules_file.is_file() else AuditRules()
                        rules = _rules_from_dict(body.get("rules"), stored)
                        resp = _audit_directory_response(
                            base_dir,
                            rules,
                            adapter_name=str(body.get("adapter", "default")),
                            scenario="reaudit",
                        )
                        self._send_json(resp)
                        return

                    if parsed.path == "/api/upload":
                        files = body.get("files") or []
                        if not isinstance(files, list) or not files:
                            self._send_json(
                                {"ok": False, "error": "Please upload at least one record file."},
                                HTTPStatus.BAD_REQUEST,
                            )
                            return
                        base_dir.mkdir(parents=True, exist_ok=True)
                        for old in base_dir.iterdir():
                            if old.is_file():
                                old.unlink()
                        for entry in files:
                            name = Path(str(entry.get("name", "upload.json"))).name
                            content = str(entry.get("content", ""))
                            (base_dir / name).write_text(content, encoding="utf-8")
                        rules = _rules_from_dict(body.get("rules"), AuditRules())
                        (base_dir / "rules.json").write_text(
                            json.dumps(asdict(rules), indent=2) + "\n", encoding="utf-8"
                        )
                        resp = _audit_directory_response(
                            base_dir,
                            rules,
                            adapter_name=str(body.get("adapter", "default")),
                            scenario="upload",
                        )
                        self._send_json(resp)
                        return

                    if parsed.path == "/api/benchmark":
                        self._send_json(_run_quick_benchmark())
                        return

                    self._send_json({"ok": False, "error": "Unknown endpoint"}, HTTPStatus.NOT_FOUND)
                except Exception as exc:  # noqa: BLE001
                    self._send_json(
                        {
                            "ok": False,
                            "error": str(exc),
                            "code": FindingCode.UNSUPPORTED_FORMAT_ERROR.value,
                        },
                        HTTPStatus.BAD_REQUEST,
                    )

    return ThreadingHTTPServer((host, port), TraceHandler)


def serve_ui(
    host: str = "127.0.0.1",
    port: int = 8000,
    open_browser: bool = True,
    session_dir: Path | str = DEFAULT_SESSION_DIR,
) -> int:
    """Start the local TRACE Web UI server and block until Ctrl+C."""
    server = create_server(host=host, port=port, session_dir=session_dir)
    actual_port = server.server_address[1]
    url = f"http://{host}:{actual_port}"
    print(f"TRACE Web UI running at {url} (Press Ctrl+C to stop)")
    if open_browser:
        threading.Timer(0.4, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping TRACE Web UI...")
    finally:
        server.server_close()
    return 0
