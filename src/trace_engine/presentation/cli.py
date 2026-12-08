"""AuditCLI — Command-line presentation layer for TRACE (ARCHITECTURE.md 4.2, FR-13, FR-14).

Subcommands:
  - ``audit``    : Audit record files or a scenario package directory and display timeline/report.
  - ``simulate`` : Generate synthetic flight data and optionally inject scenarios S-01..S-07.
  - ``evaluate`` : Audit a simulated package and compare findings against ground-truth labels.json.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from collections import Counter
from collections.abc import Sequence
from dataclasses import asdict
from pathlib import Path
from typing import Any

from trace_engine.application.orchestrator import (
    compute_report_digest,
    load_audit_rules,
    resolve_adapter,
    run_audit,
    run_audit_with_stats,
)
from trace_engine.contracts.codes import FindingCode, TimelineStatus
from trace_engine.contracts.models import AuditFinding, AuditRules
from trace_engine.presentation.dashboard import export_html_dashboard
from trace_engine.presentation.timeline import build_timeline, classify_finding, format_timeline
from trace_engine.presentation.web import serve_ui

SCENARIO_CHOICES = (
    "clean",
    "s01",
    "s02",
    "s03",
    "s04",
    "s05",
    "s06",
    "s06-unrecoverable",
    "s07",
    "combined",
)


def _load_effective_rules(rules_path: str | None, input_paths: Sequence[str]) -> AuditRules:
    if rules_path is not None:
        return load_audit_rules(rules_path)
    if len(input_paths) == 1:
        candidate = Path(input_paths[0])
        if candidate.is_dir() and (candidate / "rules.json").is_file():
            return load_audit_rules(candidate / "rules.json")
    default_cfg = Path("configs") / "default_rules.json"
    if default_cfg.is_file():
        return load_audit_rules(default_cfg)
    return AuditRules()


def _format_audit_summary(
    findings: Sequence[AuditFinding],
    source_counts: dict[str, int],
    elapsed_ms: float,
    show_timeline: bool,
    use_color: bool,
    verbose: bool,
    report_path: str | None,
) -> str:
    lines: list[str] = []
    status_counts = Counter(classify_finding(f.finding_code) for f in findings)
    code_counts = Counter(f.finding_code.value for f in findings)

    lines.append(
        f"TRACE Audit Complete ({elapsed_ms:.1f} ms) — "
        f"{len(findings)} findings "
        f"[RED: {status_counts[TimelineStatus.RED]}, "
        f"YELLOW: {status_counts[TimelineStatus.YELLOW]}, "
        f"GREEN: {status_counts[TimelineStatus.GREEN]}]"
    )
    if source_counts:
        total = sum(source_counts.values())
        breakdown = ", ".join(f"{sid}={source_counts[sid]}" for sid in sorted(source_counts))
        lines.append(f"Sources loaded: {breakdown} (total: {total} records)")

    if code_counts:
        lines.append("Finding breakdown:")
        for code in sorted(code_counts):
            lines.append(f"  - {code}: {code_counts[code]}")

    alerts = [f for f in findings if classify_finding(f.finding_code) is not TimelineStatus.GREEN]
    if alerts:
        shown = alerts if verbose else alerts[:15]
        lines.append(f"Alerts ({len(shown)}/{len(alerts)} shown):")
        for f in shown:
            lines.append(
                f"  [{f.finding_code.value}] {f.source_id} seq {f.start_seq}-{f.end_seq}: "
                f"{f.message}"
            )
        if not verbose and len(alerts) > len(shown):
            lines.append(f"  ... ({len(alerts) - len(shown)} more alerts; use --verbose to see all)")

    if show_timeline:
        segments = build_timeline(findings)
        lines.append("")
        lines.append(format_timeline(segments, use_color=use_color))

    if report_path is not None:
        digest = compute_report_digest(findings)
        lines.append("")
        lines.append(f"Report written to: {report_path} (sha256={digest[:16]}...)")

    return "\n".join(lines)


def _cmd_audit(args: argparse.Namespace) -> int:
    try:
        rules = _load_effective_rules(args.rules, args.paths)
    except (OSError, TypeError, ValueError, json.JSONDecodeError) as exc:
        print(f"Error loading rules: {exc}", file=sys.stderr)
        return 2

    try:
        adapter = resolve_adapter(args.adapter)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    target: Path | list[Path]
    if len(args.paths) == 1 and Path(args.paths[0]).is_dir():
        target = Path(args.paths[0])
    else:
        target = [Path(p) for p in args.paths]

    start = time.perf_counter()
    findings, source_counts = run_audit_with_stats(
        target,
        rules,
        checkpoints_path=args.checkpoints,
        report_path=args.output,
        adapter=adapter,
        prefer_format=args.format,
    )
    elapsed_ms = (time.perf_counter() - start) * 1000.0

    use_color = not args.no_color and sys.stdout.isatty()
    print(
        _format_audit_summary(
            findings,
            source_counts=source_counts,
            elapsed_ms=elapsed_ms,
            show_timeline=not args.no_timeline,
            use_color=use_color,
            verbose=args.verbose,
            report_path=args.output,
        )
    )

    if args.html_report is not None:
        digest = compute_report_digest(findings)
        export_html_dashboard(
            findings,
            args.html_report,
            source_counts=source_counts,
            report_sha256=digest,
        )
        print(f"HTML dashboard written to: {args.html_report}")

    if any(f.finding_code is FindingCode.INVALID_CONFIGURATION_PARAMETER for f in findings):
        return 2
    return 0


def _cmd_simulate(args: argparse.Namespace) -> int:
    # Lazy import keeps normal audit execution independent of test-generator modules.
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

    num_records = args.records
    if num_records <= 0:
        print("Error: --records must be a positive integer.", file=sys.stderr)
        return 2

    priv_key, pub_hex = generate_keypair()
    rules = AuditRules(checkpoint_interval_n=args.checkpoint_interval, public_key_hex=pub_hex)
    baseline = generate(num_records, seed=args.seed)
    streams, checkpoints = chain_and_checkpoint(baseline, rules, priv_key)
    labels: list[dict[str, Any]] = []

    scenario = args.scenario
    if scenario == "s01":
        seq = min(1042, num_records)
        streams, labels = inject_s01_value_modification(streams, source_id="FDR", seq=seq)
    elif scenario == "s02":
        start_seq = min(1005, max(2, num_records // 2))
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
        seq = min(1003, max(2, num_records - 2))
        streams, labels = inject_s04_reordering(streams, source_id="FDR", seq=seq)
    elif scenario == "s05":
        seq = min(1005, max(2, num_records - 2))
        streams, labels = inject_s05_duplication(streams, source_id="FDR", seq=seq)
    elif scenario in {"s06", "s06-unrecoverable"}:
        cut_from = min(1451, max(2, int(num_records * 0.75)))
        streams, labels = inject_s06_partial_loss(
            streams,
            primary_source="FDR",
            cut_from_seq=cut_from,
            unrecoverable=(scenario == "s06-unrecoverable"),
        )
    elif scenario == "s07":
        start_seq = min(40, max(1, num_records // 5))
        end_seq = min(start_seq + 5, num_records)
        streams, checkpoints, labels = inject_s07_cross_source_contradiction(
            streams,
            checkpoints,
            rules,
            priv_key,
            source_id="NAVIGATION",
            start_seq=start_seq,
            end_seq=end_seq,
        )
    elif scenario == "combined":
        # US-07 combined multi-fault end-to-end scenario (S-07 + S-01 + S-04 + S-05 + S-02).
        s7_start = min(40, max(1, num_records // 10))
        s7_end = min(s7_start + 5, num_records)
        streams, checkpoints, lbl_s07 = inject_s07_cross_source_contradiction(
            streams,
            checkpoints,
            rules,
            priv_key,
            source_id="NAVIGATION",
            start_seq=s7_start,
            end_seq=s7_end,
        )
        s1_seq = min(150, max(10, num_records // 4))
        streams, lbl_s01 = inject_s01_value_modification(streams, source_id="FDR", seq=s1_seq)
        s4_seq = min(220, max(20, num_records // 2))
        streams, lbl_s04 = inject_s04_reordering(streams, source_id="FDR", seq=s4_seq)
        s5_seq = min(260, max(30, int(num_records * 0.65)))
        streams, lbl_s05 = inject_s05_duplication(streams, source_id="FDR", seq=s5_seq)
        s2_start = min(310, max(40, int(num_records * 0.8)))
        s2_end = min(s2_start + 10, num_records - 1)
        streams, lbl_s02 = inject_s02_record_deletion(
            streams, source_id="FDR", start_seq=s2_start, end_seq=s2_end
        )
        labels = lbl_s07 + lbl_s01 + lbl_s04 + lbl_s05 + lbl_s02

    out_dir = Path(args.output_dir)
    write_scenario_package(out_dir, streams, checkpoints, labels)
    rules_file = out_dir / "rules.json"
    rules_file.write_text(json.dumps(asdict(rules), indent=2) + "\n", encoding="utf-8")

    print(
        f"Generated scenario '{scenario}' ({num_records} records/source, "
        f"{len(checkpoints)} checkpoints, {len(labels)} label(s)) -> {out_dir}"
    )
    print(f"Audit with: python -m trace_engine audit {out_dir} --output {out_dir / 'report.json'}")
    return 0


def _label_matched(label: dict[str, Any], findings: Sequence[AuditFinding]) -> bool:
    expected_code = label.get("expected_code")
    source_id = label.get("source_id")
    start_seq = label.get("start_seq")
    end_seq = label.get("end_seq")
    for f in findings:
        if f.finding_code.value != expected_code:
            continue
        sources = {s.strip() for s in f.source_id.split(",")}
        if source_id and source_id not in sources:
            continue
        if isinstance(start_seq, int) and isinstance(end_seq, int):
            if f.end_seq >= start_seq and f.start_seq <= end_seq:
                return True
        else:
            return True
    return False


def _cmd_evaluate(args: argparse.Namespace) -> int:
    pkg_dir = Path(args.package_dir)
    labels_path = pkg_dir / "labels.json"
    if not labels_path.is_file():
        print(f"Error: labels.json not found in {pkg_dir}", file=sys.stderr)
        return 2

    try:
        labels = json.loads(labels_path.read_text(encoding="utf-8"))
        rules = _load_effective_rules(args.rules, [str(pkg_dir)])
    except (OSError, TypeError, ValueError, json.JSONDecodeError) as exc:
        print(f"Error loading package metadata: {exc}", file=sys.stderr)
        return 2

    start = time.perf_counter()
    findings = run_audit(pkg_dir, rules, prefer_format=args.format)
    elapsed_ms = (time.perf_counter() - start) * 1000.0

    non_green = [f for f in findings if classify_finding(f.finding_code) is not TimelineStatus.GREEN]

    print(f"TRACE Evaluation: {pkg_dir} ({elapsed_ms:.1f} ms)")
    if not labels:
        print(f"  Baseline clean check — false alarms: {len(non_green)}")
        return 0 if len(non_green) == 0 else 1

    matched = 0
    for lbl in labels:
        ok = _label_matched(lbl, findings)
        if ok:
            matched += 1
        tag = "PASS" if ok else "MISS"
        print(
            f"  [{tag}] {lbl.get('scenario')} {lbl.get('source_id')} "
            f"seq {lbl.get('start_seq')}-{lbl.get('end_seq')} -> {lbl.get('expected_code')}"
        )

    rate = (matched / len(labels)) * 100.0
    print(f"  Detection rate: {matched}/{len(labels)} ({rate:.1f}%)")
    return 0 if matched == len(labels) else 1


def _cmd_benchmark(args: argparse.Namespace) -> int:
    # Lazy imports keep normal audit CLI decoupled from simulation & benchmark helpers.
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

    sizes = (10_000, 50_000, 100_000) if not args.quick else (3_000, 10_000)
    print("TRACE Metrics Report (ARCHITECTURE.md Section 8.2)")
    print("1. Verification time & security operation cost (NFR-01):")
    for total_target in sizes:
        per_source = (total_target + 2) // 3
        raw_streams = generate(per_source)
        t_rec = time.perf_counter()
        chained, checkpoints = chain_and_checkpoint(raw_streams, rules, priv)
        rec_s = time.perf_counter() - t_rec
        flat = [r for s in chained.values() for r in s]

        t0 = time.perf_counter()
        verify_integrity(flat, [], rules)
        chain_only_s = time.perf_counter() - t0

        t1 = time.perf_counter()
        verify_integrity(flat, checkpoints, rules)
        integrity_total_s = time.perf_counter() - t1

        t2 = time.perf_counter()
        check_order(flat)
        norm = normalize(flat)
        by_src: dict[str, list[Any]] = {}
        for r in norm:
            by_src.setdefault(r.source_id, []).append(r)
        gaps = check_continuity(norm, expected_last_seq=per_source)
        check_recoverability(gaps, by_src)
        check_consistency(by_src, rules)
        analytics_s = time.perf_counter() - t2

        total_s = integrity_total_s + analytics_s
        cp_overhead_s = max(0.0, integrity_total_s - chain_only_s)
        print(
            f"   - {len(flat):>7} records: total={total_s:.3f}s "
            f"(hash={chain_only_s:.3f}s, merkle+ed25519={cp_overhead_s:.3f}s, "
            f"analytics={analytics_s:.3f}s | recording={rec_s:.3f}s)"
        )

    # Storage overhead (NFR-02).
    sample_chained, sample_cps = chain_and_checkpoint(
        generate(1000, sources=("FDR",))["FDR"], rules, priv
    )
    sec_bytes = sum(len(r.prev_hash) + len(r.hash) for r in sample_chained) + sum(
        len(cp.merkle_root) + len(cp.signature_hex) for cp in sample_cps
    )
    avg_bytes = sec_bytes / len(sample_chained)
    print(f"2. Storage overhead (NFR-02): {avg_bytes:.2f} B/record (limit <= 160.00 B)")

    # Detection rate, false alarm rate, recovery rate across S-01..S-07.
    base_streams, base_cps = chain_and_checkpoint(generate(1200), rules, priv)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        clean_dir = root / "clean"
        write_scenario_package(clean_dir, base_streams, base_cps, [])
        clean_findings = run_audit(clean_dir, rules)
        false_alarms = sum(
            1 for f in clean_findings if classify_finding(f.finding_code) is not TimelineStatus.GREEN
        )

        scenarios = [
            ("S-01", *inject_s01_value_modification(base_streams, seq=1042), base_cps),
            ("S-02", *inject_s02_record_deletion(base_streams, start_seq=1005, end_seq=1020), base_cps),
            ("S-03", *inject_s03_forged_insertion(base_streams, base_cps, insert_seq=50), base_cps),
            ("S-04", *inject_s04_reordering(base_streams, seq=1003), base_cps),
            ("S-05", *inject_s05_duplication(base_streams, seq=1005), base_cps),
            ("S-06", *inject_s06_partial_loss(base_streams, cut_from_seq=901), base_cps),
        ]
        s07_streams, s07_cps, s07_labels = inject_s07_cross_source_contradiction(
            base_streams, base_cps, rules, priv, start_seq=40, end_seq=45
        )
        scenarios.append(("S-07", s07_streams, s07_labels, s07_cps))

        detected = 0
        recovery_hits = 0
        for name, st, lbls, cps in scenarios:
            sdir = root / name.lower()
            write_scenario_package(sdir, st, cps, lbls)
            res = run_audit(sdir, rules)
            if all(_label_matched(lbl, res) for lbl in lbls):
                detected += 1
                if name == "S-06":
                    recovery_hits += 1

    print(f"3. Detection rate (S-01..S-07): {detected}/{len(scenarios)} ({detected / len(scenarios) * 100:.1f}%)")
    print(f"4. Clean-data false alarms (NFR-05): {false_alarms}")
    print(f"5. Recovery classification rate (S-06): {recovery_hits}/1 ({recovery_hits * 100:.1f}%)")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="trace-audit",
        description="TRACE — Tamper-Resistant Record Audit & Cross-source Evidence Engine",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_audit = sub.add_parser("audit", help="Audit record files or a package directory")
    p_audit.add_argument(
        "paths",
        nargs="+",
        help="Record file path(s) (.json/.csv) or a single scenario package directory",
    )
    p_audit.add_argument("--checkpoints", help="Path to checkpoints.json (auto-detected for dirs)")
    p_audit.add_argument("--rules", help="Path to rules JSON (default: <dir>/rules.json or default)")
    p_audit.add_argument("-o", "--output", help="Write structured JSON forensic report (FR-13)")
    p_audit.add_argument(
        "--html-report",
        help="Write standalone interactive HTML forensic dashboard & timeline (FR-14)",
    )
    p_audit.add_argument(
        "--format",
        choices=("json", "csv"),
        default="json",
        help="Preferred record format when auditing a directory (default: json)",
    )
    p_audit.add_argument(
        "--adapter",
        default="default",
        help="Record adapter: default or industrial (NFR-07)",
    )
    p_audit.add_argument("--no-timeline", action="store_true", help="Hide FR-14 status timeline")
    p_audit.add_argument("--no-color", action="store_true", help="Disable ANSI colors")
    p_audit.add_argument("-v", "--verbose", action="store_true", help="Show all alert findings")
    p_audit.set_defaults(func=_cmd_audit)

    p_sim = sub.add_parser("simulate", help="Generate simulated flight data & scenario packages")
    p_sim.add_argument("--scenario", choices=SCENARIO_CHOICES, default="clean")
    p_sim.add_argument("-o", "--output-dir", required=True, help="Output folder for scenario files")
    p_sim.add_argument("-n", "--records", type=int, default=1200, help="Records per source")
    p_sim.add_argument("--checkpoint-interval", type=int, default=100, help="Checkpoint interval N")
    p_sim.add_argument("--seed", type=int, default=42, help="Random seed for reproducibility")
    p_sim.set_defaults(func=_cmd_simulate)

    p_eval = sub.add_parser("evaluate", help="Audit a scenario package against labels.json")
    p_eval.add_argument("package_dir", help="Scenario package directory containing labels.json")
    p_eval.add_argument("--rules", help="Path to rules JSON")
    p_eval.add_argument("--format", choices=("json", "csv"), default="json")
    p_eval.set_defaults(func=_cmd_evaluate)

    p_bench = sub.add_parser(
        "benchmark", help="Measure NFR-01, NFR-02, detection, false-alarm, and recovery metrics"
    )
    p_bench.add_argument(
        "--quick", action="store_true", help="Run smaller 3k/10k sizes for quick verification"
    )
    p_bench.set_defaults(func=_cmd_benchmark)

    p_ui = sub.add_parser("ui", help="Launch interactive local Web UI workbench (EN / TR)")
    p_ui.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    p_ui.add_argument("--port", type=int, default=8000, help="Bind port (default: 8000)")
    p_ui.add_argument("--no-browser", action="store_true", help="Do not auto-open the browser")
    p_ui.set_defaults(
        func=lambda a: serve_ui(host=a.host, port=a.port, open_browser=not a.no_browser)
    )

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
