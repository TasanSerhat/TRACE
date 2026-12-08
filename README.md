# TRACE

![CI](https://github.com/TasanSerhat/TRACE/actions/workflows/ci.yml/badge.svg)

**Tamper-Resistant Record Audit & Cross-source Evidence Engine**: an audit engine for safety-critical event records, using a SHA-256 hash chain, Ed25519-signed Merkle checkpoints, continuity/recoverability analysis, and cross-source consistency verification. Case study: flight data (simulated).

- Design and requirements: [ARCHITECTURE.md](ARCHITECTURE.md) (full report with diagrams: `docs/TRACE_Feasibility_Report_v5_EN.docx`)
- Shared formats and module contracts: [docs/SHARED_FORMATS.md](docs/SHARED_FORMATS.md)
- Team workflow and setup: [CONTRIBUTING.md](CONTRIBUTING.md)
- Interactive diagrams: `docs/interactive/trace-incident-to-evidence.html`, `docs/interactive/trace-system-architecture.html`

## Quickstart

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
pip install -e .
pytest
```

## Interactive Web UI (Recommended)

Launch the local interactive workbench (EN / TR toggle, scenario simulator, live manual tampering, multi-source altitude/speed chart, file upload, GREEN/YELLOW/RED timeline, and benchmark runner):

```powershell
python -m trace_engine ui
# Opens http://127.0.0.1:8000 in your browser (zero extra dependencies)
```

## CLI Usage

```powershell
# 1. Generate a simulated scenario package (clean, s01..s07, s06-unrecoverable, combined)
python -m trace_engine simulate --scenario combined -o output/combined -n 600

# 2. Audit a package directory (or individual .json/.csv files), export JSON & HTML dashboard
python -m trace_engine audit output/combined -o output/combined/report.json --html-report output/combined/dashboard.html

# 3. Evaluate audit findings against ground-truth labels.json
python -m trace_engine evaluate output/combined

# 4. Run Section 8.2 performance, storage-overhead, detection, false-alarm, and recovery metrics
python -m trace_engine benchmark
```

## Structure

```text
src/trace_engine/
  contracts/     shared immutable data models, finding codes, hash helper
  presentation/  CLI (audit, simulate, evaluate, benchmark) & FR-14 timeline (Member 3)
  application/   6-step AuditOrchestrator & FR-12 rule validation            (Member 3)
  domain/        integrity / continuity / consistency analyzers              (Members 1, 2)
  data/          RecordIngestor (JSON, CSV, Industrial CSV) & ReportExporter (Member 3)
  simulation/    flight generator, hash/Merkle recorder, S-01..S-07 injector (Member 1)
configs/         default audit rules (configs/default_rules.json)
tests/           unit, scenarios (S-01..S-07), benchmarks (NFR-01..NFR-08)
```

## Team

| Member | Branch | Scope |
|---|---|---|
| 1 | `feat/sim-and-integrity` | simulation + integrity verification (FR-04, FR-05) |
| 2 | `feat/continuity-and-consistency` | continuity + consistency (FR-06..FR-11) |
| 3 | `feat/ingestion-and-orchestrator` | ingestor, orchestrator, exporter, CLI & timeline (FR-01..03, FR-12..14) |

## License

Copyright © 2026 Serhat Talha Taşan, Mehmet Akif Çalışkan, Alperen Özbek — **All Rights Reserved**.
This repository is publicly visible strictly for academic grading and portfolio review. Copying, modifying, redistributing, or submitting any part of this project as academic coursework without prior written permission is prohibited. See [LICENSE](LICENSE) for details.
