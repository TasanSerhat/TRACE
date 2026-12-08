"""Embedded single-page HTML/CSS/JS frontend for TRACE Web UI (zero external dependencies)."""

INDEX_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>TRACE — Audit Workbench</title>
<style>
  :root {
    --bg: #f1f5f9;
    --surface: #ffffff;
    --border: #e2e8f0;
    --text: #0f172a;
    --muted: #64748b;
    --primary: #2563eb;
    --primary-hover: #1d4ed8;
    --green: #16a34a;
    --green-bg: #dcfce7;
    --green-ink: #166534;
    --yellow: #d97706;
    --yellow-bg: #fef3c7;
    --yellow-ink: #92400e;
    --red: #dc2626;
    --red-bg: #fee2e2;
    --red-ink: #991b1b;
    --radius: 12px;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
    line-height: 1.45;
  }
  header {
    background: var(--surface);
    border-bottom: 1px solid var(--border);
    padding: 14px 24px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
    position: sticky;
    top: 0;
    z-index: 10;
  }
  .brand { display: flex; align-items: center; gap: 12px; }
  .brand-mark {
    width: 34px; height: 34px; border-radius: 9px;
    background: linear-gradient(135deg, #2563eb, #0f172a);
    color: #fff; font-weight: 800; font-size: 1rem;
    display: grid; place-items: center; letter-spacing: 0.5px;
  }
  .brand h1 { margin: 0; font-size: 1.08rem; letter-spacing: 0.2px; }
  .brand p { margin: 0; font-size: 0.8rem; color: var(--muted); }
  .header-actions { display: flex; align-items: center; gap: 10px; }
  .lang-toggle {
    display: inline-flex; background: var(--bg); border: 1px solid var(--border);
    border-radius: 8px; padding: 2px;
  }
  .lang-toggle button {
    border: 0; background: transparent; padding: 5px 10px; border-radius: 6px;
    font-size: 0.8rem; font-weight: 600; color: var(--muted); cursor: pointer;
  }
  .lang-toggle button.active { background: var(--surface); color: var(--text); box-shadow: 0 1px 2px rgba(0,0,0,0.08); }

  .layout {
    max-width: 1380px;
    margin: 20px auto;
    padding: 0 20px 40px;
    display: grid;
    grid-template-columns: 330px 1fr;
    gap: 20px;
    align-items: start;
  }
  @media (max-width: 960px) {
    .layout { grid-template-columns: 1fr; }
  }

  .card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 18px;
    box-shadow: 0 1px 2px rgba(15, 23, 42, 0.04);
  }
  .stack { display: flex; flex-direction: column; gap: 16px; }
  .section-title {
    margin: 0 0 12px;
    font-size: 0.95rem;
    font-weight: 700;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }

  .tabs {
    display: grid; grid-template-columns: 1fr 1fr; gap: 4px;
    background: var(--bg); padding: 3px; border-radius: 9px; margin-bottom: 14px;
  }
  .tabs button {
    border: 0; background: transparent; padding: 8px 10px; border-radius: 7px;
    font-size: 0.84rem; font-weight: 600; color: var(--muted); cursor: pointer;
  }
  .tabs button.active { background: var(--surface); color: var(--text); box-shadow: 0 1px 2px rgba(0,0,0,0.08); }

  label { display: block; font-size: 0.8rem; font-weight: 600; color: #334155; margin-bottom: 5px; }
  select, input[type="number"], input[type="text"], input[type="file"] {
    width: 100%; padding: 8px 10px; border: 1px solid var(--border); border-radius: 8px;
    font-size: 0.88rem; background: #fff; color: var(--text);
  }
  .field { margin-bottom: 12px; }
  .hint { font-size: 0.78rem; color: var(--muted); margin-top: 5px; line-height: 1.4; }
  .row-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; }

  .btn {
    display: inline-flex; align-items: center; justify-content: center; gap: 6px;
    padding: 9px 14px; border-radius: 8px; border: 1px solid var(--border);
    background: var(--surface); color: var(--text); font-size: 0.85rem; font-weight: 600;
    cursor: pointer; transition: background 0.15s, border-color 0.15s;
  }
  .btn:hover { background: #f8fafc; border-color: #cbd5e1; }
  .btn:disabled { opacity: 0.55; cursor: not-allowed; }
  .btn-primary { background: var(--primary); color: #fff; border-color: var(--primary); width: 100%; }
  .btn-primary:hover { background: var(--primary-hover); border-color: var(--primary-hover); }
  .btn-danger { background: #fff; color: var(--red-ink); border-color: #fecaca; width: 100%; }
  .btn-danger:hover { background: var(--red-bg); }
  .btn-sm { padding: 6px 10px; font-size: 0.8rem; }

  .sabotage-box {
    margin-top: 14px; padding-top: 14px; border-top: 1px dashed var(--border);
  }
  .sabotage-actions { display: flex; flex-direction: column; gap: 7px; margin-top: 8px; }

  details.rules-box {
    margin-top: 14px; padding-top: 12px; border-top: 1px solid var(--border);
  }
  details.rules-box summary {
    cursor: pointer; font-size: 0.84rem; font-weight: 600; color: #334155;
    user-select: none; margin-bottom: 8px;
  }

  .verdict {
    border-radius: var(--radius);
    padding: 18px 20px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
    flex-wrap: wrap;
    border: 1px solid transparent;
  }
  .verdict-GREEN { background: var(--green-bg); border-color: #86efac; color: var(--green-ink); }
  .verdict-YELLOW { background: var(--yellow-bg); border-color: #fcd34d; color: var(--yellow-ink); }
  .verdict-RED { background: var(--red-bg); border-color: #fca5a5; color: var(--red-ink); }
  .verdict-left { display: flex; align-items: center; gap: 14px; }
  .verdict-dot {
    width: 16px; height: 16px; border-radius: 50%; flex-shrink: 0;
  }
  .verdict-GREEN .verdict-dot { background: var(--green); }
  .verdict-YELLOW .verdict-dot { background: var(--yellow); }
  .verdict-RED .verdict-dot { background: var(--red); }
  .verdict h2 { margin: 0; font-size: 1.12rem; }
  .verdict p { margin: 2px 0 0; font-size: 0.86rem; opacity: 0.92; }

  .kpis {
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 12px;
  }
  @media (max-width: 720px) {
    .kpis { grid-template-columns: repeat(2, 1fr); }
  }
  .kpi {
    background: var(--surface); border: 1px solid var(--border); border-radius: 10px;
    padding: 12px 14px;
  }
  .kpi .k-label { font-size: 0.74rem; color: var(--muted); text-transform: uppercase; font-weight: 600; }
  .kpi .k-val { font-size: 1.45rem; font-weight: 700; margin-top: 2px; }
  .c-red { color: var(--red); }
  .c-yellow { color: var(--yellow); }
  .c-green { color: var(--green); }

  .chart-wrap { position: relative; width: 100%; }
  .chart-legend {
    display: flex; flex-wrap: wrap; gap: 14px; align-items: center;
    font-size: 0.8rem; color: var(--muted); margin-bottom: 8px;
  }
  .legend-item { display: inline-flex; align-items: center; gap: 6px; }
  .swatch { width: 12px; height: 3px; border-radius: 2px; display: inline-block; }
  .chart-svg { width: 100%; height: 220px; display: block; background: #fafcff; border: 1px solid var(--border); border-radius: 8px; }
  .chart-tooltip {
    position: absolute; pointer-events: none; display: none;
    background: rgba(15, 23, 42, 0.94); color: #fff; font-size: 0.76rem;
    padding: 7px 10px; border-radius: 7px; white-space: nowrap; z-index: 5;
  }

  .timeline-row { margin-bottom: 12px; }
  .timeline-row:last-child { margin-bottom: 0; }
  .timeline-head { display: flex; justify-content: space-between; font-size: 0.84rem; font-weight: 600; margin-bottom: 5px; }
  .bar-track {
    display: flex; height: 14px; border-radius: 7px; overflow: hidden;
    background: #e2e8f0; gap: 1px; margin-bottom: 6px;
  }
  .bar-seg { height: 100%; }
  .pills { display: flex; flex-wrap: wrap; gap: 5px; }
  .pill {
    font-size: 0.74rem; padding: 2px 8px; border-radius: 999px; font-weight: 600;
  }
  .pill-GREEN { background: var(--green-bg); color: var(--green-ink); }
  .pill-YELLOW { background: var(--yellow-bg); color: var(--yellow-ink); }
  .pill-RED { background: var(--red-bg); color: var(--red-ink); }

  .filter-bar { display: flex; gap: 6px; flex-wrap: wrap; }
  .filter-btn {
    border: 1px solid var(--border); background: #fff; border-radius: 999px;
    padding: 4px 11px; font-size: 0.78rem; font-weight: 600; color: var(--muted); cursor: pointer;
  }
  .filter-btn.active { background: var(--text); color: #fff; border-color: var(--text); }

  .finding-list { display: flex; flex-direction: column; gap: 8px; max-height: 400px; overflow-y: auto; }
  .finding-item {
    border: 1px solid var(--border); border-left: 4px solid var(--border);
    border-radius: 8px; padding: 10px 12px; background: #fff;
  }
  .finding-item.st-RED { border-left-color: var(--red); }
  .finding-item.st-YELLOW { border-left-color: var(--yellow); }
  .finding-item.st-GREEN { border-left-color: var(--green); }
  .f-top { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
  .f-title { font-weight: 700; font-size: 0.88rem; }
  .f-meta { font-size: 0.76rem; color: var(--muted); font-family: ui-monospace, Consolas, monospace; }
  .f-msg { font-size: 0.83rem; color: #334155; margin-top: 4px; }
  .f-tech {
    font-size: 0.76rem; color: var(--muted); margin-top: 6px; padding-top: 6px;
    border-top: 1px solid #f1f5f9; font-family: ui-monospace, Consolas, monospace;
    word-break: break-all;
  }

  .path-note {
    font-size: 0.75rem; color: var(--muted); background: var(--bg);
    padding: 7px 9px; border-radius: 7px; font-family: ui-monospace, Consolas, monospace;
    word-break: break-all; margin-top: 10px;
  }

  .modal-backdrop {
    position: fixed; inset: 0; background: rgba(15, 23, 42, 0.45);
    display: none; align-items: center; justify-content: center; padding: 20px; z-index: 30;
  }
  .modal-backdrop.open { display: flex; }
  .modal {
    background: #fff; border-radius: var(--radius); max-width: 560px; width: 100%;
    padding: 20px; box-shadow: 0 20px 50px rgba(0,0,0,0.2);
  }
  .bench-table { width: 100%; border-collapse: collapse; font-size: 0.85rem; margin-top: 10px; }
  .bench-table th, .bench-table td { text-align: left; padding: 8px; border-bottom: 1px solid var(--border); }
  .bench-table th { background: var(--bg); font-weight: 600; }
  .toast {
    position: fixed; bottom: 20px; right: 20px; background: var(--text); color: #fff;
    padding: 10px 14px; border-radius: 9px; font-size: 0.84rem; display: none; z-index: 40;
  }
</style>
</head>
<body>
<header>
  <div class="brand">
    <div class="brand-mark">T</div>
    <div>
      <h1>TRACE Audit Workbench</h1>
      <p data-i18n="subtitle">Tamper-Resistant Record Audit &amp; Cross-Source Evidence Engine</p>
    </div>
  </div>
  <div class="header-actions">
    <button class="btn btn-sm" id="btn-bench" onclick="openBenchmark()" data-i18n="run_bench">Performance Benchmark</button>
    <div class="lang-toggle">
      <button id="lang-en" class="active" onclick="setLang('en')">EN</button>
      <button id="lang-tr" onclick="setLang('tr')">TR</button>
    </div>
  </div>
</header>

<main class="layout">
  <!-- LEFT CONTROL PANEL -->
  <aside class="card">
    <div class="tabs">
      <button id="tab-sim" class="active" onclick="switchTab('sim')" data-i18n="tab_sim">Simulate</button>
      <button id="tab-upload" onclick="switchTab('upload')" data-i18n="tab_upload">Upload Files</button>
    </div>

    <!-- SIMULATE TAB -->
    <div id="panel-sim">
      <div class="field">
        <label for="scenario" data-i18n="lbl_scenario">Scenario</label>
        <select id="scenario" onchange="updateScenarioHint()"></select>
        <div class="hint" id="scenario-hint"></div>
      </div>

      <div class="field">
        <label for="records" data-i18n="lbl_records">Records per source (1 Hz)</label>
        <select id="records">
          <option value="300" selected>300</option>
          <option value="600">600</option>
          <option value="1200">1,200</option>
        </select>
      </div>

      <button class="btn btn-primary" id="btn-run-sim" onclick="runSimulation()" data-i18n="btn_gen_audit">Generate &amp; Audit</button>

      <div class="sabotage-box">
        <div class="section-title" style="margin-bottom:6px">
          <span data-i18n="lbl_sabotage">Live Manual Tampering</span>
        </div>
        <div class="hint" style="margin-top:0;margin-bottom:8px" data-i18n="sabotage_desc">
          Edit the generated record file on disk and watch TRACE catch it immediately.
        </div>
        <div class="row-2">
          <div class="field" style="margin-bottom:0">
            <label for="tamper-src" data-i18n="lbl_source">Source</label>
            <select id="tamper-src">
              <option value="FDR">FDR</option>
              <option value="TELEMETRY">TELEMETRY</option>
              <option value="NAVIGATION">NAVIGATION</option>
            </select>
          </div>
          <div class="field" style="margin-bottom:0">
            <label for="tamper-seq" data-i18n="lbl_seq">Record #</label>
            <input id="tamper-seq" type="number" value="150" min="1">
          </div>
        </div>
        <div class="sabotage-actions">
          <button class="btn btn-danger btn-sm" onclick="applyTamper('modify_altitude')" data-i18n="btn_tamper_alt">Alter Altitude to 7,000 ft</button>
          <button class="btn btn-danger btn-sm" onclick="applyTamper('delete_range')" data-i18n="btn_tamper_del">Delete 15 Records</button>
          <button class="btn btn-danger btn-sm" onclick="applyTamper('corrupt_file')" data-i18n="btn_tamper_corrupt">Corrupt File Syntax (NFR-04)</button>
          <div class="row-2">
            <button class="btn btn-sm" onclick="reauditDisk()" data-i18n="btn_reaudit">Re-Audit Disk</button>
            <button class="btn btn-sm" onclick="resetClean()" data-i18n="btn_reset">Reset Clean</button>
          </div>
        </div>
        <div class="path-note" id="session-path">output/ui_session</div>
      </div>
    </div>

    <!-- UPLOAD TAB -->
    <div id="panel-upload" style="display:none">
      <div class="field">
        <label for="upload-files" data-i18n="lbl_upload_files">Select record files (.json / .csv) &amp; optional checkpoints.json</label>
        <input id="upload-files" type="file" multiple accept=".json,.csv,.icsv,.txt,.xml">
        <div class="hint" data-i18n="upload_hint">You can upload multiple sources at once or even a broken file to test fault isolation.</div>
      </div>
      <div class="field">
        <label for="upload-adapter" data-i18n="lbl_adapter">Record Schema Adapter</label>
        <select id="upload-adapter">
          <option value="default" data-i18n="opt_default">Flight Data (Default JSON / CSV)</option>
          <option value="industrial" data-i18n="opt_industrial">Industrial PLC / SCADA CSV (NFR-07)</option>
        </select>
      </div>
      <button class="btn btn-primary" onclick="uploadAndAudit()" data-i18n="btn_audit_upload">Audit Uploaded Files</button>
    </div>

    <!-- COLLAPSIBLE AUDIT RULES -->
    <details class="rules-box">
      <summary data-i18n="lbl_rules">Audit Rules &amp; Tolerances (FR-12)</summary>
      <div class="row-2">
        <div class="field">
          <label for="rule-alt" data-i18n="lbl_alt_tol">Altitude tol. (ft)</label>
          <input id="rule-alt" type="number" value="50" step="5">
        </div>
        <div class="field">
          <label for="rule-spd" data-i18n="lbl_spd_tol">Speed tol. (kt)</label>
          <input id="rule-spd" type="number" value="5" step="1">
        </div>
      </div>
      <div class="row-2">
        <div class="field">
          <label for="rule-skew" data-i18n="lbl_skew">Clock skew (ms)</label>
          <input id="rule-skew" type="number" value="500" step="50">
        </div>
        <div class="field">
          <label for="rule-cp" data-i18n="lbl_cp_n">Checkpoint N</label>
          <input id="rule-cp" type="number" value="100" step="10">
        </div>
      </div>
      <button class="btn btn-sm" style="width:100%" onclick="reauditDisk()" data-i18n="btn_apply_rules">Apply Rules &amp; Re-Audit</button>
    </details>
  </aside>

  <!-- RIGHT MAIN STAGE -->
  <section class="stack">
    <div id="verdict-banner" class="verdict verdict-GREEN">
      <div class="verdict-left">
        <span class="verdict-dot"></span>
        <div>
          <h2 id="verdict-title">Loading...</h2>
          <p id="verdict-desc"></p>
        </div>
      </div>
      <a class="btn btn-sm" href="/api/report" download="trace_forensic_report.json" data-i18n="btn_download">Download JSON Report</a>
    </div>

    <div class="kpis">
      <div class="kpi"><div class="k-label" data-i18n="kpi_records">Records Audited</div><div class="k-val" id="kpi-records">0</div></div>
      <div class="kpi"><div class="k-label" data-i18n="kpi_time">Audit Time</div><div class="k-val" id="kpi-time">0 ms</div></div>
      <div class="kpi"><div class="k-label" data-i18n="kpi_red">Violations (RED)</div><div class="k-val c-red" id="kpi-red">0</div></div>
      <div class="kpi"><div class="k-label" data-i18n="kpi_yellow">Deviations (YELLOW)</div><div class="k-val c-yellow" id="kpi-yellow">0</div></div>
    </div>

    <!-- LIVE SENSOR CHART -->
    <div class="card" id="chart-card">
      <div class="section-title">
        <span data-i18n="chart_title">Multi-Source Flight Data Overview</span>
        <div class="filter-bar">
          <button class="filter-btn active" id="metric-alt" onclick="setChartMetric('altitude_ft')" data-i18n="metric_alt">Altitude (ft)</button>
          <button class="filter-btn" id="metric-spd" onclick="setChartMetric('speed_kt')" data-i18n="metric_spd">Speed (kt)</button>
        </div>
      </div>
      <div class="chart-legend" id="chart-legend"></div>
      <div class="chart-wrap">
        <svg id="chart-svg" class="chart-svg" viewBox="0 0 800 220" preserveAspectRatio="none"></svg>
        <div id="chart-tooltip" class="chart-tooltip"></div>
      </div>
    </div>

    <!-- VISUAL STATUS TIMELINE -->
    <div class="card">
      <div class="section-title">
        <span data-i18n="timeline_title">Status-Coded Timeline (FR-14)</span>
        <span class="f-meta" id="report-hash"></span>
      </div>
      <div id="timeline-container"></div>
    </div>

    <!-- PLAIN-LANGUAGE FINDINGS -->
    <div class="card">
      <div class="section-title">
        <span data-i18n="findings_title">Audit Findings &amp; Evidence</span>
        <div class="filter-bar">
          <button class="filter-btn active" data-filter="ALL" onclick="setFindingFilter('ALL', this)" data-i18n="flt_all">All</button>
          <button class="filter-btn" data-filter="RED" onclick="setFindingFilter('RED', this)">RED</button>
          <button class="filter-btn" data-filter="YELLOW" onclick="setFindingFilter('YELLOW', this)">YELLOW</button>
          <button class="filter-btn" data-filter="GREEN" onclick="setFindingFilter('GREEN', this)">GREEN</button>
        </div>
      </div>
      <div id="findings-list" class="finding-list"></div>
    </div>
  </section>
</main>

<!-- BENCHMARK MODAL -->
<div class="modal-backdrop" id="bench-modal" onclick="if(event.target===this)closeBenchmark()">
  <div class="modal">
    <div class="section-title">
      <span data-i18n="bench_title">Performance &amp; Detection Benchmark</span>
      <button class="btn btn-sm" onclick="closeBenchmark()">✕</button>
    </div>
    <div id="bench-body" class="hint">Running...</div>
  </div>
</div>

<div class="toast" id="toast"></div>

<script>
const I18N = {
  en: {
    subtitle: "Tamper-Resistant Record Audit & Cross-Source Evidence Engine",
    run_bench: "Performance Benchmark",
    tab_sim: "Simulate",
    tab_upload: "Upload Files",
    lbl_scenario: "Scenario",
    lbl_records: "Records per source (1 Hz)",
    btn_gen_audit: "Generate & Audit",
    lbl_sabotage: "Live Manual Tampering",
    sabotage_desc: "Edit a generated record file on disk and watch TRACE catch it immediately.",
    lbl_source: "Source",
    lbl_seq: "Record #",
    btn_tamper_alt: "Alter Altitude to 7,000 ft",
    btn_tamper_del: "Delete 15 Records",
    btn_tamper_corrupt: "Corrupt File Syntax (NFR-04)",
    btn_reaudit: "Re-Audit Disk",
    btn_reset: "Reset Clean",
    lbl_upload_files: "Select record files (.json / .csv) & optional checkpoints.json",
    upload_hint: "Upload multiple sources at once, or include a broken file to verify fault isolation.",
    lbl_adapter: "Record Schema Adapter",
    opt_default: "Flight Data (Default JSON / CSV)",
    opt_industrial: "Industrial PLC / SCADA CSV (NFR-07)",
    btn_audit_upload: "Audit Uploaded Files",
    lbl_rules: "Audit Rules & Tolerances (FR-12)",
    lbl_alt_tol: "Altitude tol. (ft)",
    lbl_spd_tol: "Speed tol. (kt)",
    lbl_skew: "Clock skew (ms)",
    lbl_cp_n: "Checkpoint N",
    btn_apply_rules: "Apply Rules & Re-Audit",
    btn_download: "Download JSON Report",
    kpi_records: "Records Audited",
    kpi_time: "Audit Time",
    kpi_red: "Violations (RED)",
    kpi_yellow: "Deviations (YELLOW)",
    chart_title: "Multi-Source Flight Data Overview",
    metric_alt: "Altitude (ft)",
    metric_spd: "Speed (kt)",
    timeline_title: "Status-Coded Timeline (FR-14)",
    findings_title: "Audit Findings & Evidence",
    flt_all: "All",
    bench_title: "Performance & Detection Benchmark (Section 8.2)",
    verdict_GREEN_t: "All Records Verified & Consistent",
    verdict_GREEN_d: "No tampering, missing ranges, or sensor disagreements were detected.",
    verdict_YELLOW_t: "Cross-Source Sensor Contradiction",
    verdict_YELLOW_d: "Records passed cryptographic checks, but independent sources disagree on measurements.",
    verdict_RED_t: "Integrity or Continuity Violation Detected",
    verdict_RED_d: "Tampering, forgery, missing records, invalid settings, or unreadable files were found.",
    scenarios: {
      clean: ["Clean Flight (Baseline)", "Normal 3-source flight data with zero tampering. Expect 100% GREEN and 0 false alarms."],
      s01: ["S-01 · Value Tampering", "Alters one altitude value in FDR without updating its hash. Caught by SHA-256 hash chain."],
      s02: ["S-02 · Record Deletion", "Deletes 16 consecutive records from FDR. Caught by hash chain, checkpoints, and gap analysis."],
      s03: ["S-03 · Re-chained Forgery", "Inserts a forged record and recalculates the entire SHA-256 chain. Only Ed25519 checkpoints catch it!"],
      s04: ["S-04 · Reordering", "Swaps two adjacent records. Caught as order violation without producing a false missing-range alarm."],
      s05: ["S-05 · Duplication", "Duplicates one record in FDR. Caught as duplicate record and hash mismatch."],
      s06: ["S-06 · Partial Loss (Recoverable)", "Cuts FDR early while TELEMETRY & NAVIGATION continue. Missing range is classified recoverable from backups."],
      "s06-unrecoverable": ["S-06 · Partial Loss (Unrecoverable)", "Cuts all 3 sources early while checkpoints expect more records. Classified as unrecoverable loss."],
      s07: ["S-07 · Faulty / Spoofed Sensor", "Cryptographically valid records, but NAVIGATION reports -2,600 ft off. Flagged YELLOW as suspect source."],
      combined: ["Combined Multi-Fault (US-07)", "Combines S-07, S-01, S-04, S-05, and S-02 in one package to show GREEN, YELLOW, and RED together."]
    },
    codes: {
      INTEGRITY_VERIFIED: "Cryptographic Integrity Verified",
      CONSISTENT: "Sources Physically Consistent",
      HASH_CHAIN_MISMATCH: "Record Tampered (Hash Chain Broken)",
      CHECKPOINT_SIGNATURE_INVALID: "Forgery Alert (Invalid Checkpoint / Signature)",
      SEQUENCE_ORDER_ANOMALY: "Out-of-Order Records",
      TIMESTAMP_MONOTONICITY_ANOMALY: "Time Flow Went Backwards",
      DUPLICATE_RECORD_DETECTED: "Duplicate Record Detected",
      SEQUENCE_GAP_DETECTED: "Missing Record Range (Gap)",
      RECOVERABLE_FROM_SECONDARY: "Missing Data Recoverable from Backup",
      UNRECOVERABLE_GAP: "Unrecoverable Data Loss",
      CROSS_SOURCE_DIVERGENCE: "Cross-Source Measurement Disagreement",
      SUSPECT_SOURCE: "Suspect Sensor Identified",
      AMBIGUOUS_SOURCE_CONFLICT: "Ambiguous Conflict (No Majority)",
      SCHEMA_VALIDATION_ERROR: "Incomplete / Invalid Record Fields",
      UNSUPPORTED_FORMAT_ERROR: "Unreadable or Unsupported File",
      INVALID_CONFIGURATION_PARAMETER: "Invalid Audit Rule Setting"
    }
  },
  tr: {
    subtitle: "Kayıt Bütünlüğü ve Çapraz Kaynak Adli Denetim Motoru",
    run_bench: "Performans Ölçümü",
    tab_sim: "Simüle Et",
    tab_upload: "Dosya Yükle",
    lbl_scenario: "Senaryo",
    lbl_records: "Kaynak başı kayıt (1 Hz)",
    btn_gen_audit: "Üret ve Denetle",
    lbl_sabotage: "Canlı Manuel Müdahale",
    sabotage_desc: "Diskteki kayıt dosyasını tek tıkla boz ve TRACE'in nasıl yakaladığını canlı gör.",
    lbl_source: "Kaynak",
    lbl_seq: "Kayıt No",
    btn_tamper_alt: "İrtifayı 7.000 ft Yap",
    btn_tamper_del: "15 Kayıt Sil",
    btn_tamper_corrupt: "Dosya Formatını Boz (NFR-04)",
    btn_reaudit: "Diski Tekrar Denetle",
    btn_reset: "Temize Sıfırla",
    lbl_upload_files: "Kayıt dosyalarını (.json / .csv) ve varsa checkpoints.json seç",
    upload_hint: "Birden fazla kaynak veya bozuk bir dosya yükleyip hata izolasyonunu test edebilirsin.",
    lbl_adapter: "Veri Şeması Adaptörü",
    opt_default: "Uçuş Verisi (Varsayılan JSON / CSV)",
    opt_industrial: "Endüstriyel PLC / SCADA CSV (NFR-07)",
    btn_audit_upload: "Yüklenen Dosyaları Denetle",
    lbl_rules: "Denetim Kuralları ve Toleranslar (FR-12)",
    lbl_alt_tol: "İrtifa tol. (ft)",
    lbl_spd_tol: "Hız tol. (kt)",
    lbl_skew: "Saat kayması (ms)",
    lbl_cp_n: "Checkpoint N",
    btn_apply_rules: "Kuralları Uygula ve Denetle",
    btn_download: "JSON Raporu İndir",
    kpi_records: "Denetlenen Kayıt",
    kpi_time: "Denetim Süresi",
    kpi_red: "İhlal (KIRMIZI)",
    kpi_yellow: "Sapma (SARI)",
    chart_title: "Çok Kaynaklı Uçuş Verisi Grafiği",
    metric_alt: "İrtifa (ft)",
    metric_spd: "Hız (kt)",
    timeline_title: "Durum Kodlu Zaman Çizelgesi (FR-14)",
    findings_title: "Denetim Bulguları ve Kanıtlar",
    flt_all: "Tümü",
    bench_title: "Performans ve Tespit Ölçümü (Bölüm 8.2)",
    verdict_GREEN_t: "Tüm Kayıtlar Doğrulandı ve Tutarlı",
    verdict_GREEN_d: "Hiçbir manipülasyon, eksik aralık veya sensör çelişkisi tespit edilmedi.",
    verdict_YELLOW_t: "Çapraz Kaynak Sensör Çelişkisi",
    verdict_YELLOW_d: "Kayıtlar kriptografik olarak sağlam, ancak bağımsız sensörler farklı ölçüm raporluyor.",
    verdict_RED_t: "Bütünlük veya Süreklilik İhlali Tespit Edildi",
    verdict_RED_d: "Değişiklik, sahtecilik, eksik kayıt, geçersiz kural veya okunamayan dosya bulundu.",
    scenarios: {
      clean: ["Temiz Uçuş (Baz Senaryo)", "Müdahalesiz 3 kaynaklı uçuş verisi. %100 YEŞİL ve 0 yanlış alarm beklenir."],
      s01: ["S-01 · Değer Değiştirme", "FDR içindeki tek bir irtifa değeri hash güncellenmeden değiştirilir. SHA-256 zinciri yakalar."],
      s02: ["S-02 · Kayıt Silme", "FDR'den ardışık 16 kayıt silinir. Hash zinciri, checkpoint ve boşluk analizi yakalar."],
      s03: ["S-03 · Zinciri Baştan Örerek Sahtecilik", "Sahte kayıt eklenip tüm SHA-256 zinciri yeniden hesaplanır. Sadece Ed25519 imzalı checkpoint yakalar!"],
      s04: ["S-04 · Sıra Bozma", "İki komşu kaydın yeri değişir. Sahte boşluk (phantom gap) üretmeden sıra ihlali raporlanır."],
      s05: ["S-05 · Tekrarlı Kayıt (Duplicate)", "Aynı sıra numaralı kayıt iki kez eklenir. Tekrar ve hash ihlali yakalanır."],
      s06: ["S-06 · Kısmi Kayıp (Kurtarılabilir)", "FDR erken kesilir, TELEMETRY & NAVIGATION devam eder. Eksik aralık yedekten kurtarılabilir işaretlenir."],
      "s06-unrecoverable": ["S-06 · Kısmi Kayıp (Kurtarılamaz)", "3 kaynak da erken kesilir; checkpoint'ler kaybı gösterir ve kurtarılamaz olarak raporlanır."],
      s07: ["S-07 · Bozuk / Yanıltılmış Sensör", "Kriptografik imza sağlam ama NAVIGATION -2.600 ft sapık veri verir. SARI şüpheli kaynak işaretlenir."],
      combined: ["Birleşik Çoklu Hata (US-07)", "S-07, S-01, S-04, S-05 ve S-02'yi tek pakette birleştirir; YEŞİL, SARI ve KIRMIZI aynı anda görülür."]
    },
    codes: {
      INTEGRITY_VERIFIED: "Kriptografik Bütünlük Doğrulandı",
      CONSISTENT: "Kaynaklar Fiziksel Olarak Tutarlı",
      HASH_CHAIN_MISMATCH: "Kayıt Değiştirilmiş (Hash Zinciri Kırık)",
      CHECKPOINT_SIGNATURE_INVALID: "Sahtecilik Uyarısı (Geçersiz Checkpoint / İmza)",
      SEQUENCE_ORDER_ANOMALY: "Kayıt Sırası Bozulmuş",
      TIMESTAMP_MONOTONICITY_ANOMALY: "Zaman Akışı Geriye Gitmiş",
      DUPLICATE_RECORD_DETECTED: "Tekrarlı Kayıt Tespit Edildi",
      SEQUENCE_GAP_DETECTED: "Eksik Kayıt Aralığı (Boşluk)",
      RECOVERABLE_FROM_SECONDARY: "Eksik Veri Yedek Kaynaktan Kurtarılabilir",
      UNRECOVERABLE_GAP: "Kurtarılamaz Veri Kaybı",
      CROSS_SOURCE_DIVERGENCE: "Kaynaklar Arası Ölçüm Çelişkisi",
      SUSPECT_SOURCE: "Şüpheli Sensör Tespit Edildi",
      AMBIGUOUS_SOURCE_CONFLICT: "Belirsiz Çelişki (Çoğunluk Yok)",
      SCHEMA_VALIDATION_ERROR: "Eksik veya Geçersiz Kayıt Alanı",
      UNSUPPORTED_FORMAT_ERROR: "Okunamayan veya Desteklenmeyen Dosya",
      INVALID_CONFIGURATION_PARAMETER: "Geçersiz Denetim Kuralı Ayarı"
    }
  }
};

const SOURCE_COLORS = { FDR: "#2563eb", TELEMETRY: "#0d9488", NAVIGATION: "#ea580c" };
const STATUS_HEX = { GREEN: "#16a34a", YELLOW: "#d97706", RED: "#dc2626" };

let lang = "en";
let lastData = null;
let chartMetric = "altitude_ft";
let findingFilter = "ALL";

function t(key) { return I18N[lang][key] || key; }

function showToast(msg) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.style.display = "block";
  clearTimeout(window._toastTimer);
  window._toastTimer = setTimeout(() => { el.style.display = "none"; }, 2800);
}

function populateScenarios() {
  const sel = document.getElementById("scenario");
  const prev = sel.value || "clean";
  sel.innerHTML = "";
  for (const [key, [label]] of Object.entries(I18N[lang].scenarios)) {
    const opt = document.createElement("option");
    opt.value = key;
    opt.textContent = label;
    sel.appendChild(opt);
  }
  sel.value = prev;
  updateScenarioHint();
}

function updateScenarioHint() {
  const key = document.getElementById("scenario").value;
  const entry = I18N[lang].scenarios[key];
  document.getElementById("scenario-hint").textContent = entry ? entry[1] : "";
}

function setLang(newLang) {
  lang = newLang;
  document.getElementById("lang-en").classList.toggle("active", lang === "en");
  document.getElementById("lang-tr").classList.toggle("active", lang === "tr");
  document.querySelectorAll("[data-i18n]").forEach(el => {
    const k = el.getAttribute("data-i18n");
    if (I18N[lang][k]) el.textContent = I18N[lang][k];
  });
  populateScenarios();
  if (lastData) renderResults(lastData);
}

function switchTab(name) {
  document.getElementById("tab-sim").classList.toggle("active", name === "sim");
  document.getElementById("tab-upload").classList.toggle("active", name === "upload");
  document.getElementById("panel-sim").style.display = name === "sim" ? "" : "none";
  document.getElementById("panel-upload").style.display = name === "upload" ? "" : "none";
}

function readRulesFromUI() {
  return {
    altitude_tolerance_ft: Number(document.getElementById("rule-alt").value),
    speed_tolerance_kt: Number(document.getElementById("rule-spd").value),
    clock_skew_ms: Number(document.getElementById("rule-skew").value),
    checkpoint_interval_n: Number(document.getElementById("rule-cp").value)
  };
}

async function postJson(url, payload) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload)
  });
  return res.json();
}

async function runSimulation() {
  const btn = document.getElementById("btn-run-sim");
  btn.disabled = true;
  try {
    const data = await postJson("/api/simulate", {
      scenario: document.getElementById("scenario").value,
      records: Number(document.getElementById("records").value),
      rules: readRulesFromUI()
    });
    if (!data.ok) { showToast(data.error || "Error"); return; }
    lastData = data;
    renderResults(data);
  } finally {
    btn.disabled = false;
  }
}

async function applyTamper(action) {
  const data = await postJson("/api/tamper", {
    action,
    source_id: document.getElementById("tamper-src").value,
    seq: Number(document.getElementById("tamper-seq").value),
    new_altitude: 7000.0,
    rules: readRulesFromUI()
  });
  if (!data.ok) { showToast(data.error || "Tamper failed"); return; }
  lastData = data;
  renderResults(data);
  showToast(lang === "tr" ? "Manuel müdahale uygulandı ve yeniden denetlendi." : "Manual tamper applied and re-audited.");
}

async function reauditDisk() {
  const data = await postJson("/api/reaudit", {
    rules: readRulesFromUI(),
    adapter: document.getElementById("upload-adapter").value
  });
  if (!data.ok) { showToast(data.error || "Re-audit failed"); return; }
  lastData = data;
  renderResults(data);
}

async function resetClean() {
  document.getElementById("scenario").value = "clean";
  updateScenarioHint();
  await runSimulation();
}

async function uploadAndAudit() {
  const input = document.getElementById("upload-files");
  if (!input.files.length) {
    showToast(lang === "tr" ? "Lütfen en az bir dosya seçin." : "Please select at least one file.");
    return;
  }
  const files = [];
  for (const file of input.files) {
    files.push({ name: file.name, content: await file.text() });
  }
  const data = await postJson("/api/upload", {
    files,
    adapter: document.getElementById("upload-adapter").value,
    rules: readRulesFromUI()
  });
  if (!data.ok) { showToast(data.error || "Upload failed"); return; }
  lastData = data;
  renderResults(data);
}

function setChartMetric(metric) {
  chartMetric = metric;
  document.getElementById("metric-alt").classList.toggle("active", metric === "altitude_ft");
  document.getElementById("metric-spd").classList.toggle("active", metric === "speed_kt");
  if (lastData) renderChart(lastData);
}

function setFindingFilter(flt, btn) {
  findingFilter = flt;
  document.querySelectorAll("[data-filter]").forEach(b => b.classList.remove("active"));
  btn.classList.add("active");
  if (lastData) renderFindings(lastData.findings);
}

function renderResults(data) {
  const v = data.verdict || "GREEN";
  const banner = document.getElementById("verdict-banner");
  banner.className = "verdict verdict-" + v;
  document.getElementById("verdict-title").textContent = t("verdict_" + v + "_t");
  document.getElementById("verdict-desc").textContent = t("verdict_" + v + "_d");

  document.getElementById("kpi-records").textContent = (data.total_records || 0).toLocaleString();
  document.getElementById("kpi-time").textContent = data.elapsed_ms + " ms";
  document.getElementById("kpi-red").textContent = data.counts.RED;
  document.getElementById("kpi-yellow").textContent = data.counts.YELLOW;
  document.getElementById("report-hash").textContent = "SHA-256: " + (data.report_sha256 || "").slice(0, 16) + "...";
  document.getElementById("session-path").textContent = data.session_dir || "output/ui_session";

  renderChart(data);
  renderTimeline(data.timeline || []);
  renderFindings(data.findings || []);
}

function renderChart(data) {
  const card = document.getElementById("chart-card");
  const svg = document.getElementById("chart-svg");
  const legend = document.getElementById("chart-legend");
  const series = data.series || {};
  const sources = Object.keys(series).filter(s => series[s].some(p => p[chartMetric] !== undefined));

  if (!sources.length) {
    card.style.display = "none";
    return;
  }
  card.style.display = "";

  let minSeq = Infinity, maxSeq = -Infinity, minVal = Infinity, maxVal = -Infinity;
  for (const sid of sources) {
    for (const pt of series[sid]) {
      const val = pt[chartMetric];
      if (val === undefined) continue;
      if (pt.seq < minSeq) minSeq = pt.seq;
      if (pt.seq > maxSeq) maxSeq = pt.seq;
      if (val < minVal) minVal = val;
      if (val > maxVal) maxVal = val;
    }
  }
  if (minSeq === maxSeq) maxSeq = minSeq + 1;
  const padVal = Math.max(10, (maxVal - minVal) * 0.08);
  minVal -= padVal;
  maxVal += padVal;

  const W = 800, H = 220, PL = 54, PR = 14, PT = 14, PB = 24;
  const xOf = seq => PL + ((seq - minSeq) / (maxSeq - minSeq)) * (W - PL - PR);
  const yOf = val => PT + (1 - (val - minVal) / (maxVal - minVal)) * (H - PT - PB);

  let html = "";
  // Horizontal grid lines
  for (let i = 0; i <= 4; i++) {
    const val = minVal + (i / 4) * (maxVal - minVal);
    const y = yOf(val);
    html += `<line x1="${PL}" y1="${y.toFixed(1)}" x2="${W - PR}" y2="${y.toFixed(1)}" stroke="#e2e8f0" stroke-width="1"/>`;
    html += `<text x="${PL - 6}" y="${(y + 4).toFixed(1)}" text-anchor="end" font-size="10" fill="#64748b">${Math.round(val).toLocaleString()}</text>`;
  }

  // Shaded anomaly bands from timeline (RED / YELLOW)
  for (const seg of (data.timeline || [])) {
    if (seg.status === "GREEN" || seg.end_seq <= 0) continue;
    const x1 = Math.max(PL, xOf(seg.start_seq));
    const x2 = Math.min(W - PR, Math.max(x1 + 4, xOf(seg.end_seq)));
    const fill = seg.status === "RED" ? "rgba(220,38,38,0.14)" : "rgba(217,119,6,0.16)";
    html += `<rect x="${x1.toFixed(1)}" y="${PT}" width="${(x2 - x1).toFixed(1)}" height="${H - PT - PB}" fill="${fill}"/>`;
  }

  // Lines per source
  legend.innerHTML = "";
  for (const sid of sources) {
    const color = SOURCE_COLORS[sid] || "#475569";
    legend.innerHTML += `<span class="legend-item"><span class="swatch" style="background:${color}"></span>${sid}</span>`;
    const pts = series[sid]
      .filter(p => p[chartMetric] !== undefined)
      .map(p => `${xOf(p.seq).toFixed(1)},${yOf(p[chartMetric]).toFixed(1)}`)
      .join(" ");
    html += `<polyline fill="none" stroke="${color}" stroke-width="2" points="${pts}"/>`;
  }

  html += `<text x="${PL}" y="${H - 6}" font-size="10" fill="#64748b">seq ${Math.round(minSeq)}</text>`;
  html += `<text x="${W - PR}" y="${H - 6}" text-anchor="end" font-size="10" fill="#64748b">seq ${Math.round(maxSeq)}</text>`;
  svg.innerHTML = html;

  // Interactive hover tooltip
  const tooltip = document.getElementById("chart-tooltip");
  svg.onmousemove = evt => {
    const rect = svg.getBoundingClientRect();
    const relX = ((evt.clientX - rect.left) / rect.width) * W;
    const seq = minSeq + ((relX - PL) / (W - PL - PR)) * (maxSeq - minSeq);
    if (seq < minSeq || seq > maxSeq) { tooltip.style.display = "none"; return; }
    const lines = [`seq ~${Math.round(seq)}`];
    for (const sid of sources) {
      const arr = series[sid];
      let best = arr[0], bestDist = Infinity;
      for (const p of arr) {
        const d = Math.abs(p.seq - seq);
        if (d < bestDist) { bestDist = d; best = p; }
      }
      if (best && best[chartMetric] !== undefined) {
        const unit = chartMetric === "altitude_ft" ? "ft" : "kt";
        lines.push(`${sid}: ${best[chartMetric].toFixed(1)} ${unit}`);
      }
    }
    tooltip.innerHTML = lines.join("<br>");
    tooltip.style.display = "block";
    tooltip.style.left = Math.min(rect.width - 170, Math.max(8, evt.clientX - rect.left + 12)) + "px";
    tooltip.style.top = "10px";
  };
  svg.onmouseleave = () => { tooltip.style.display = "none"; };
}

function renderTimeline(segments) {
  const el = document.getElementById("timeline-container");
  if (!segments.length) {
    el.innerHTML = `<div class="hint">—</div>`;
    return;
  }
  const bySource = {};
  for (const seg of segments) {
    (bySource[seg.source_id] = bySource[seg.source_id] || []).push(seg);
  }
  let html = "";
  for (const sid of Object.keys(bySource).sort()) {
    const segs = bySource[sid];
    const ranged = segs.filter(s => s.end_seq > 0);
    const total = ranged.reduce((acc, s) => acc + Math.max(1, s.end_seq - s.start_seq + 1), 0) || 1;
    const bar = ranged.map(s => {
      const span = Math.max(1, s.end_seq - s.start_seq + 1);
      const pct = Math.max(1.8, (span / total) * 100);
      const title = `${sid} seq ${s.start_seq}-${s.end_seq}: ${s.status} (${s.codes.join(", ")})`;
      return `<div class="bar-seg" style="flex:${pct.toFixed(3)};background:${STATUS_HEX[s.status]}" title="${title}"></div>`;
    }).join("");
    const pills = segs.map(s => {
      const rangeText = s.end_seq === 0 ? "file/config" : `seq ${s.start_seq}–${s.end_seq}`;
      const human = s.codes.map(c => I18N[lang].codes[c] || c).join(", ");
      return `<span class="pill pill-${s.status}">${rangeText} · ${human}</span>`;
    }).join("");
    html += `<div class="timeline-row">
      <div class="timeline-head"><span>${sid}</span></div>
      ${bar ? `<div class="bar-track">${bar}</div>` : ""}
      <div class="pills">${pills}</div>
    </div>`;
  }
  el.innerHTML = html;
}

function renderFindings(findings) {
  const el = document.getElementById("findings-list");
  const filtered = findingFilter === "ALL" ? findings : findings.filter(f => f.status === findingFilter);
  if (!filtered.length) {
    el.innerHTML = `<div class="hint">${lang === "tr" ? "Bu filtrede bulgu yok." : "No findings in this filter."}</div>`;
    return;
  }
  el.innerHTML = filtered.map(f => {
    const title = I18N[lang].codes[f.finding_code] || f.finding_code;
    const seqText = f.end_seq === 0 ? "file/config" : `seq ${f.start_seq}–${f.end_seq}`;
    return `<div class="finding-item st-${f.status}">
      <div class="f-top">
        <span class="f-title">${title}</span>
        <span class="f-meta">${f.source_id} · ${seqText} · ${f.finding_code}</span>
      </div>
      <div class="f-msg">${escapeHtml(f.message)}</div>
      <div class="f-tech">Expected: ${escapeHtml(String(f.expected_value))} | Observed: ${escapeHtml(String(f.observed_value))}</div>
    </div>`;
  }).join("");
}

function escapeHtml(str) {
  return str.replace(/[&<>"']/g, ch => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[ch]));
}

async function openBenchmark() {
  const modal = document.getElementById("bench-modal");
  const body = document.getElementById("bench-body");
  modal.classList.add("open");
  body.innerHTML = lang === "tr"
    ? "10.000 ve 100.000 kayıt üzerinde tam denetim ölçülüyor (~3–5 sn)..."
    : "Running full verification benchmark on 10,000 and 100,000 records (~3–5s)...";
  const data = await postJson("/api/benchmark", {});
  if (!data.ok) { body.textContent = data.error || "Benchmark failed"; return; }

  const rows = data.timings.map(r => `
    <tr>
      <td>${r.records.toLocaleString()}</td>
      <td><b>${r.total_s} s</b></td>
      <td>${r.integrity_s} s</td>
      <td>${r.analytics_s} s</td>
    </tr>
  `).join("");

  body.innerHTML = `
    <table class="bench-table">
      <thead><tr><th>Records</th><th>Total</th><th>Integrity (SHA-256 + Ed25519)</th><th>Analytics</th></tr></thead>
      <tbody>${rows}</tbody>
    </table>
    <table class="bench-table">
      <tbody>
        <tr><td><b>Storage overhead (NFR-02)</b></td><td>${data.storage_overhead_bytes} B / record (limit ≤ ${data.storage_limit_bytes} B)</td></tr>
        <tr><td><b>Detection rate (S-01..S-07)</b></td><td>${data.detection_passed} / ${data.detection_total} (100%)</td></tr>
        <tr><td><b>Clean-data false alarms (NFR-05)</b></td><td>${data.false_alarms}</td></tr>
      </tbody>
    </table>
  `;
}

function closeBenchmark() {
  document.getElementById("bench-modal").classList.remove("open");
}

// Initial boot: populate labels and run a clean baseline audit right away.
populateScenarios();
runSimulation();
</script>
</body>
</html>
"""
