"""Standalone HTML Forensic Dashboard exporter (ARCHITECTURE.md 4.2, FR-13, FR-14).

Generates a self-contained, zero-dependency HTML report showing:
  - Audit summary metrics (total findings, RED/YELLOW/GREEN counts, loaded sources, SHA-256 digest)
  - Visual per-source status-coded timeline bars (FR-14)
  - Interactive filterable forensic findings table with all 5 NFR-06 evidence columns
"""

from __future__ import annotations

import html
from collections import Counter
from collections.abc import Sequence
from pathlib import Path

from trace_engine.contracts.codes import TimelineStatus
from trace_engine.contracts.models import AuditFinding
from trace_engine.presentation.timeline import TimelineSegment, build_timeline, classify_finding

_STATUS_COLOR = {
    TimelineStatus.GREEN: "#16a34a",
    TimelineStatus.YELLOW: "#d97706",
    TimelineStatus.RED: "#dc2626",
}


def _render_timeline_bars(segments: Sequence[TimelineSegment]) -> str:
    by_source: dict[str, list[TimelineSegment]] = {}
    for seg in segments:
        by_source.setdefault(seg.source_id, []).append(seg)

    if not by_source:
        return '<p class="muted">No audited record ranges.</p>'

    blocks: list[str] = []
    for source_id in sorted(by_source):
        src_segs = by_source[source_id]
        ranged = [s for s in src_segs if s.end_seq > 0]
        total_span = sum(max(1, s.end_seq - s.start_seq + 1) for s in ranged) or 1

        bar_parts: list[str] = []
        chips: list[str] = []
        for seg in src_segs:
            color = _STATUS_COLOR[seg.status]
            seq_label = (
                "file/config"
                if seg.start_seq == 0 and seg.end_seq == 0
                else f"seq {seg.start_seq}–{seg.end_seq}"
            )
            reason = ", ".join(seg.codes)
            tooltip = html.escape(f"{source_id} {seq_label}: {seg.status.value} ({reason})")
            if seg.end_seq > 0:
                span = max(1, seg.end_seq - seg.start_seq + 1)
                pct = max(1.5, (span / total_span) * 100.0)
                bar_parts.append(
                    f'<div class="bar-seg" style="flex:{pct:.4f};background:{color}" '
                    f'title="{tooltip}"></div>'
                )
            chips.append(
                f'<span class="chip chip-{seg.status.value.lower()}">'
                f"{html.escape(seq_label)} · {html.escape(seg.status.value)} "
                f"({html.escape(reason)})</span>"
            )

        bar_html = (
            f'<div class="bar-track">{"".join(bar_parts)}</div>'
            if bar_parts
            else ""
        )
        blocks.append(
            f'<div class="source-block">'
            f'<div class="source-title">{html.escape(source_id)}</div>'
            f"{bar_html}"
            f'<div class="chip-row">{"".join(chips)}</div>'
            f"</div>"
        )
    return "\n".join(blocks)


def _render_findings_rows(findings: Sequence[AuditFinding]) -> str:
    if not findings:
        return '<tr><td colspan="7" class="muted">No findings recorded.</td></tr>'

    rows: list[str] = []
    for f in findings:
        status = classify_finding(f.finding_code).value.lower()
        seq_range = (
            "0" if f.start_seq == 0 and f.end_seq == 0 else f"{f.start_seq}–{f.end_seq}"
        )
        rows.append(
            f'<tr data-status="{status}">'
            f'<td><span class="badge badge-{status}">{html.escape(status.upper())}</span></td>'
            f"<td><code>{html.escape(f.finding_code.value)}</code></td>"
            f"<td>{html.escape(f.source_id)}</td>"
            f"<td>{html.escape(seq_range)}</td>"
            f"<td>{f.event_timestamp:.3f}</td>"
            f"<td><div class='ev'><b>Expected:</b> {html.escape(str(f.expected_value))}"
            f"<br><b>Observed:</b> {html.escape(str(f.observed_value))}</div></td>"
            f"<td>{html.escape(f.message)}</td>"
            f"</tr>"
        )
    return "\n".join(rows)


def render_html_dashboard(
    findings: Sequence[AuditFinding],
    source_counts: dict[str, int] | None = None,
    report_sha256: str = "",
    title: str = "TRACE Forensic Audit Report",
) -> str:
    """Render a standalone HTML forensic dashboard string."""
    counts = Counter(classify_finding(f.finding_code) for f in findings)
    segments = build_timeline(findings)

    if source_counts:
        total_records = sum(source_counts.values())
        src_summary = ", ".join(
            f"{html.escape(sid)}: {source_counts[sid]}" for sid in sorted(source_counts)
        )
        sources_meta = f"{src_summary} (Total: {total_records:,} records)"
    else:
        sources_meta = "N/A"

    digest_meta = (
        f"<code>{html.escape(report_sha256)}</code>" if report_sha256 else "N/A"
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)}</title>
<style>
  :root {{
    --bg: #f8fafc; --card: #ffffff; --border: #e2e8f0; --text: #0f172a; --muted: #64748b;
    --green: #16a34a; --yellow: #d97706; --red: #dc2626;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; padding: 24px; background: var(--bg); color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    line-height: 1.5;
  }}
  .container {{ max-width: 1200px; margin: 0 auto; }}
  h1 {{ margin: 0 0 6px; font-size: 1.6rem; }}
  h2 {{ margin: 24px 0 12px; font-size: 1.15rem; }}
  .meta {{ color: var(--muted); font-size: 0.9rem; margin-bottom: 18px; }}
  .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; }}
  .card {{
    background: var(--card); border: 1px solid var(--border); border-radius: 10px;
    padding: 14px 16px;
  }}
  .card .label {{ font-size: 0.8rem; color: var(--muted); text-transform: uppercase; }}
  .card .value {{ font-size: 1.7rem; font-weight: 700; margin-top: 4px; }}
  .val-red {{ color: var(--red); }}
  .val-yellow {{ color: var(--yellow); }}
  .val-green {{ color: var(--green); }}
  .panel {{
    background: var(--card); border: 1px solid var(--border); border-radius: 10px;
    padding: 16px; margin-top: 16px;
  }}
  .source-block {{ margin-bottom: 14px; }}
  .source-title {{ font-weight: 600; margin-bottom: 6px; }}
  .bar-track {{
    display: flex; height: 14px; border-radius: 7px; overflow: hidden;
    background: #e2e8f0; gap: 1px; margin-bottom: 6px;
  }}
  .bar-seg {{ height: 100%; }}
  .chip-row {{ display: flex; flex-wrap: wrap; gap: 6px; }}
  .chip {{
    font-size: 0.78rem; padding: 2px 8px; border-radius: 999px; border: 1px solid transparent;
  }}
  .chip-green {{ background: #dcfce7; color: #166534; border-color: #bbf7d0; }}
  .chip-yellow {{ background: #fef3c7; color: #92400e; border-color: #fde68a; }}
  .chip-red {{ background: #fee2e2; color: #991b1b; border-color: #fecaca; }}
  .toolbar {{ display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 12px; align-items: center; }}
  .btn {{
    padding: 6px 12px; border: 1px solid var(--border); border-radius: 6px;
    background: #fff; cursor: pointer; font-size: 0.85rem;
  }}
  .btn.active {{ background: #0f172a; color: #fff; border-color: #0f172a; }}
  .search {{
    margin-left: auto; padding: 6px 10px; border: 1px solid var(--border);
    border-radius: 6px; min-width: 220px; font-size: 0.85rem;
  }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.86rem; }}
  th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }}
  th {{ background: #f1f5f9; font-weight: 600; }}
  .badge {{
    display: inline-block; padding: 2px 7px; border-radius: 4px; font-size: 0.75rem; font-weight: 700;
  }}
  .badge-green {{ background: #dcfce7; color: #166534; }}
  .badge-yellow {{ background: #fef3c7; color: #92400e; }}
  .badge-red {{ background: #fee2e2; color: #991b1b; }}
  .ev {{ font-size: 0.82rem; color: #334155; }}
  .muted {{ color: var(--muted); }}
  code {{ font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 0.82rem; }}
</style>
</head>
<body>
<div class="container">
  <h1>{html.escape(title)}</h1>
  <div class="meta">
    <div><b>Sources loaded:</b> {sources_meta}</div>
    <div><b>Deterministic Report SHA-256 (NFR-03):</b> {digest_meta}</div>
  </div>

  <div class="cards">
    <div class="card"><div class="label">Total Findings</div><div class="value">{len(findings)}</div></div>
    <div class="card"><div class="label">Integrity / Continuity (RED)</div><div class="value val-red">{counts[TimelineStatus.RED]}</div></div>
    <div class="card"><div class="label">Cross-Source Deviation (YELLOW)</div><div class="value val-yellow">{counts[TimelineStatus.YELLOW]}</div></div>
    <div class="card"><div class="label">Verified / Consistent (GREEN)</div><div class="value val-green">{counts[TimelineStatus.GREEN]}</div></div>
  </div>

  <div class="panel">
    <h2>Status-Coded Timeline (FR-14)</h2>
    {_render_timeline_bars(segments)}
  </div>

  <div class="panel">
    <h2>Forensic Evidence Findings (FR-13 &amp; NFR-06)</h2>
    <div class="toolbar">
      <button class="btn active" onclick="filterStatus('all', this)">All</button>
      <button class="btn" onclick="filterStatus('red', this)">RED</button>
      <button class="btn" onclick="filterStatus('yellow', this)">YELLOW</button>
      <button class="btn" onclick="filterStatus('green', this)">GREEN</button>
      <input class="search" type="search" placeholder="Search source, code, message..." oninput="applyFilter()">
    </div>
    <table>
      <thead>
        <tr>
          <th>Status</th>
          <th>Finding Code</th>
          <th>Source</th>
          <th>Seq Range</th>
          <th>Timestamp</th>
          <th>Expected vs Observed</th>
          <th>Summary</th>
        </tr>
      </thead>
      <tbody id="findings-body">
        {_render_findings_rows(findings)}
      </tbody>
    </table>
  </div>
</div>
<script>
  let activeStatus = 'all';
  function filterStatus(status, btn) {{
    activeStatus = status;
    document.querySelectorAll('.btn').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    applyFilter();
  }}
  function applyFilter() {{
    const q = document.querySelector('.search').value.toLowerCase();
    document.querySelectorAll('#findings-body tr').forEach(row => {{
      const st = row.getAttribute('data-status') || '';
      const okStatus = activeStatus === 'all' || st === activeStatus;
      const okQuery = !q || row.innerText.toLowerCase().includes(q);
      row.style.display = (okStatus && okQuery) ? '' : 'none';
    }});
  }}
</script>
</body>
</html>
"""


def export_html_dashboard(
    findings: Sequence[AuditFinding],
    path: Path | str,
    source_counts: dict[str, int] | None = None,
    report_sha256: str = "",
    title: str = "TRACE Forensic Audit Report",
) -> None:
    """Write standalone HTML forensic dashboard to ``path``."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    content = render_html_dashboard(
        findings,
        source_counts=source_counts,
        report_sha256=report_sha256,
        title=title,
    )
    target.write_text(content, encoding="utf-8")
