"""Console, JSON and client-ready HTML reports."""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime
from html import escape

from .models import SEVERITIES, Report

COLORS = {"critical": "\033[1;97;41m", "high": "\033[1;31m", "medium": "\033[33m",
          "low": "\033[36m", "info": "\033[2m"}
RESET = "\033[0m"
GRADE_COLOR = {"A": "#1a7f37", "B": "#4c9a2a", "C": "#b08800", "D": "#d1621b", "F": "#cf222e"}
SEV_COLOR = {"critical": "#8b0000", "high": "#cf222e", "medium": "#d1621b", "low": "#0969da", "info": "#6e7781"}


def _use_color(stream) -> bool:
    return hasattr(stream, "isatty") and stream.isatty() and "NO_COLOR" not in os.environ


def render_console(report: Report, stream=None) -> str:
    stream = stream or sys.stdout
    color = _use_color(stream)

    def paint(text: str, sev: str) -> str:
        return f"{COLORS[sev]}{text}{RESET}" if color else text

    lines = [f"\nSecurity audit: {report.final_url or report.target}"]
    if not report.final_url:
        lines += [f"  ! {n}" for n in report.notes]
        return "\n".join(lines) + "\n"
    lines.append(f"Grade {report.grade}  ({report.score}/100)\n")
    for f in report.sorted_findings():
        lines.append(f"  {paint(f'[{f.severity.upper()}]', f.severity)} {f.title}")
        if f.evidence:
            lines.append(f"      evidence: {f.evidence}")
        lines.append(f"      fix: {f.fix}")
    if report.passed:
        lines.append("\nPassed:")
        lines += [f"  ✓ {p}" for p in report.passed]
    for note in report.notes:
        lines.append(f"\nNote: {note}")
    counts = report.counts()
    lines.append("\n" + "  ".join(f"{s}: {counts[s]}" for s in SEVERITIES) +
                 f"   ({report.meta.get('requests', 0)} requests, {report.duration:.1f}s)\n")
    return "\n".join(lines)


def render_json(report: Report) -> str:
    return json.dumps(report.to_dict(), indent=2)


SUMMARY = {
    "A": "Strong security basics. Only minor improvements are suggested.",
    "B": "Good overall, with a few settings worth tightening.",
    "C": "Several common protections are missing. Fixing them is usually quick.",
    "D": "Important protections are missing and should be addressed soon.",
    "F": "Serious problems were found. Some need attention today.",
}

CSS = """
:root{--ink:#1f2328;--muted:#57606a;--line:#d0d7de;--bg:#f6f8fa}
*{box-sizing:border-box}body{font:15px/1.55 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:var(--ink);margin:0;background:#fff}
.wrap{max-width:880px;margin:0 auto;padding:40px 28px}
header{display:flex;gap:28px;align-items:center;border-bottom:1px solid var(--line);padding-bottom:28px}
.grade{width:118px;height:118px;border-radius:50%;display:flex;flex-direction:column;align-items:center;justify-content:center;color:#fff;flex:none}
.grade b{font-size:52px;line-height:1}.grade span{font-size:13px;opacity:.9}
h1{font-size:24px;margin:0 0 4px}h2{font-size:18px;margin:36px 0 12px}.muted{color:var(--muted)}
.counts{display:flex;gap:10px;flex-wrap:wrap;margin:22px 0 0}
.pill{border-radius:999px;padding:3px 12px;font-size:13px;font-weight:600;color:#fff}
.finding{border:1px solid var(--line);border-left:5px solid;border-radius:6px;padding:14px 18px;margin:12px 0;break-inside:avoid}
.finding h3{margin:0 0 6px;font-size:16px}.tag{font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.04em;margin-right:8px}
.finding p{margin:6px 0}.fix{background:var(--bg);border-radius:4px;padding:8px 12px}
code{font:12.5px ui-monospace,SFMono-Regular,Menlo,monospace;word-break:break-all}
ul.passed{columns:2;padding-left:0;list-style:none}ul.passed li{margin:3px 0}
footer{margin-top:40px;border-top:1px solid var(--line);padding-top:16px;font-size:12.5px;color:var(--muted)}
@media print{.wrap{padding:0}a{color:inherit;text-decoration:none}h2{break-after:avoid}}
"""


def render_html(report: Report, prepared_by: str = "", client: str = "") -> str:
    e = escape
    grade = report.grade if report.final_url else "?"
    color = GRADE_COLOR.get(grade, "#6e7781")
    try:
        date = datetime.fromisoformat(report.started).strftime("%d %B %Y")
    except ValueError:
        date = report.started
    counts = report.counts()

    pills = "".join(
        f'<span class="pill" style="background:{SEV_COLOR[s]}">{counts[s]} {s}</span>'
        for s in SEVERITIES if counts[s]
    ) or '<span class="pill" style="background:#1a7f37">no issues found</span>'

    items = []
    for f in report.sorted_findings():
        evidence = f'<p class="muted">Evidence: <code>{e(f.evidence)}</code></p>' if f.evidence else ""
        items.append(
            f'<div class="finding" style="border-left-color:{SEV_COLOR[f.severity]}">'
            f'<h3><span class="tag" style="color:{SEV_COLOR[f.severity]}">{e(f.severity)}</span>{e(f.title)}</h3>'
            f'<p>{e(f.detail)}</p>{evidence}<p class="fix"><b>How to fix:</b> {e(f.fix)}</p></div>'
        )
    findings_html = "\n".join(items) or "<p>No issues were found by these checks.</p>"
    passed = "".join(f"<li>✓ {e(p)}</li>" for p in report.passed)
    notes = "".join(f"<li>{e(n)}</li>" for n in report.notes)
    who = f"<br>Prepared for {e(client)}" if client else ""
    by = f"Prepared by {e(prepared_by)} · " if prepared_by else ""
    summary = SUMMARY.get(grade, "The site could not be scanned.")

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Security report: {e(report.final_url or report.target)}</title><style>{CSS}</style></head>
<body><div class="wrap">
<header>
  <div class="grade" style="background:{color}"><b>{grade}</b><span>{report.score}/100</span></div>
  <div><h1>Website security report</h1>
  <div class="muted"><code>{e(report.final_url or report.target)}</code><br>{e(date)}{who}</div>
  <p>{e(summary)}</p></div>
</header>
<div class="counts">{pills}</div>
<h2>Findings</h2>
{findings_html}
{f'<h2>What is already in good shape</h2><ul class="passed">{passed}</ul>' if passed else ''}
{f'<h2>Notes</h2><ul>{notes}</ul>' if notes else ''}
<h2>About this report</h2>
<p class="muted">This is an outside-in check of what any visitor or automated bot can see: the HTTPS setup,
security headers, cookies, commonly leaked files, WordPress exposure and email anti-spoofing records.
It only reads public pages and never logs in, submits forms or tries attacks, so it cannot find every
problem. Issues inside the site's code, admin accounts or hosting panel need a deeper review.</p>
<footer>{by}Generated with site-audit · {report.meta.get('requests', 0)} requests in {report.duration:.1f}s</footer>
</div></body></html>
"""
