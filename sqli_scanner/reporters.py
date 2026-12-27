"""Turn a ScanResult into console text, JSON or an HTML page."""

import json
from datetime import datetime
from html import escape
from urllib.parse import urlsplit

COLORS = {"CRITICAL": "#b71c1c", "HIGH": "#e65100", "MEDIUM": "#f9a825", "LOW": "#1565c0"}


def _where(f) -> str:
    return f"{f.method} {urlsplit(f.url).path or '/'}"


def to_console(result) -> str:
    c = result.counts()
    lines = [
        "=" * 70,
        " SQL INJECTION SCAN REPORT",
        "=" * 70,
        f" Target     : {result.start_url}",
        f" Techniques : {', '.join(result.techniques)}",
        f" Tested     : {result.parameters_tested} parameter(s) in {len(result.targets)} endpoint(s)",
        f" Requests   : {result.requests}   Time: {result.duration:.1f}s",
        f" Findings   : {len(result.findings)} injection point(s) "
        f"({c['CRITICAL']} critical, {c['HIGH']} high)",
        "-" * 70,
    ]
    for f in result.findings:
        lines += [
            f"[{f.severity}] {f.technique.upper()}-BASED SQL INJECTION",
            f"    Where    : {_where(f)}  parameter '{f.parameter}'",
            f"    Database : {f.dbms}   Confidence: {f.confidence}",
            f"    Payload  : {f.payload}",
            f"    Evidence : {f.evidence}",
            f"    Fix      : {f.recommendation}",
            "",
        ]
    if not result.findings:
        lines.append("No SQL injection found with the selected techniques.")
    for err in result.errors:
        lines.append(f"[!] Could not test -> {err}")
    return "\n".join(lines)


def to_json(result) -> str:
    return json.dumps({
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "target": result.start_url,
        "techniques": result.techniques,
        "parameters_tested": result.parameters_tested,
        "requests": result.requests,
        "duration_seconds": round(result.duration, 2),
        "summary": result.counts(),
        "errors": result.errors,
        "findings": [f.to_dict() for f in result.findings],
    }, indent=2)


def to_html(result) -> str:
    c = result.counts()
    cards = "".join(
        f'<div class="card" style="border-top:4px solid {COLORS[s]}"><b>{n}</b><span>{s}</span></div>'
        for s, n in c.items())
    rows = "".join(
        f"<tr><td><span class='sev' style='background:{COLORS[f.severity]}'>{f.severity}</span></td>"
        f"<td>{escape(f.technique)}</td><td>{escape(_where(f))}</td><td><code>{escape(f.parameter)}</code></td>"
        f"<td>{escape(f.dbms)}</td><td><code>{escape(f.payload)}</code></td>"
        f"<td>{escape(f.evidence)}</td></tr>"
        for f in result.findings)
    errs = "".join(f"<li>{escape(e)}</li>" for e in result.errors)
    return f"""<!doctype html><html><head><meta charset="utf-8"><title>SQL Injection Scan</title>
<style>
body{{font-family:Segoe UI,Arial,sans-serif;background:#12161c;color:#e8eaed;margin:0;padding:24px}}
h1{{margin:0 0 4px}} .meta{{color:#9aa0a6;margin-bottom:20px}}
.cards{{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:20px}}
.card{{background:#1e242c;padding:14px 22px;border-radius:8px;display:flex;flex-direction:column;align-items:center}}
.card b{{font-size:28px}}
table{{width:100%;border-collapse:collapse;background:#1e242c}}
th,td{{padding:10px;text-align:left;border-bottom:1px solid #2d343d;vertical-align:top;font-size:13px}}
th{{background:#262d36}} code{{color:#80cbc4;word-break:break-all}}
.sev{{color:#fff;padding:2px 8px;border-radius:4px;font-size:12px;font-weight:700}}
</style></head><body>
<h1>SQL Injection Scan Report</h1>
<div class="meta">Target: {escape(result.start_url)} &middot; Generated {datetime.now():%Y-%m-%d %H:%M}
&middot; {result.parameters_tested} parameters tested &middot; {result.requests} requests &middot;
Techniques: {escape(', '.join(result.techniques))}</div>
<div class="cards">{cards}</div>
<table><tr><th>Severity</th><th>Technique</th><th>Endpoint</th><th>Parameter</th><th>Database</th><th>Payload</th><th>Evidence</th></tr>
{rows}</table>
<p><b>Fix:</b> use parameterised queries / prepared statements, validate input, least-privilege DB accounts, hide DB errors.</p>
{"<h3>Could not test</h3><ul>" + errs + "</ul>" if errs else ""}
</body></html>"""


FORMATS = {"console": to_console, "json": to_json, "html": to_html}
