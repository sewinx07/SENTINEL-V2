"""Self-contained HTML report renderer with the SENTINEL brand palette."""

from __future__ import annotations

import html
import json
from typing import Any

CSS = """
:root{--bg:#0B0F14;--panel:#141A21;--panel2:#10161D;--border:#252D37;--green:#16C784;
--red:#FF5D5D;--amber:#F0B65B;--blue:#55A6FF;--text:#F1F5F9;--muted:#8B949E}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);
font:14px/1.55 "Segoe UI",system-ui,sans-serif}
.wrap{max-width:1180px;margin:0 auto;padding:36px 28px 80px}
header{display:flex;align-items:center;gap:16px;border-bottom:1px solid var(--border);
padding-bottom:22px;margin-bottom:28px}
.shield{width:48px;height:48px;border:2px solid var(--green);border-radius:12px;
display:grid;place-items:center;color:var(--green);font-weight:700;font-size:22px;
background:#0d1a16}
h1{font-size:24px;margin:0}h2{font-size:17px;margin:32px 0 12px;color:var(--text)}
h3{font-size:14px;margin:18px 0 8px;color:var(--muted);text-transform:uppercase;
letter-spacing:.08em}
.sub{color:var(--muted);font-size:12px}
.badge{display:inline-block;padding:2px 9px;border-radius:99px;font-size:11px;
font-weight:600;text-transform:uppercase;letter-spacing:.05em}
.critical{background:#2a1215;color:#ff8a8a;border:1px solid #5a2328}
.high{background:#2a1d12;color:#ffc48a;border:1px solid #5a3a23}
.medium{background:#2a2512;color:#f0d68a;border:1px solid #5a4d23}
.low{background:#14251c;color:#8fe0b8;border:1px solid #235a3d}
.info{background:#121c2a;color:#8ac1ff;border:1px solid #23405a}
.secure{background:#14251c;color:#8fe0b8;border:1px solid #235a3d}
.warning{background:#2a2512;color:#f0d68a;border:1px solid #5a4d23}
.unavailable,.unknown,.not_checked{background:#1a1f26;color:#aab4c0;
border:1px solid #38414c}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:14px;
margin:18px 0}
.card{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:16px}
.card .k{color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.07em}
.card .v{font-size:22px;font-weight:600;margin-top:6px;word-break:break-word}
table{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--border);
border-radius:10px;overflow:hidden;font-size:12.5px;margin:8px 0 20px}
th{background:var(--panel2);text-align:left;padding:10px 12px;color:var(--muted);
font-size:11px;text-transform:uppercase;letter-spacing:.06em;border-bottom:1px solid var(--border)}
td{padding:9px 12px;border-bottom:1px solid #1c242e;vertical-align:top;word-break:break-word}
tr:last-child td{border-bottom:0}
code,.mono{font-family:Consolas,"Cascadia Mono",monospace;font-size:11.5px;color:#c9d4e0}
.muted{color:var(--muted)}.small{font-size:11.5px}
.note{background:var(--panel2);border-left:3px solid var(--blue);padding:12px 16px;
border-radius:0 8px 8px 0;margin:14px 0;color:#c8d2dd;font-size:12.5px}
.limits{border-left-color:var(--amber)}
ul{margin:6px 0 12px 20px;padding:0}li{margin:3px 0}
footer{margin-top:48px;border-top:1px solid var(--border);padding-top:18px;color:var(--muted);
font-size:11px}
@media print{body{background:#fff;color:#111}.card,table{break-inside:avoid}}
"""


def _esc(value: Any) -> str:
    return html.escape("" if value is None else str(value))


def _badge(value: Any) -> str:
    key = _esc(str(value or "info").lower())
    return f'<span class="badge {key}">{_esc(value)}</span>'


def _json_block(value: Any) -> str:
    try:
        text = json.dumps(value, indent=2, default=str)
    except Exception:
        text = str(value)
    return f"<pre class='mono'>{_esc(text[:12000])}</pre>"


def render(data: dict[str, Any]) -> str:
    report_type = data.get("report_type", "scan")
    title = data.get("title", "SENTINEL report")
    app = data.get("application", {})
    body_parts: list[str] = []
    if report_type in {"scan"}:
        body_parts.append(_render_scan(data))
    elif report_type in {"audit", "security_score"}:
        body_parts.append(_render_audit(data))
    elif report_type == "incident":
        body_parts.append(_render_incident(data))
    elif report_type == "persistence":
        body_parts.append(_render_persistence(data))
    elif report_type == "process":
        body_parts.append(_render_process(data))
    elif report_type == "monitoring":
        body_parts.append(_render_monitoring(data))
    body_parts.append(_render_meta(data))
    limitations = "".join(f"<li>{_esc(x)}</li>" for x in data.get("limitations", []))
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{_esc(title)} — SENTINEL V2</title><style>{CSS}</style></head>
<body><div class="wrap">
<header><div class="shield">S</div><div>
<h1>{_esc(title)}</h1>
<div class="sub">{_esc(app.get('name','SENTINEL V2'))} v{_esc(app.get('version',''))} ·
Generated {_esc(data.get('generated_at',''))} · {_esc(app.get('tagline',''))}</div>
</div></header>
{''.join(body_parts)}
<div class="note limits"><strong>Scope and limitations.</strong>
SENTINEL is supplementary analysis software, not a replacement for Microsoft Defender or
a commercial antivirus. Findings are evidence-based indicators, not proof of malware.
<ul>{limitations}</ul></div>
<footer>Generated locally by {_esc(app.get('name','SENTINEL V2'))}. No report content was
uploaded automatically. Privacy settings: {_esc(json.dumps(data.get('privacy', {})))}.
</footer></div></body></html>"""


def _render_scan(data: dict) -> str:
    scan = data.get("scan", {})
    findings = data.get("findings", [])
    counts = data.get("severity_counts", {})
    cards = _cards([
        ("Scan type", scan.get("scan_type", "")),
        ("Status", scan.get("status", "")),
        ("Files scanned", scan.get("files_scanned", 0)),
        ("Directories", scan.get("directories_scanned", 0)),
        ("Findings", len(findings)),
        ("Errors", scan.get("errors", 0)),
        ("Duration", f"{scan.get('duration', 0)} s"),
        ("Started", scan.get("started_at", "")),
    ])
    severity = " ".join(f"{_badge(k)} {v}" for k, v in counts.items() if v)
    rows = "".join(
        f"<tr><td>{_badge(f.get('severity'))}</td><td>{_esc(f.get('title'))}<div class='small muted'>"
        f"{_esc(f.get('rule_id'))}</div></td><td class='mono'>{_esc(f.get('path'))}</td>"
        f"<td>{_esc(f.get('confidence'))}</td><td>{_esc(f.get('score'))}</td>"
        f"<td>{_esc('; '.join(f.get('evidence') or [])[:600])}</td></tr>"
        for f in findings)
    findings_table = (
        "<h2>Findings</h2><div>" + severity + "</div>"
        "<table><thead><tr><th>Severity</th><th>Finding</th><th>Path</th><th>Confidence</th>"
        "<th>Score</th><th>Evidence</th></tr></thead><tbody>" +
        (rows or "<tr><td colspan='6' class='muted'>No findings were recorded.</td></tr>") +
        "</tbody></table>")
    scope = "".join(f"<li class='mono'>{_esc(s)}</li>" for s in scan.get("scope", []))
    notes = "".join(f"<li>{_esc(n)}</li>" for n in (scan.get("summary", {}) or {}).get("notes", []))
    return (cards + "<h2>Scope</h2><ul>" + (scope or "<li class='muted'>Not recorded</li>") +
            "</ul>" + findings_table +
            (f"<h2>Scan notes</h2><ul>{notes}</ul>" if notes else "") +
            _render_defender(data.get("defender", {})))


def _render_audit(data: dict) -> str:
    score = data.get("security_score", {})
    checks = data.get("checks", [])
    score_value = score.get("score")
    cards = _cards([
        ("Security score", "Unavailable" if score_value is None else score_value),
        ("Checks performed", score.get("performed", 0)),
        ("Checks unavailable", score.get("unavailable", 0)),
        ("Last checked", data.get("checked_at") or "never"),
    ])
    rows = "".join(
        f"<tr><td>{_badge(c.get('status'))}</td><td>{_esc(c.get('name'))}</td>"
        f"<td>{_esc(c.get('severity'))}</td><td>{_esc(c.get('explanation'))}</td>"
        f"<td class='small'>{_esc('; '.join(c.get('evidence') or [])[:700])}</td>"
        f"<td class='small'>{_esc(c.get('source'))}</td></tr>" for c in checks)
    deductions = "".join(f"<li>{_esc(d.get('check'))}: {_esc(d.get('reason'))}</li>"
                         for d in score.get("deductions", []))
    recommendations = "".join(f"<li>{_esc(r)}</li>" for r in score.get("recommendations", []))
    methodology = f"<div class='note'>{_esc(score.get('methodology', ''))}</div>"
    return (cards + methodology +
            "<table><thead><tr><th>Status</th><th>Check</th><th>Severity</th><th>Explanation</th>"
            "<th>Evidence</th><th>Source</th></tr></thead><tbody>" +
            (rows or "<tr><td colspan='6' class='muted'>No audit has run.</td></tr>") +
            "</tbody></table>" +
            (f"<h2>Deductions</h2><ul>{deductions}</ul>" if deductions else "") +
            (f"<h2>Recommendations</h2><ul>{recommendations}</ul>" if recommendations else "") +
            _render_defender(data.get("defender", {})))


def _render_incident(data: dict) -> str:
    incident = data.get("incident", {})
    notes = data.get("notes", [])
    cards = _cards([
        ("Incident ID", incident.get("id", "")),
        ("Severity", incident.get("severity", "")),
        ("Confidence", incident.get("confidence", "")),
        ("Status", incident.get("status", "")),
        ("Source", incident.get("source", "")),
        ("Rule", incident.get("rule_id", "")),
    ])
    evidence = "".join(f"<li>{_esc(e)}</li>" for e in incident.get("evidence", []))
    recommendations = "".join(f"<li>{_esc(r)}</li>"
                              for r in incident.get("recommendations", []))
    timeline = "".join(f"<li><span class='mono'>{_esc(t.get('timestamp'))}</span> — "
                       f"{_esc(t.get('event'))}</li>" for t in incident.get("timeline", []))
    notes_html = "".join(f"<li><span class='mono'>{_esc(n.get('created_at'))}</span> "
                         f"({_esc(n.get('author'))}): {_esc(n.get('note'))}</li>" for n in notes)
    related = []
    for label, key in (("Files", "related_files"), ("Processes", "related_processes"),
                       ("Persistence", "related_persistence")):
        values = incident.get(key) or []
        if values:
            related.append(f"<h3>{label}</h3><ul>" +
                           "".join(f"<li class='mono'>{_esc(v)}</li>" for v in values) + "</ul>")
    return (cards + f"<h2>Evidence</h2><ul>{evidence or '<li class=muted>None</li>'}</ul>" +
            "".join(related) +
            f"<h2>Timeline</h2><ul>{timeline or '<li class=muted>None</li>'}</ul>" +
            f"<h2>Recommended steps</h2><ul>{recommendations or '<li class=muted>None</li>'}</ul>" +
            f"<h2>Analyst notes</h2><ul>{notes_html or '<li class=muted>No notes</li>'}</ul>")


def _render_persistence(data: dict) -> str:
    entries = data.get("entries", [])
    cards = _cards([("Entries", len(entries)),
                    ("Types", ", ".join(f"{k} ({v})" for k, v in
                                        (data.get("summary") or {}).items()) or "none"),
                    ("Last collected", data.get("last_seen") or "never")])
    rows = "".join(
        f"<tr><td>{_esc(e.get('entry_type'))}</td><td>{_esc(e.get('name'))}</td>"
        f"<td class='mono'>{_esc(e.get('command'))}</td><td>{_esc(e.get('risk_score'))}</td>"
        f"<td>{_esc(e.get('signature_status'))}</td></tr>" for e in entries)
    return cards + (
        "<table><thead><tr><th>Type</th><th>Name</th><th>Command</th><th>Risk</th>"
        "<th>Signature</th></tr></thead><tbody>" + (rows or
        "<tr><td colspan='5' class='muted'>No persistence scan has been saved.</td></tr>") +
        "</tbody></table>")


def _render_process(data: dict) -> str:
    processes = data.get("processes", [])
    cards = _cards([("Processes", len(processes)),
                    ("Captured", data.get("captured_at") or "never")])
    rows = "".join(
        f"<tr><td>{_esc(p.get('pid'))}</td><td>{_esc(p.get('ppid'))}</td>"
        f"<td>{_esc(p.get('name'))}</td><td class='mono'>{_esc(p.get('exe'))}</td>"
        f"<td>{_esc(p.get('risk_score'))}</td><td>{_esc(p.get('signature_status'))}</td></tr>"
        for p in processes[:1000])
    return cards + (
        "<table><thead><tr><th>PID</th><th>PPID</th><th>Name</th><th>Image</th><th>Risk</th>"
        "<th>Signature</th></tr></thead><tbody>" + (rows or
        "<tr><td colspan='6' class='muted'>No process snapshot saved.</td></tr>") +
        "</tbody></table>")


def _render_monitoring(data: dict) -> str:
    events = data.get("events", [])
    cards = _cards([("Events shown", len(events)), ("Total events", data.get("event_count", 0))])
    rows = "".join(
        f"<tr><td class='mono'>{_esc(e.get('created_at'))}</td><td>{_badge(e.get('severity'))}</td>"
        f"<td>{_esc(e.get('event_type'))}</td><td>{_esc(e.get('source'))}</td>"
        f"<td class='mono'>{_esc(e.get('path'))}</td></tr>" for e in events)
    return cards + (
        "<table><thead><tr><th>Time</th><th>Severity</th><th>Type</th><th>Source</th>"
        "<th>Path</th></tr></thead><tbody>" + (rows or
        "<tr><td colspan='5' class='muted'>No monitoring events recorded.</td></tr>") +
        "</tbody></table>")


def _render_defender(status: dict) -> str:
    if not status or not status.get("available"):
        return ("<h2>Microsoft Defender</h2><div class='note'>Defender status unavailable: "
                f"{_esc(status.get('error') or status.get('note') or 'not collected')}</div>")
    rows = "".join(f"<tr><td>{_esc(k)}</td><td class='mono'>{_esc(v)}</td></tr>"
                   for k, v in status.items() if k != "raw")
    return ("<h2>Microsoft Defender</h2><table><thead><tr><th>Property</th><th>Value</th>"
            f"</tr></thead><tbody>{rows}</tbody></table>")


def _render_meta(data: dict) -> str:
    monitoring = data.get("monitoring")
    if not monitoring:
        return ""
    return ("<h2>Monitoring status</h2><pre class='mono'>" +
            _esc(json.dumps(monitoring, indent=2, default=str)[:8000]) + "</pre>")


def _cards(items: list[tuple[str, Any]]) -> str:
    cells = "".join(f"<div class='card'><div class='k'>{_esc(k)}</div>"
                    f"<div class='v'>{_esc(v)}</div></div>" for k, v in items)
    return f"<div class='cards'>{cells}</div>"
