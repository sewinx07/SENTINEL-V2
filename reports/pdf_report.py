"""PDF report renderer using ReportLab (optional dependency)."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)

try:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import (
        Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle,
    )
    REPORTLAB_AVAILABLE = True
except Exception as exc:  # pragma: no cover
    REPORTLAB_AVAILABLE = False
    REPORTLAB_ERROR = str(exc)
else:
    REPORTLAB_ERROR = ""


def available() -> bool:
    return REPORTLAB_AVAILABLE


def render(data: dict[str, Any], path: Path) -> Path:
    if not REPORTLAB_AVAILABLE:
        raise RuntimeError(f"ReportLab is unavailable: {REPORTLAB_ERROR}")
    style_sheet = getSampleStyleSheet()
    title_style = ParagraphStyle("STitle", parent=style_sheet["Title"], fontSize=20,
                                 textColor=colors.HexColor("#141A21"), spaceAfter=6)
    h2 = ParagraphStyle("SH2", parent=style_sheet["Heading2"], fontSize=13,
                        textColor=colors.HexColor("#113B2A"), spaceBefore=14, spaceAfter=6)
    body = ParagraphStyle("SBody", parent=style_sheet["BodyText"], fontSize=8.5,
                          leading=11.5, textColor=colors.HexColor("#1c242e"))
    small = ParagraphStyle("SSmall", parent=body, fontSize=7.2, leading=9,
                           textColor=colors.HexColor("#4a5563"))
    mono = ParagraphStyle("SMono", parent=small, fontName="Courier", fontSize=6.8, leading=8.5)

    def p(text: Any, style=body) -> Paragraph:
        text = str(text if text is not None else "")
        text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        return Paragraph(text[:4000], style)

    doc = SimpleDocTemplate(str(path), pagesize=A4, leftMargin=16 * mm,
                            rightMargin=16 * mm, topMargin=16 * mm, bottomMargin=16 * mm,
                            title=data.get("title", "SENTINEL report"),
                            author="SENTINEL V2")
    story: list[Any] = []
    app = data.get("application", {})
    story.append(p(data.get("title", "SENTINEL report"), title_style))
    story.append(p(f"{app.get('name', 'SENTINEL V2')} v{app.get('version', '')} · "
                   f"Generated {data.get('generated_at', '')}", small))
    story.append(Spacer(1, 8))

    kind = data.get("report_type")
    if kind == "scan":
        scan = data.get("scan", {})
        info = [["Scan type", scan.get("scan_type", "")],
                ["Status", scan.get("status", "")],
                ["Files scanned", scan.get("files_scanned", 0)],
                ["Directories", scan.get("directories_scanned", 0)],
                ["Findings", len(data.get("findings", []))],
                ["Errors", scan.get("errors", 0)],
                ["Duration", f"{scan.get('duration', 0)} s"]]
        story.append(_table(info, body))
        story.append(p("Findings", h2))
        findings = data.get("findings", [])
        if not findings:
            story.append(p("No findings were recorded.", body))
        for finding in findings[:500]:
            story.append(p(f"[{str(finding.get('severity')).upper()}] "
                           f"{finding.get('title')} ({finding.get('rule_id')})", body))
            story.append(p(f"Path: {finding.get('path') or 'n/a'} · "
                           f"Confidence: {finding.get('confidence')} · "
                           f"Score: {finding.get('score')}", small))
            for evidence in (finding.get("evidence") or [])[:4]:
                story.append(p(f"• {evidence}", small))
            story.append(Spacer(1, 3))
    elif kind in {"audit", "security_score"}:
        score = data.get("security_score", {})
        story.append(_table([
            ["Security score", "Unavailable" if score.get("score") is None else score.get("score")],
            ["Checks performed", score.get("performed", 0)],
            ["Checks unavailable", score.get("unavailable", 0)],
            ["Last checked", data.get("checked_at") or "never"],
        ], body))
        story.append(p(score.get("methodology", ""), small))
        story.append(p("Checks", h2))
        rows = [["Status", "Check", "Severity", "Explanation"]]
        for check in data.get("checks", []):
            rows.append([check.get("status", ""), check.get("name", ""),
                         check.get("severity", ""), check.get("explanation", "")])
        if len(rows) > 1:
            story.append(_table(rows, small, header=True))
    elif kind == "incident":
        incident = data.get("incident", {})
        story.append(_table([
            ["Severity", incident.get("severity", "")],
            ["Confidence", incident.get("confidence", "")],
            ["Status", incident.get("status", "")],
            ["Source", incident.get("source", "")],
            ["Created", incident.get("created_at", "")],
        ], body))
        story.append(p("Evidence", h2))
        for item in incident.get("evidence", []):
            story.append(p(f"• {item}", small))
        story.append(p("Timeline", h2))
        for item in incident.get("timeline", []):
            story.append(p(f"• {item.get('timestamp')}: {item.get('event')}", small))
        story.append(p("Recommendations", h2))
        for item in incident.get("recommendations", []):
            story.append(p(f"• {item}", small))
    elif kind == "persistence":
        rows = [["Type", "Name", "Command", "Risk"]]
        for entry in data.get("entries", [])[:400]:
            rows.append([entry.get("entry_type", ""), entry.get("name", ""),
                         entry.get("command", ""), entry.get("risk_score", "")])
        if len(rows) > 1:
            story.append(_table(rows, small, header=True))
    elif kind == "process":
        rows = [["PID", "PPID", "Name", "Image", "Risk"]]
        for process in data.get("processes", [])[:400]:
            rows.append([process.get("pid", ""), process.get("ppid", ""),
                         process.get("name", ""), process.get("exe", ""),
                         process.get("risk_score", "")])
        if len(rows) > 1:
            story.append(_table(rows, small, header=True))
    elif kind == "monitoring":
        rows = [["Time", "Severity", "Type", "Path"]]
        for event in data.get("events", [])[:500]:
            rows.append([event.get("created_at", ""), event.get("severity", ""),
                         event.get("event_type", ""), event.get("path", "")])
        if len(rows) > 1:
            story.append(_table(rows, small, header=True))

    story.append(p("Limitations", h2))
    for limitation in data.get("limitations", []):
        story.append(p(f"• {limitation}", small))
    story.append(Spacer(1, 6))
    story.append(p("Generated locally by SENTINEL V2. Supplementary analysis only; "
                   "not an antivirus replacement. No data uploaded automatically.", small))
    doc.build(story)
    return path


def _table(rows: list[list[Any]], style, header: bool = False) -> Table:
    table = Table([[str(c) if c is not None else "" for c in row] for row in rows],
                  colWidths=None, repeatRows=1 if header else 0)
    commands = [
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#c8d0da")),
        ("LEFTPADDING", (0, 0), (-1, -1), 3),
        ("RIGHTPADDING", (0, 0), (-1, -1), 3),
        ("TOPPADDING", (0, 0), (-1, -1), 2),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
    ]
    if header:
        commands.append(("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e8edf3")))
    table.setStyle(TableStyle(commands))
    return table
