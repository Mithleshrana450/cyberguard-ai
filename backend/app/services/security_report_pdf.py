"""The PDF of a security report (Phase 5.5). Only lays out what security_report.build() returned."""

from __future__ import annotations

import io
from datetime import datetime

from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer

from app.services.case_report import _BODY, _CELL, _HEAD, _grid, _pairs, _t, _when
from app.services.pdf_report import _SECTION_STYLE, _SUBTITLE_STYLE, _TITLE_STYLE

_HEADING = ParagraphStyle("SecurityHeading", parent=_SECTION_STYLE, keepWithNext=1)
_LEAD = ParagraphStyle("SecurityLead", parent=_BODY, fontSize=11, leading=15)
_SMALL = ParagraphStyle("SecuritySmall", parent=_BODY, fontSize=8, leading=10, spaceAfter=2)
MAX_CELL = 400  # a table row cannot span pages


def _cell(value, width: int = 0) -> str:
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, datetime):
        return _when(value)[:16 if width > 20 else 10]  # a narrow column gets the day only
    text = "-" if value in (None, "") else str(value)
    return _t(text if len(text) <= MAX_CELL else text[:MAX_CELL] + " [shortened]")


def _number(value, unit: str = "") -> str:
    return "No data" if value is None else f"{value} {unit}".strip()


def build_pdf(report: dict) -> bytes:
    out: list = [
        Paragraph(_t(report["title"]), _TITLE_STYLE),
        Paragraph(_t(report["organization"]), _SUBTITLE_STYLE), Spacer(1, 10),
        _pairs([("Period", f"{_when(report['start'])[:16]} to {_when(report['end'])[:16]} UTC"),
                *((f["label"], f["value"]) for f in report["filters"]),
                ("Created", f"{_when(report['created_at'])} by {report['created_by']}"),
                *([("Not included", "Your role cannot read: " + ", ".join(report["not_included"]))]
                  if report["not_included"] else [])]),
    ]
    if report["summary"]:
        out += [Paragraph("In short", _HEADING)] + [Paragraph(_t(s), _LEAD) for s in report["summary"]]
    out.append(Paragraph("Figures", _HEADING))
    rows = [[Paragraph(h, _HEAD) for h in ("Figure", "Value", "Period before")]]
    rows += [[Paragraph(_t(f["label"]), _CELL), Paragraph(_t(_number(f["value"], f["unit"])), _CELL),
              Paragraph(_t(_number(f["before"], f["unit"]) if f["before"] is not None else "-"), _CELL)]
             for f in report["figures"]]
    out.append(_grid(rows, [94, 40, 40]))
    for s in report["sections"]:
        out.append(Paragraph(_t(f"{s['title']} ({s['total']})"), _HEADING))
        if s["note"]:
            out.append(Paragraph(_t(s["note"]), _BODY))
        if s["shown"] < s["total"]:
            more = " The separate report has the full list." if report["kind"] == "executive" else ""
            out.append(Paragraph(f"This list shows the first {s['shown']} of {s['total']}.{more}", _BODY))
        if not s["rows"]:
            out.append(Paragraph("None.", _BODY))
            continue
        table = [[Paragraph(_t(c["label"]), _HEAD) for c in s["columns"]]]
        table += [[Paragraph(_cell(row[c["key"]], c["width"]), _CELL) for c in s["columns"]] for row in s["rows"]]
        out.append(_grid(table, [c["width"] for c in s["columns"]]))
    out.append(Paragraph("How this was counted", _HEADING))
    out += [Paragraph(_t(line), _SMALL) for line in report["how"]]
    out.append(Paragraph("Times are in UTC. Characters outside the Western alphabet are written as codes such as "
                         "\\u0416.", _SMALL))

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillGray(0.4)
        canvas.drawString(18 * mm, 10 * mm, f"CyberGuard AI | {report['title']} | "
                                            f"{report['organization'][:80].encode('cp1252', 'replace').decode('cp1252')}")
        canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}")
        canvas.restoreState()

    buffer = io.BytesIO()
    SimpleDocTemplate(buffer, pagesize=A4, topMargin=16 * mm, bottomMargin=18 * mm, leftMargin=18 * mm,
                      rightMargin=18 * mm, title=report["title"], author="CyberGuard AI").build(
        out, onFirstPage=footer, onLaterPages=footer)
    return buffer.getvalue()
