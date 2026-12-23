"""PDF report of a forensic case (Phase 4.8a)."""

from __future__ import annotations

import io
from datetime import datetime, timezone
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.services.case_service import describe
from app.services.pdf_report import (_SECTION_STYLE, _STYLES, _SUBTITLE_STYLE, _TABLE_GRID, _TABLE_HEADER_BG,
                                     _TITLE_STYLE)

MAX_LOG_ROWS = 2000
_BODY = ParagraphStyle("CaseBody", parent=_STYLES["Normal"], fontSize=9, leading=12, spaceAfter=4)
_CELL = ParagraphStyle("CaseCell", parent=_STYLES["Normal"], fontSize=7, leading=9, wordWrap="CJK")
_HEAD = ParagraphStyle("CaseHead", parent=_CELL, textColor=colors.white, fontName="Helvetica-Bold")
_MONO = ParagraphStyle("CaseMono", parent=_CELL, fontName="Courier", fontSize=7)
_ITEM = ParagraphStyle("CaseItem", parent=_STYLES["Heading3"], fontSize=10, spaceBefore=10, spaceAfter=3)


def _t(value) -> str:
    """Safe markup text. The built-in fonts only cover Western letters; others are shown as \\uXXXX, not dropped."""
    text = str(value if value not in (None, "") else "-")
    return escape(text.encode("cp1252", "backslashreplace").decode("cp1252")).replace("\n", "<br/>")


def _when(value: datetime | None) -> str:
    if value is None:
        return "-"
    value = value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)
    return value.strftime("%Y-%m-%d %H:%M:%S UTC")


def _person(p: dict) -> str:
    return f"{p['name']} <{p['email']}>"


def _grid(rows: list[list], widths: list[float], header: bool = True) -> Table:
    table = Table(rows, colWidths=[w * mm for w in widths], repeatRows=1 if header else 0, hAlign="LEFT")
    style = [("GRID", (0, 0), (-1, -1), 0.4, _TABLE_GRID), ("VALIGN", (0, 0), (-1, -1), "TOP"),
             ("TOPPADDING", (0, 0), (-1, -1), 2), ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]
    style.append(("BACKGROUND", (0, 0), (-1, 0), _TABLE_HEADER_BG) if header else
                 ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#F0F2F5")))
    table.setStyle(TableStyle(style))
    return table


def _pairs(pairs: list[tuple[str, str]], mono: tuple = ()) -> Table:
    return _grid([[Paragraph(_t(k), _CELL), Paragraph(_t(v), _MONO if k in mono else _CELL)] for k, v in pairs],
                 [35, 139], header=False)


def build_case_report(org_name: str, exported_by: str, case: dict, log: dict, check: dict) -> bytes:
    out: list = [
        Paragraph(_t(f"Case {case['number']}: {case['title']}"), _TITLE_STYLE),
        Paragraph(_t(f"{org_name} | Exported by {exported_by} | {_when(datetime.now(timezone.utc))}"), _SUBTITLE_STYLE),
        Spacer(1, 10),
        _pairs([("Status", case["status"].value.replace("_", " ")), ("Case lead", _person(case["lead"])),
                ("Members", ", ".join(_person(m) for m in case["members"])), ("Opened", _when(case["created_at"])),
                ("Closed", _when(case["closed_at"])),
                ("Linked incident", case["incident"]["title"] if case["incident"] else "-")]),
        Paragraph("Summary", _SECTION_STYLE), Paragraph(_t(case["description"]), _BODY),
    ]
    if case["closing_summary"]:
        out += [Paragraph("Conclusion", _SECTION_STYLE), Paragraph(_t(case["closing_summary"]), _BODY)]

    out.append(Paragraph(f"Evidence ({len(case['evidence'])})", _SECTION_STYLE))
    if not case["evidence"]:
        out.append(Paragraph("No evidence was added.", _BODY))
    for e in case["evidence"]:
        r = e["record"]
        out += [Paragraph(_t(f"E-{e['number']}: {r.filename}"), _ITEM), _pairs([
            ("Description", e["description"]), ("Size", f"{r.file_size_bytes} bytes"), ("SHA-256", r.sha256_hash),
            ("SHA-1", r.sha1_hash), ("MD5", r.md5_hash), ("Collected", _when(e["collected_at"])),
            ("Collected by", e["collected_by"]), ("Source", e["source"]), ("Added", _when(e["added_at"])),
            ("Added by", _person(e["added_by"])), ("Current custodian", _person(e["custodian"])),
        ], mono=("SHA-256", "SHA-1", "MD5"))]

    out.append(Paragraph("Timeline", _SECTION_STYLE))
    for item in reversed(case["timeline"]):
        what = {"note": "Note", "event": "Event"}.get(item["kind"]) or item["action"]
        if item.get("evidence_number"):
            what += f" (E-{item['evidence_number']})"
        out.append(Paragraph(f"<b>{_t(_when(item['time']))}</b> {_t(what)}, {_t(item['actor'])}<br/>{_t(item['text'])}",
                             _BODY))

    out.append(Paragraph("Custody log", _SECTION_STYLE))
    if check["ok"]:
        out.append(Paragraph(f"Checked at export: all {check['entries']} entries, the evidence details and the notes "
                             "are unchanged.", _BODY))
    else:
        out.append(Paragraph("<b>WARNING: the custody log failed its check at export.</b>", _BODY))
        out += [Paragraph(_t(p), _BODY) for p in check["problems"]]
    out.append(_pairs([("Last hash", check["head"])], mono=("Last hash",)))
    out.append(Paragraph("Keep this report: if the log is ever rebuilt, the entry with this number will no longer have "
                         "this hash.", _BODY))
    if log["total"] > len(log["entries"]):
        out.append(Paragraph(f"Only the newest {len(log['entries'])} of {log['total']} entries are listed.", _BODY))
    rows = [[Paragraph(h, _HEAD) for h in ("No.", "Time (UTC)", "Person", "Action", "Details", "Hash")]]
    for e in reversed(log["entries"]):
        action = e["action"] + (f" E-{e['evidence_number']}" if e["evidence_number"] else "")
        # Long texts are in the sections above; a table row cannot span pages.
        details = describe(e["action"], e["details"])
        details = details if len(details) <= 1200 else details[:1200] + " [shortened]"
        rows.append([Paragraph(str(e["seq"]), _CELL), Paragraph(_t(_when(e["occurred_at"])[:19]), _CELL),
                     Paragraph(_t(e["actor"]), _CELL), Paragraph(_t(action), _CELL), Paragraph(_t(details), _CELL),
                     Paragraph(e["entry_hash"], _MONO)])
    out.append(_grid(rows, [9, 19, 34, 24, 58, 30]))
    out += [Spacer(1, 12), Paragraph(
        "This report lists what was recorded in CyberGuard AI. Original files are not stored by the platform. "
        "Characters outside the Western alphabet are written as codes such as \\u0416.", _SUBTITLE_STYLE)]

    buffer = io.BytesIO()

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.HexColor("#666666"))
        canvas.drawString(18 * mm, 10 * mm, f"Case {case['number']} | last hash {check['head'][:16]}...")
        canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}")
        canvas.restoreState()

    SimpleDocTemplate(buffer, pagesize=A4, topMargin=16 * mm, bottomMargin=18 * mm, leftMargin=18 * mm,
                      rightMargin=18 * mm, title=f"Case {case['number']}", author="CyberGuard AI").build(
        out, onFirstPage=footer, onLaterPages=footer)
    return buffer.getvalue()
