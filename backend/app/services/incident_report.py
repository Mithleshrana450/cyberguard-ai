"""PDF report of one incident (Phase 4.9a)."""

from __future__ import annotations

import io
from datetime import datetime, timezone

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer

from app.services.case_report import _BODY, _pairs, _person, _t, _when
from app.services.pdf_report import _SECTION_STYLE, _SUBTITLE_STYLE, _TITLE_STYLE

_HEADING = ParagraphStyle("IncidentHeading", parent=_SECTION_STYLE, keepWithNext=1)

ACTIONS = {
    "created": "Reported", "status_changed": "Status changed", "severity_changed": "Severity changed",
    "assigned": "Assigned", "unassigned": "Assignment removed", "due_changed": "Due date changed", "note": "Note",
    "task_added": "Task added", "task_done": "Task done", "task_skipped": "Task skipped",
    "task_reopened": "Task reopened", "task_assigned": "Task assigned", "playbook_added": "Playbook added",
    "link_added": "Link added", "link_removed": "Link removed", "close_requested": "Closing requested",
    "close_rejected": "Closing rejected", "close_withdrawn": "Closing request withdrawn", "closed": "Closed",
    "reopened": "Reopened", "action_requested": "Response action requested",
    "action_approved": "Response action approved", "action_done": "Response action done",
    "action_failed": "Response action failed", "action_rejected": "Response action rejected",
    "action_withdrawn": "Response action withdrawn", "action_not_done": "Response action not done",
}


def build_incident_report(org_name: str, exported_by: str, inc: dict, link_kinds: dict[str, str],
                          action_labels: dict[str, str]) -> bytes:
    out: list = [
        Paragraph(_t(inc["title"]), _TITLE_STYLE),
        Paragraph(_t(f"Incident report | {org_name} | Exported by {exported_by} | "
                     f"{_when(datetime.now(timezone.utc))}"), _SUBTITLE_STYLE),
        Spacer(1, 10),
        _pairs([("Severity", inc["severity"].value), ("Status", inc["status"].value),
                ("Reported", f"{_when(inc['created_at'])} by {_person(inc['reporter'])}"),
                ("Assigned to", _person(inc["assignee"]) if inc["assignee"] else "-"),
                ("Due", _when(inc["due_at"]) + (" (overdue)" if inc["overdue"] else "")),
                ("Closed", _when(inc["closed_at"])), ("Incident ID", str(inc["id"]))]),
        Paragraph("Description", _HEADING), Paragraph(_t(inc["description"]), _BODY),
    ]
    if inc["closed_at"]:
        for heading, key in (("Root cause", "root_cause"), ("Summary", "closing_summary"),
                             ("Lessons learned", "lessons_learned")):
            if inc[key]:
                out += [Paragraph(heading, _HEADING), Paragraph(_t(inc[key]), _BODY)]

    out.append(Paragraph(f"Tasks ({len(inc['tasks'])})", _HEADING))
    for task in inc["tasks"]:
        line = f"<b>[{task['status'].value}]</b> {_t(task['title'])}"
        if task["finished_by"]:
            line += f"<br/>{_t(_when(task['finished_at']))}, {_t(_person(task['finished_by']))}"
        if task["skip_reason"]:
            line += f"<br/>Reason: {_t(task['skip_reason'])}"
        out.append(Paragraph(line, _BODY))
    if not inc["tasks"]:
        out.append(Paragraph("None.", _BODY))

    if inc["actions"]:
        out.append(Paragraph(f"Response actions ({len(inc['actions'])})", _HEADING))
    for a in reversed(inc["actions"]):
        target = "(your role cannot see the target)" if a["target"] is None else a["target"]
        line = (f"<b>[{a['status'].value}]</b> {_t(action_labels[a['kind']])}: {_t(target)}"
                f"<br/>Requested {_t(_when(a['requested_at']))}, {_t(_person(a['requested_by']))}. {_t(a['reason'])}")
        if a["decided_by"]:
            line += f"<br/>Decided {_t(_when(a['decided_at']))}, {_t(_person(a['decided_by']))}"
        if a["result"]:
            line += f"<br/>Result: {_t(a['result'])}"
        out.append(Paragraph(line, _BODY))

    out.append(Paragraph("Linked records", _HEADING))
    for link in inc["links"]:
        out.append(Paragraph(_t(f"{link_kinds[link['kind']]}: {link['label']}"
                                f"{' (deleted)' if link.get('deleted') else ''}"), _BODY))
    if inc["hidden_links"]:
        out.append(Paragraph(f"{inc['hidden_links']} more that the exporting user may not open.", _BODY))
    if not inc["links"] and not inc["hidden_links"]:
        out.append(Paragraph("None.", _BODY))

    out.append(Paragraph("Timeline", _HEADING))
    for item in reversed(inc["timeline"]):
        line = (f"<b>{_t(_when(item['time']))}</b> {_t(ACTIONS.get(item['action'], item['action']))}, "
                f"{_t(_person(item['actor']))}")
        out.append(Paragraph(line + (f"<br/>{_t(item['text'])}" if item["text"] else ""), _BODY))
    out += [Spacer(1, 12), Paragraph(
        "This report lists what people recorded in CyberGuard AI. Characters outside the Western alphabet are "
        "written as codes such as \\u0416.", _SUBTITLE_STYLE)]

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.HexColor("#666666"))
        canvas.drawString(18 * mm, 10 * mm, f"Incident {inc['id']}")
        canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}")
        canvas.restoreState()

    buffer = io.BytesIO()
    SimpleDocTemplate(buffer, pagesize=A4, topMargin=16 * mm, bottomMargin=18 * mm, leftMargin=18 * mm,
                      rightMargin=18 * mm, title="Incident report", author="CyberGuard AI").build(
        out, onFirstPage=footer, onLaterPages=footer)
    return buffer.getvalue()
