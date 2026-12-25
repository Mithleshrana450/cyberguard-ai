"""Styles shared by the PDF reports. The built-in fonts only cover Western letters (see case_report._t)."""

from reportlab.lib import colors
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet

_STYLES = getSampleStyleSheet()
_TITLE_STYLE = ParagraphStyle(
    "ReportTitle", parent=_STYLES["Title"], fontSize=20, spaceAfter=4, textColor=colors.HexColor("#1B2230")
)
_SUBTITLE_STYLE = ParagraphStyle(
    "ReportSubtitle", parent=_STYLES["Normal"], fontSize=10, textColor=colors.HexColor("#666666")
)
_SECTION_STYLE = ParagraphStyle(
    "SectionHeading", parent=_STYLES["Heading2"], spaceBefore=18, spaceAfter=8, textColor=colors.HexColor("#1B2230")
)

_TABLE_HEADER_BG = colors.HexColor("#1B2230")
_TABLE_HEADER_FG = colors.white
_TABLE_GRID = colors.HexColor("#CCCCCC")
