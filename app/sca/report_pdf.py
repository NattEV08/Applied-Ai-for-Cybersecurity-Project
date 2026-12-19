"""Render a paginated, locally generated PDF from plain-text report sections."""

from pathlib import Path
from xml.sax.saxutils import escape

from .report_layout import plain_text, severity_rows


def _paragraph_text(value: str) -> str:
    # Preserve code points outside the standard font as readable escapes.
    display = plain_text(value).encode("cp1252", errors="backslashreplace").decode("cp1252")
    # Paragraph supports markup. Escape all content before adding our own line breaks.
    return escape(display).replace("\n", "<br/>") or " "


def render(path: Path, title: str, sections: list[tuple[str, list[str]]]) -> None:
    """Write the title and sections to an A4 PDF with repeating page numbers."""
    from reportlab.lib.colors import HexColor, white
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Table, TableStyle

    accent = HexColor("#174268")
    text = HexColor("#1C2834")
    muted = HexColor("#4F6074")
    rule = HexColor("#CCD6E1")
    margin = 19 * mm
    title_style = ParagraphStyle(
        "SCA Title", fontName="Helvetica-Bold", fontSize=24, leading=28,
        textColor=accent, spaceAfter=12,
    )
    heading_style = ParagraphStyle(
        "SCA Heading", fontName="Helvetica-Bold", fontSize=13, leading=16,
        textColor=accent, spaceBefore=11, spaceAfter=5, keepWithNext=True,
    )
    paragraph_style = ParagraphStyle(
        "SCA Body", fontName="Helvetica", fontSize=10, leading=14,
        textColor=text, spaceAfter=6, splitLongWords=True,
    )
    table_style = TableStyle([
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("BACKGROUND", (0, 0), (-1, 0), accent),
        ("TEXTCOLOR", (0, 0), (-1, 0), white),
        ("BACKGROUND", (0, 1), (-1, 1), HexColor("#F0F5FA")),
        ("TEXTCOLOR", (0, 1), (-1, 1), text),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("GRID", (0, 0), (-1, -1), 0.4, rule),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ])

    def add_footer(canvas, document) -> None:
        canvas.saveState()
        page_width, _ = document.pagesize
        left, right = document.leftMargin, page_width - document.rightMargin
        canvas.setStrokeColor(rule)
        canvas.line(left, 16 * mm, right, 16 * mm)
        canvas.setFillColor(muted)
        canvas.setFont("Helvetica", 9)
        canvas.drawRightString(right, 11 * mm, f"Page {document.page}")
        canvas.restoreState()

    story = [Paragraph(_paragraph_text(title), title_style)]
    for heading, paragraphs in sections:
        story.append(Paragraph(_paragraph_text(heading), heading_style))
        if rows := severity_rows(heading, paragraphs):
            # Account for the standard six-point padding on each side of the frame.
            column_width = (A4[0] - 2 * margin - 12) / len(rows[0])
            story.append(Table(rows, colWidths=column_width, style=table_style, spaceAfter=6))
        else:
            story.extend(Paragraph(_paragraph_text(paragraph), paragraph_style) for paragraph in paragraphs)
    document = SimpleDocTemplate(
        str(path), pagesize=A4, title=plain_text(title),
        leftMargin=margin, rightMargin=margin, topMargin=20 * mm, bottomMargin=22 * mm,
    )
    document.build(story, onFirstPage=add_footer, onLaterPages=add_footer)
