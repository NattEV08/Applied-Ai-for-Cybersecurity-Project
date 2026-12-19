"""Render an editable DOCX with native Word headings and paragraphs."""

from datetime import datetime, timezone
from pathlib import Path

from .report_layout import plain_text, severity_rows


def render(path: Path, title: str, sections: list[tuple[str, list[str]]]) -> None:
    """Write an A4 DOCX with editable title, heading, and body styles."""
    from docx import Document
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    from docx.shared import Cm, Pt, RGBColor

    document = Document()
    document.core_properties.title = plain_text(title)
    document.core_properties.author = ""
    document.core_properties.last_modified_by = ""
    document.core_properties.created = document.core_properties.modified = datetime.now(timezone.utc)
    page = document.sections[0]
    page.page_width = Cm(21)
    page.page_height = Cm(29.7)
    page.left_margin = page.right_margin = Cm(1.9)
    page.top_margin = page.bottom_margin = Cm(2.0)

    body_style = document.styles["Normal"]
    body_style.font.size = Pt(10)
    body_style.font.color.rgb = RGBColor.from_string("1C2834")
    body_style.paragraph_format.line_spacing = 1.15
    body_style.paragraph_format.space_after = Pt(6)

    title_style = document.styles["Title"]
    title_style.font.size = Pt(24)
    title_style.font.color.rgb = RGBColor.from_string("174268")
    heading_style = document.styles["Heading 1"]
    heading_style.font.size = Pt(13)
    heading_style.font.color.rgb = RGBColor.from_string("174268")

    document.add_heading(plain_text(title), level=0)
    for heading, paragraphs in sections:
        document.add_heading(plain_text(heading), level=1)
        if rows := severity_rows(heading, paragraphs):
            table = document.add_table(rows=2, cols=len(rows[0]))
            table.style = "Table Grid"
            for index, values in enumerate(rows):
                for cell, value in zip(table.rows[index].cells, values):
                    paragraph = cell.paragraphs[0]
                    paragraph.alignment = WD_ALIGN_PARAGRAPH.CENTER
                    paragraph.paragraph_format.space_before = Pt(3)
                    paragraph.paragraph_format.space_after = Pt(3)
                    paragraph.add_run(value).bold = index == 0
        else:
            for paragraph in paragraphs:
                document.add_paragraph(plain_text(paragraph))
    document.save(path)
