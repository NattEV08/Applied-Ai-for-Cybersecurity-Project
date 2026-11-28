"""Text and severity layout shared by the document exporters."""

import re

_INVALID_TEXT = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]")
_SEVERITY_COLUMNS = ("Critical", "High", "Medium", "Low", "Unknown")


def plain_text(value: str) -> str:
    """Replace unsupported XML characters and normalize line breaks."""
    return _INVALID_TEXT.sub("\ufffd", value).replace("\r\n", "\n").replace("\r", "\n")


def severity_rows(heading: str, paragraphs: list[str]) -> tuple[tuple[str, ...], tuple[str, ...]] | None:
    """Recognize the severity summary emitted by the report model."""
    if not heading.lower().endswith("severity breakdown") or len(paragraphs) != 1:
        return None
    fields = [field.partition(": ") for field in paragraphs[0].split(" | ")]
    if tuple(label for label, _, _ in fields) != _SEVERITY_COLUMNS:
        return None
    counts = tuple(count for _, _, count in fields)
    if any(not (count.isascii() and count.isdigit()) for count in counts):
        return None
    return _SEVERITY_COLUMNS, counts
