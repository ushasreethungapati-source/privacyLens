"""
Document text extraction for PrivacyLens.

Supports:
- Selectable-text PDF files (via PyMuPDF / fitz) — NO OCR for scanned PDFs.
- Microsoft Word DOCX files (via python-docx), including paragraphs, tables, headers, footers.
- Plain-text TXT files with safe UTF-8 / Latin-1 decoding.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Tuple

from utils.helpers import get_file_extension


@dataclass
class ExtractedDocument:
    """Structured result of text extraction."""

    filename: str
    file_type: str
    text: str
    page_count: int = 1
    page_markers: List[Tuple[int, int, str]] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)


def extract_text_from_bytes(file_bytes: bytes, filename: str) -> ExtractedDocument:
    """
    Extract selectable text from PDF, DOCX, or TXT bytes.
    Raises ValueError with an understandable message for invalid/empty/unsupported files.
    """
    ext = get_file_extension(filename)

    if not file_bytes:
        raise ValueError("The uploaded file is empty (0 bytes).")

    if ext == ".pdf":
        return _extract_pdf(file_bytes, filename)
    if ext == ".docx":
        return _extract_docx(file_bytes, filename)
    if ext == ".txt":
        return _extract_txt(file_bytes, filename)

    raise ValueError(
        f"Unsupported format '{ext}'. Please upload a PDF (selectable text), DOCX, or TXT file."
    )


def _extract_pdf(file_bytes: bytes, filename: str) -> ExtractedDocument:
    try:
        try:
            import pymupdf as fitz  # PyMuPDF
        except ImportError:
            import fitz  # Older PyMuPDF versions
    except ImportError as exc:
        raise RuntimeError(
            "PyMuPDF is not installed. Run `pip install pymupdf` to enable PDF scanning."
        ) from exc

    try:
        doc = fitz.open(stream=file_bytes, filetype="pdf")
    except Exception as exc:
        raise ValueError(
            "Could not open this PDF. The file may be corrupted or not a valid PDF document."
        ) from exc

    if doc.is_encrypted:
        doc.close()
        raise ValueError(
            "This PDF is password-protected/encrypted. Please upload an unlocked selectable-text PDF."
        )

    warnings: List[str] = []
    chunks: List[str] = []
    page_markers: List[Tuple[int, int, str]] = []
    cursor = 0
    pages_with_images_only = 0
    total_pages = len(doc)

    if total_pages == 0:
        doc.close()
        raise ValueError("This PDF contains zero pages.")

    for idx, page in enumerate(doc):
        page_text = page.get_text("text") or ""
        if not page_text.strip() and page.get_images():
            pages_with_images_only += 1
        label = f"Page {idx + 1}"
        if chunks:
            chunks.append("\n\n")
            cursor += 2
        start = cursor
        chunks.append(page_text)
        cursor += len(page_text)
        page_markers.append((start, cursor, label))

    doc.close()
    full_text = "".join(chunks)

    if not full_text.strip():
        if pages_with_images_only > 0:
            raise ValueError(
                "No selectable text was found in this PDF. It appears to be a scanned or image-based PDF. "
                "PrivacyLens supports selectable-text PDFs only (OCR is not supported in this prototype)."
            )
        raise ValueError("This PDF does not contain any extractable text.")

    if pages_with_images_only > 0:
        warnings.append(
            f"{pages_with_images_only} page(s) contain images with no selectable text. "
            "Scanned/image content is NOT scanned (no OCR support)."
        )

    return ExtractedDocument(
        filename=filename,
        file_type=".pdf",
        text=full_text,
        page_count=total_pages,
        page_markers=page_markers,
        warnings=warnings,
    )


def _extract_docx(file_bytes: bytes, filename: str) -> ExtractedDocument:
    import io

    try:
        from docx import Document
    except ImportError as exc:
        raise RuntimeError(
            "python-docx is not installed. Run `pip install python-docx` to enable DOCX scanning."
        ) from exc

    try:
        doc = Document(io.BytesIO(file_bytes))
    except Exception as exc:
        raise ValueError(
            "Could not open this Word document. Ensure it is a valid, unencrypted .docx file."
        ) from exc

    chunks: List[str] = []
    markers: List[Tuple[int, int, str]] = []
    cursor = 0

    def _append_block(block_text: str, label: str) -> None:
        nonlocal cursor
        if not block_text:
            return
        if chunks:
            chunks.append("\n")
            cursor += 1
        start = cursor
        chunks.append(block_text)
        cursor += len(block_text)
        markers.append((start, cursor, label))

    # Headers
    for s_idx, section in enumerate(doc.sections):
        for p in section.header.paragraphs:
            if p.text.strip():
                _append_block(p.text, f"Header (Section {s_idx + 1})")

    # Body paragraphs
    for p in doc.paragraphs:
        if p.text:
            _append_block(p.text, "Body")

    # Tables
    for t_idx, table in enumerate(doc.tables):
        for r_idx, row in enumerate(table.rows):
            row_vals = [cell.text.replace("\n", " ").strip() for cell in row.cells]
            row_line = " | ".join(v for v in row_vals if v)
            if row_line:
                _append_block(row_line, f"Table {t_idx + 1}, Row {r_idx + 1}")

    # Footers
    for s_idx, section in enumerate(doc.sections):
        for p in section.footer.paragraphs:
            if p.text.strip():
                _append_block(p.text, f"Footer (Section {s_idx + 1})")

    full_text = "".join(chunks)
    if not full_text.strip():
        raise ValueError("This DOCX document contains no extractable text.")

    return ExtractedDocument(
        filename=filename,
        file_type=".docx",
        text=full_text,
        page_count=max(1, len(doc.sections)),
        page_markers=markers,
        warnings=[],
    )


def _extract_txt(file_bytes: bytes, filename: str) -> ExtractedDocument:
    decoded = None
    warnings: List[str] = []

    for enc in ("utf-8-sig", "utf-8", "cp1252", "latin-1"):
        try:
            decoded = file_bytes.decode(enc)
            if enc not in ("utf-8-sig", "utf-8"):
                warnings.append(f"Decoded text file using fallback encoding ({enc}).")
            break
        except UnicodeDecodeError:
            continue

    if decoded is None:
        raise ValueError("Unable to decode this text file. Please upload a UTF-8 TXT file.")

    if not decoded.strip():
        raise ValueError("This TXT file is empty or contains only whitespace.")

    # Normalize Windows line endings for consistent offsets
    normalized = decoded.replace("\r\n", "\n").replace("\r", "\n")
    return ExtractedDocument(
        filename=filename,
        file_type=".txt",
        text=normalized,
        page_count=1,
        page_markers=[(0, len(normalized), "Document")],
        warnings=warnings,
    )
