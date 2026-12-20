"""
Document redaction and masking engine for PrivacyLens.

SECURITY HIGHLIGHTS:
- Never overwrites the original uploaded file; always generates new output bytes.
- For PDFs, uses PyMuPDF's TRUE redaction (`add_redact_annot` + `apply_redactions`)
  so underlying text characters are permanently stripped from the PDF content stream
  rather than merely covered with black rectangles.
- For DOCX, replaces matched values across paragraphs, table cells, headers, and
  footers while preserving surrounding document formatting as closely as possible.
- For TXT, performs safe, case-aware string masking.
"""

from __future__ import annotations

import io
import re
from dataclasses import dataclass, field
from typing import Dict, List, Tuple

from utils.helpers import build_redaction_mask, get_file_extension


@dataclass
class RedactionResult:
    """Summary of a completed redaction operation."""

    output_bytes: bytes
    file_type: str
    replacements_applied: int
    targets_matched: int
    targets_not_found: int
    warnings: List[str] = field(default_factory=list)


def _prepare_targets(selected_findings: List[Dict]) -> List[Tuple[str, str, str]]:
    """
    Build a deduplicated list of (raw_value, mask_text, category) sorted longest-first
    so partial substrings never interfere with longer matches (e.g., full +91 phone).
    """
    seen = set()
    targets: List[Tuple[str, str, str]] = []
    for f in selected_findings:
        raw = str(f.get("raw_value", "")).strip()
        if not raw:
            continue
        key = raw.lower()
        if key in seen:
            continue
        seen.add(key)
        cat = str(f.get("category", "Manual Entry"))
        mask = build_redaction_mask(raw, cat)
        targets.append((raw, mask, cat))

    targets.sort(key=lambda t: len(t[0]), reverse=True)
    return targets


def redact_document(
    file_bytes: bytes,
    filename: str,
    selected_findings: List[Dict],
) -> RedactionResult:
    """Redact selected findings from PDF, DOCX, or TXT and return new file bytes."""
    ext = get_file_extension(filename)
    targets = _prepare_targets(selected_findings)

    if not targets:
        raise ValueError("Please select at least one finding (or add a manual value) to redact.")

    if ext == ".pdf":
        return _redact_pdf(file_bytes, targets)
    if ext == ".docx":
        return _redact_docx(file_bytes, targets)
    if ext == ".txt":
        return _redact_txt(file_bytes, targets)

    raise ValueError(f"Unsupported format '{ext}' for redaction.")


def _redact_pdf(
    file_bytes: bytes,
    targets: List[Tuple[str, str, str]],
) -> RedactionResult:
    try:
        try:
            import pymupdf as fitz  # PyMuPDF
        except ImportError:
            import fitz  # Older PyMuPDF versions
    except ImportError as exc:
        raise RuntimeError("PyMuPDF is required for PDF redaction.") from exc

    doc = fitz.open(stream=file_bytes, filetype="pdf")
    total_replacements = 0
    matched_targets = set()
    warnings: List[str] = []

    try:
        for page in doc:
            page_has_annots = False
            for raw_value, mask_text, _cat in targets:
                # Search exact string first; also normalize non-breaking/whitespace variants
                search_variants = {raw_value}
                compact = re.sub(r"\s+", " ", raw_value).strip()
                if compact:
                    search_variants.add(compact)

                rects = []
                for variant in search_variants:
                    hits = page.search_for(variant, quads=False)
                    if hits:
                        rects.extend(hits)

                for rect in rects:
                    # Slight expansion avoids clipping edge glyphs inside PDF content stream
                    expanded = fitz.Rect(rect.x0 - 0.5, rect.y0 - 0.5, rect.x1 + 0.5, rect.y1 + 0.5)
                    # Add TRUE redaction annotation with dark navy fill & light cyan/white label
                    page.add_redact_annot(
                        expanded,
                        text=mask_text,
                        fontname="helv",
                        fontsize=7,
                        fill=(0.06, 0.11, 0.20),
                        text_color=(0.88, 0.96, 1.0),
                        cross_out=False,
                    )
                    page_has_annots = True
                    total_replacements += 1
                    matched_targets.add(raw_value.lower())

            if page_has_annots:
                # Permanently removes underlying text/vectors inside redaction boxes
                page.apply_redactions(images=fitz.PDF_REDACT_IMAGE_NONE)

        # Clean metadata to avoid leaking author/title details from PDF properties
        try:
            doc.set_metadata({})
        except Exception:
            warnings.append("Could not clear PDF document metadata properties.")

        out_bytes = doc.tobytes(garbage=4, deflate=True, clean=True)
    finally:
        doc.close()

    not_found = len(targets) - len(matched_targets)
    if not_found > 0:
        warnings.append(
            f"{not_found} selected item(s) were not matched inside the selectable PDF text layer."
        )

    return RedactionResult(
        output_bytes=out_bytes,
        file_type=".pdf",
        replacements_applied=total_replacements,
        targets_matched=len(matched_targets),
        targets_not_found=not_found,
        warnings=warnings,
    )


def _replace_in_paragraph(paragraph, targets: List[Tuple[str, str, str]]) -> Tuple[int, set]:
    """
    Replace target strings inside a python-docx Paragraph.
    First tries per-run replacement (100% formatting preservation).
    If a target spans across multiple XML runs, falls back to paragraph-level
    replacement while copying the first run's font styling.
    """
    count = 0
    matched = set()
    if not paragraph.text:
        return 0, matched

    # Pass 1: run-by-run replacement (preserves mixed bold/italic/color runs)
    for run in paragraph.runs:
        if not run.text:
            continue
        new_text = run.text
        for raw_value, mask_text, _cat in targets:
            pattern = re.compile(re.escape(raw_value), re.IGNORECASE)
            if pattern.search(new_text):
                new_text, n = pattern.subn(mask_text, new_text)
                if n > 0:
                    count += n
                    matched.add(raw_value.lower())
        if new_text != run.text:
            run.text = new_text

    # Pass 2: cross-run matches (Word often splits digits/emails across runs)
    full_text = paragraph.text
    updated_text = full_text
    cross_hits = 0
    for raw_value, mask_text, _cat in targets:
        pattern = re.compile(re.escape(raw_value), re.IGNORECASE)
        if pattern.search(updated_text):
            updated_text, n = pattern.subn(mask_text, updated_text)
            if n > 0:
                cross_hits += n
                count += n
                matched.add(raw_value.lower())

    if cross_hits > 0 and paragraph.runs:
        # Preserve styling of the first non-empty run
        first_run = paragraph.runs[0]
        first_run.text = updated_text
        for r in paragraph.runs[1:]:
            r.text = ""
    elif cross_hits > 0:
        paragraph.text = updated_text

    return count, matched


def _redact_docx(
    file_bytes: bytes,
    targets: List[Tuple[str, str, str]],
) -> RedactionResult:
    try:
        from docx import Document
    except ImportError as exc:
        raise RuntimeError("python-docx is required for DOCX redaction.") from exc

    doc = Document(io.BytesIO(file_bytes))
    total_replacements = 0
    matched_targets = set()
    warnings: List[str] = []

    def _process_paragraph_list(paragraphs) -> None:
        nonlocal total_replacements
        for p in paragraphs:
            cnt, hit = _replace_in_paragraph(p, targets)
            total_replacements += cnt
            matched_targets.update(hit)

    def _process_table(table) -> None:
        seen_cells = set()
        for row in table.rows:
            for cell in row.cells:
                # Merged cells share the same underlying _tc XML element; store the element itself
                # (never id(cell._tc), because Python may reuse ids of transient lxml proxies)
                tc = cell._tc
                if tc in seen_cells:
                    continue
                seen_cells.add(tc)
                _process_paragraph_list(cell.paragraphs)
                for nested in cell.tables:
                    _process_table(nested)

    # Body paragraphs & tables
    _process_paragraph_list(doc.paragraphs)
    for table in doc.tables:
        _process_table(table)

    # Headers & footers
    for section in doc.sections:
        _process_paragraph_list(section.header.paragraphs)
        for t in section.header.tables:
            _process_table(t)
        _process_paragraph_list(section.footer.paragraphs)
        for t in section.footer.tables:
            _process_table(t)

    # Strip core metadata properties
    try:
        props = doc.core_properties
        props.author = ""
        props.last_modified_by = ""
        props.comments = ""
    except Exception:
        warnings.append("Could not clear DOCX author metadata properties.")

    out_buf = io.BytesIO()
    doc.save(out_buf)
    not_found = len(targets) - len(matched_targets)
    if not_found > 0:
        warnings.append(
            f"{not_found} selected item(s) were not found in DOCX paragraphs, tables, headers, or footers."
        )

    return RedactionResult(
        output_bytes=out_buf.getvalue(),
        file_type=".docx",
        replacements_applied=total_replacements,
        targets_matched=len(matched_targets),
        targets_not_found=not_found,
        warnings=warnings,
    )


def _redact_txt(
    file_bytes: bytes,
    targets: List[Tuple[str, str, str]],
) -> RedactionResult:
    decoded = None
    warnings: List[str] = []
    for enc in ("utf-8-sig", "utf-8", "cp1252", "latin-1"):
        try:
            decoded = file_bytes.decode(enc)
            break
        except UnicodeDecodeError:
            continue

    if decoded is None:
        raise ValueError("Unable to decode TXT file for redaction.")

    updated = decoded
    total_replacements = 0
    matched_targets = set()

    for raw_value, mask_text, _cat in targets:
        pattern = re.compile(re.escape(raw_value), re.IGNORECASE)
        if pattern.search(updated):
            updated, n = pattern.subn(mask_text, updated)
            if n > 0:
                total_replacements += n
                matched_targets.add(raw_value.lower())

    not_found = len(targets) - len(matched_targets)
    if not_found > 0:
        warnings.append(f"{not_found} selected item(s) were not found in the TXT content.")

    return RedactionResult(
        output_bytes=updated.encode("utf-8"),
        file_type=".txt",
        replacements_applied=total_replacements,
        targets_matched=len(matched_targets),
        targets_not_found=not_found,
        warnings=warnings,
    )
