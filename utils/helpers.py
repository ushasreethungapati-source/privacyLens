"""
Helper utilities for PrivacyLens.

Handles masking previews, file validation, safe context extraction,
and temporary file cleanup. Never logs raw sensitive values.
"""

from __future__ import annotations

import os
import re
import tempfile
from pathlib import Path
from typing import Tuple

SUPPORTED_EXTENSIONS = {".pdf", ".docx", ".txt"}
MAX_FILE_SIZE_MB = 15
MAX_FILE_SIZE_BYTES = MAX_FILE_SIZE_MB * 1024 * 1024


def validate_upload(filename: str, file_size: int) -> Tuple[bool, str]:
    """Validate uploaded file extension and size."""
    if not filename:
        return False, "Missing filename. Please upload a valid file."

    ext = Path(filename).suffix.lower()
    if ext not in SUPPORTED_EXTENSIONS:
        allowed = ", ".join(sorted(e.upper().lstrip(".") for e in SUPPORTED_EXTENSIONS))
        return (
            False,
            f"Unsupported file type '{ext or 'unknown'}'. Allowed formats: {allowed}.",
        )

    if file_size <= 0:
        return False, "The uploaded file is empty (0 bytes)."

    if file_size > MAX_FILE_SIZE_BYTES:
        size_mb = file_size / (1024 * 1024)
        return (
            False,
            f"File size ({size_mb:.1f} MB) exceeds the maximum allowed limit of {MAX_FILE_SIZE_MB} MB.",
        )

    return True, "OK"


def get_file_extension(filename: str) -> str:
    """Return lowercase extension including the leading dot."""
    return Path(filename).suffix.lower()


def mask_preview(value: str, category: str = "") -> str:
    """
    Create a privacy-safe masked preview of a detected value.
    Never returns the full raw secret in UI summaries or reports.
    """
    if not value:
        return "****"

    cleaned = value.strip()
    length = len(cleaned)

    if category == "Email Address" and "@" in cleaned:
        local, domain = cleaned.split("@", 1)
        if len(local) <= 2:
            masked_local = "*" * len(local)
        else:
            masked_local = local[0] + "*" * max(2, len(local) - 2) + local[-1]
        domain_parts = domain.split(".", 1)
        if len(domain_parts) == 2:
            d_name, d_tld = domain_parts
            masked_domain = (d_name[0] + "***" if d_name else "***") + "." + d_tld
        else:
            masked_domain = "***"
        return f"{masked_local}@{masked_domain}"

    if category == "PAN Number" and length == 10:
        return f"{cleaned[:2]}*****{cleaned[-3:]}"

    if category == "Aadhaar-like Number":
        digits = re.sub(r"\D", "", cleaned)
        if len(digits) == 12:
            return f"XXXX-XXXX-{digits[-4:]}"

    if category == "Indian Mobile Number":
        digits = re.sub(r"\D", "", cleaned)
        if len(digits) >= 10:
            return f"******{digits[-4:]}"

    if category == "IFSC Code" and length == 11:
        return f"{cleaned[:4]}0****{cleaned[-2:]}"

    if category == "Bank Account Number":
        digits = re.sub(r"\D", "", cleaned)
        if len(digits) >= 6:
            return f"{'X' * (len(digits) - 4)}{digits[-4:]}"

    if length <= 4:
        return "*" * length
    if length <= 8:
        return f"{cleaned[0]}{'*' * (length - 2)}{cleaned[-1]}"
    return f"{cleaned[:2]}{'*' * min(8, length - 4)}{cleaned[-2:]}"


def build_redaction_mask(value: str, category: str = "") -> str:
    """
    Generate the replacement marker inserted into the redacted document.
    Uses a clean [REDACTED] token without leaking the original value.
    """
    return "[REDACTED]"


def extract_safe_context(
    text: str,
    start: int,
    end: int,
    raw_value: str,
    window: int = 35,
    category: str = "",
    all_spans: list | None = None,
) -> str:
    """
    Build a surrounding-text snippet where the detected value AND any other
    detected sensitive values falling inside the context window are masked.
    """
    safe_start = max(0, start - window)
    safe_end = min(len(text), end + window)

    spans_to_mask = list(all_spans) if all_spans else [(start, end, mask_preview(raw_value, category))]
    # Filter to spans overlapping [safe_start, safe_end], sorted left-to-right
    overlapping = sorted(
        (s for s in spans_to_mask if s[0] < safe_end and s[1] > safe_start),
        key=lambda x: (x[0], -(x[1] - x[0])),
    )

    parts = []
    cursor = safe_start
    for s_start, s_end, s_mask in overlapping:
        clamped_start = max(safe_start, s_start)
        clamped_end = min(safe_end, s_end)
        if clamped_start < cursor:
            continue
        if clamped_start > cursor:
            parts.append(text[cursor:clamped_start])
        parts.append(s_mask)
        cursor = clamped_end

    if cursor < safe_end:
        parts.append(text[cursor:safe_end])

    snippet = ("..." if safe_start > 0 else "") + "".join(parts) + ("..." if safe_end < len(text) else "")
    snippet = re.sub(r"\s+", " ", snippet).strip()
    return snippet


def create_temp_file(data: bytes, suffix: str) -> str:
    """Write uploaded bytes to an isolated temporary file and return its path."""
    fd, path = tempfile.mkstemp(prefix="privacylens_", suffix=suffix)
    try:
        with os.fdopen(fd, "wb") as tmp:
            tmp.write(data)
    except Exception:
        safe_delete_file(path)
        raise
    return path


def safe_delete_file(path: str | None) -> None:
    """Best-effort deletion of a temporary file."""
    if not path:
        return
    try:
        if os.path.exists(path):
            os.remove(path)
    except OSError:
        pass


def make_protected_filename(original_name: str, suffix_tag: str = "protected") -> str:
    """Build a clear, non-overwriting output filename for the redacted document."""
    p = Path(original_name)
    ext = p.suffix.lower() or ".txt"
    return f"PrivacyLens_Protected_Document{ext}"


def format_file_size(num_bytes: int) -> str:
    """Human-readable file size."""
    if num_bytes < 1024:
        return f"{num_bytes} B"
    if num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024:.1f} KB"
    return f"{num_bytes / (1024 * 1024):.2f} MB"
