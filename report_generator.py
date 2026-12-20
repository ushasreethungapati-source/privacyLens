"""
Privacy report generator for PrivacyLens.

Builds human-readable TXT and structured JSON reports containing only
masked previews, counts, risk scores, and verification status.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Dict, List


def build_report_data(
    filename: str,
    file_type: str,
    total_detected: int,
    selected_count: int,
    masked_count: int,
    risk_before: Dict[str, Any],
    risk_after: Dict[str, Any],
    remaining_selected_count: int,
    remaining_total_count: int,
    verification_status: str,
    verification_notes: str,
    remaining_findings: List[Dict[str, Any]],
    masked_categories: Dict[str, int],
    detection_engine: str,
) -> Dict[str, Any]:
    """Assemble a privacy-safe report dictionary."""
    return {
        "application": "PrivacyLens - Personal Data Leakage Detection & Prevention",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "original_filename": filename,
        "file_type": file_type.upper().lstrip("."),
        "detection_engine": detection_engine,
        "summary": {
            "total_detected_findings": total_detected,
            "findings_selected_for_masking": selected_count,
            "findings_successfully_masked": masked_count,
            "remaining_selected_findings": remaining_selected_count,
            "remaining_detectable_findings_total": remaining_total_count,
        },
        "risk_assessment": {
            "before_protection": {
                "score": risk_before.get("score", 0),
                "level": risk_before.get("level", "Unknown"),
                "explanation": risk_before.get("explanation", ""),
            },
            "after_protection": {
                "score": risk_after.get("score", 0),
                "level": risk_after.get("level", "Unknown"),
                "explanation": risk_after.get("explanation", ""),
            },
            "score_reduction": max(
                0, risk_before.get("score", 0) - risk_after.get("score", 0)
            ),
        },
        "verification": {
            "status": verification_status,
            "notes": verification_notes,
        },
        "masked_categories": masked_categories,
        "remaining_findings_preview": [
            {
                "category": f.get("category", "Unknown"),
                "masked_preview": f.get("masked_value", "****"),
                "severity": f.get("severity", "Medium"),
                "location": f.get("location", "Document"),
            }
            for f in remaining_findings
        ],
        "disclaimer": (
            "PrivacyLens performs automated detection on selectable text only (no OCR). "
            "Reports never contain raw sensitive values. Automated masking significantly "
            "reduces leakage risk, but users should perform a final manual review before sharing."
        ),
    }


def render_report_txt(report: Dict[str, Any]) -> str:
    """Render a clean, shareable plain-text Privacy Report."""
    lines = [
        "=" * 68,
        "PRIVACYLENS — PRIVACY PROTECTION & VERIFICATION REPORT",
        "=" * 68,
        f"Generated At       : {report['generated_at']}",
        f"Original Filename  : {report['original_filename']}",
        f"File Format        : {report['file_type']}",
        f"Detection Engine   : {report['detection_engine']}",
        "",
        "--- SCAN & REDACTION SUMMARY ---",
        f"Total Detected Findings           : {report['summary']['total_detected_findings']}",
        f"Findings Selected for Masking     : {report['summary']['findings_selected_for_masking']}",
        f"Findings Successfully Masked      : {report['summary']['findings_successfully_masked']}",
        f"Remaining Selected Findings       : {report['summary']['remaining_selected_findings']}",
        f"Remaining Detectable (All Types)  : {report['summary']['remaining_detectable_findings_total']}",
        "",
        "--- PRIVACY RISK SCORES ---",
        (
            f"Before Protection  : {report['risk_assessment']['before_protection']['score']}/100 "
            f"({report['risk_assessment']['before_protection']['level']})"
        ),
        (
            f"After Protection   : {report['risk_assessment']['after_protection']['score']}/100 "
            f"({report['risk_assessment']['after_protection']['level']})"
        ),
        f"Risk Reduction     : {report['risk_assessment']['score_reduction']} points",
        "",
        "--- VERIFICATION STATUS ---",
        f"Status : {report['verification']['status']}",
        f"Notes  : {report['verification']['notes']}",
        "",
        "--- MASKED CATEGORIES ---",
    ]

    masked_cats = report.get("masked_categories", {})
    if masked_cats:
        for cat, cnt in masked_cats.items():
            lines.append(f"  - {cat}: {cnt}")
    else:
        lines.append("  (None)")

    lines.append("")
    lines.append("--- REMAINING DETECTABLE FINDINGS (MASKED PREVIEW ONLY) ---")
    rem = report.get("remaining_findings_preview", [])
    if rem:
        for idx, item in enumerate(rem, 1):
            lines.append(
                f"  {idx}. [{item['severity']}] {item['category']} | "
                f"Preview: {item['masked_preview']} | Location: {item['location']}"
            )
    else:
        lines.append("  No detectable sensitive items remained during post-redaction re-scan.")

    lines.extend(
        [
            "",
            "--- LIMITATIONS & DISCLAIMER ---",
            report["disclaimer"],
            "=" * 68,
        ]
    )
    return "\n".join(lines)


def render_report_json(report: Dict[str, Any]) -> str:
    """Render structured JSON report."""
    return json.dumps(report, indent=2)
