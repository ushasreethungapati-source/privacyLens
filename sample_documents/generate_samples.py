"""
Generate fictional PDF and DOCX sample documents for PrivacyLens testing.

All personal, identity, and banking values are 100% fictional test placeholders.
"""

from __future__ import annotations

from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent


def generate_pdf(output_path: Path) -> None:
    try:
        import pymupdf as fitz  # PyMuPDF
    except ImportError:
        import fitz

    doc = fitz.open()
    page = doc.new_page(width=595, height=842)  # A4

    lines = [
        (16, True, "VENDOR ONBOARDING & KYC SUMMARY (FICTIONAL DEMO DATA)"),
        (10, False, "Notice: Completely fictional records for PrivacyLens testing."),
        (10, False, ""),
        (12, True, "1. Applicant Details"),
        (11, False, "Full Name: Aarav Mehta"),
        (11, False, "Email Address: aarav.mehta.demo@example.com"),
        (11, False, "Indian Mobile: +91 98765 43210"),
        (11, False, "Location: Bengaluru, Karnataka, India"),
        (11, False, ""),
        (12, True, "2. Identity Identifiers"),
        (11, False, "PAN Number: ABCDE1234F"),
        (11, False, "Aadhaar-like Test Number: 2345 6789 0123"),
        (11, False, ""),
        (12, True, "3. Banking Details"),
        (11, False, "Bank Name: Example National Bank (Demo)"),
        (11, False, "Bank Account Number: 123456789012345"),
        (11, False, "IFSC Code: SBIN0001234"),
        (11, False, ""),
        (12, True, "4. Contact Notes"),
        (11, False, "Billing Email: billing.test@example.org"),
        (11, False, "Alternate Mobile: 9123456789"),
        (11, False, "Project Reference: DEV-2027-ALPHA"),
    ]

    y = 65
    for size, is_bold, text in lines:
        if text:
            page.insert_text(
                (50, y),
                text,
                fontsize=size,
                fontname="hebo" if is_bold else "helv",
                color=(0.05, 0.12, 0.24) if is_bold else (0.15, 0.20, 0.28),
            )
        y += size + 9

    doc.save(str(output_path))
    doc.close()


def generate_docx(output_path: Path) -> None:
    from docx import Document

    doc = Document()
    doc.add_heading("Vendor Onboarding & KYC Form (Fictional Test Data)", level=1)
    doc.add_paragraph(
        "Notice: All entries below are completely fictional placeholders created for "
        "testing PrivacyLens."
    )

    doc.add_heading("1. Personal Details", level=2)
    doc.add_paragraph("Full Name: Aarav Mehta")
    doc.add_paragraph("Email Address: aarav.mehta.demo@example.com")
    doc.add_paragraph("Mobile Number: +91 98765 43210")
    doc.add_paragraph("Organization: Horizon Fintech Solutions Pvt Ltd")
    doc.add_paragraph("Location: Bengaluru, Karnataka, India")

    doc.add_heading("2. Identification & Banking Table", level=2)
    table = doc.add_table(rows=5, cols=2)
    table.style = "Light Grid Accent 1"
    rows = [
        ("PAN Number", "ABCDE1234F"),
        ("Aadhaar-like Test Number", "2345 6789 0123"),
        ("Bank Account Number", "123456789012345"),
        ("IFSC Code", "SBIN0001234"),
        ("Billing Email", "billing.test@example.org"),
    ]
    for i, (k, v) in enumerate(rows):
        table.cell(i, 0).text = k
        table.cell(i, 1).text = v

    doc.add_paragraph("")
    doc.add_paragraph("Internal Project Reference: DEV-2027-ALPHA")
    doc.save(str(output_path))


if __name__ == "__main__":
    generate_pdf(BASE_DIR / "sample_document.pdf")
    generate_docx(BASE_DIR / "sample_document.docx")
    print("Generated sample_document.pdf and sample_document.docx")
