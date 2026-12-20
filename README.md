# 🛡️ PrivacyLens — Personal Data Leakage Detection and Prevention

> **DevSprint 2027 Hackathon Prototype**  
> Identify, score, permanently redact, and verify sensitive personal information inside documents **before** you share them.

---

## 📌 Problem Statement

Every day, students, employees, freelancers, and small businesses accidentally share resumes, KYC forms, invoices, and reports containing exposed personal data—such as **PAN numbers, Aadhaar-like IDs, bank account numbers, IFSC codes, phone numbers, and email addresses**. Once shared, this data cannot be pulled back, increasing the risk of identity theft, phishing, and financial fraud.

Most users also mistakenly try to "hide" PDF text by drawing black boxes over it, leaving the underlying text copy-pasteable and searchable.

## 💡 Proposed Solution

**PrivacyLens** is a privacy-first Python web application built with **Streamlit** that helps users sanitize documents in 5 simple steps:

1. **Upload** a selectable-text PDF, DOCX, or TXT document (with extension & size validation).
2. **Detect** sensitive personal data using **Microsoft Presidio** plus custom Indian identification regular expressions.
3. **Assess Risk** with a transparent, configurable 0–100 rule-based privacy risk score (Low / Medium / High).
4. **Review & Redact** selected findings (plus manually added values). PDFs use **PyMuPDF's true redaction (`apply_redactions`)** to permanently remove underlying text—not just cover it.
5. **Verify & Report** by re-extracting and re-scanning the redacted document, displaying an honest verification status, and offering downloadable redacted files plus Privacy Reports (TXT & JSON).

---

## 🧰 Technology Stack

| Layer | Technology |
|---|---|
| Frontend / Web App | Python + Streamlit |
| PDF Extraction & True Redaction | PyMuPDF (`fitz`) |
| Word Document Processing | `python-docx` |
| Entity Detection | Microsoft Presidio + Custom Indian Regex |
| Risk Scoring | Transparent Rule-Based Python Engine |
| Scan Summary Storage | SQLite (metadata, counts & risk scores **only**) |
| Visualization | Altair + Custom Cybersecurity CSS |

---

## ✨ Main Features

- **Modern Cybersecurity Dashboard**: Dark navy, white, and cyan interface showing **real** SQLite-backed metrics (no hardcoded stats).
- **Multi-Format Upload**: Supports selectable-text **PDF**, **DOCX**, and **TXT** (up to 15 MB).
- **Indian PII + General Detection**:
  - Email addresses
  - Indian mobile phone numbers (`+91` / 10-digit)
  - PAN numbers (`ABCDE1234F`)
  - Aadhaar-like 12-digit numbers
  - Bank account numbers (context-aware)
  - IFSC codes (`SBIN0001234`)
- **Masked Previews Only**: Never exposes full raw detected values in UI summaries, logs, reports, or SQLite.
- **Interactive Findings Review**: Select individual items, Select All, Deselect All, and manually add missed sensitive text.
- **True PDF Redaction**: Uses PyMuPDF `add_redact_annot()` + `apply_redactions()` to strip underlying text from the PDF content stream and clear document metadata.
- **Post-Redaction Verification**: Re-extracts text from the generated file, re-scans, and reports honestly whether any selected or unselected findings remain.
- **Privacy Report**: Downloadable TXT and JSON report with before/after risk scores, masked previews, counts, and verification status.
- **Data Security First**: Temporary processing files are deleted right after use. Original uploaded files are never overwritten. SQLite never stores document content or raw PII.

---

## 📁 Project Structure

```text
privacy lens/
├── app.py                     # Main Streamlit frontend & workflow controller
├── detector.py                # Presidio + custom Indian regex detection engine
├── document_processor.py      # PDF (PyMuPDF), DOCX (python-docx), TXT extraction
├── redactor.py                # True PDF redaction, DOCX & TXT masking
├── risk_engine.py             # Transparent rule-based 0–100 risk scoring
├── report_generator.py        # Privacy report builder (TXT & JSON)
├── database.py                # SQLite metadata storage (zero raw PII)
├── utils/
│   ├── __init__.py
│   └── helpers.py             # Masking previews, validation, temp file helpers
├── assets/
│   └── style.css              # Dark navy, white & cyan cybersecurity theme
├── sample_documents/
│   ├── generate_samples.py    # Generates fictional PDF & DOCX test files
│   ├── sample_document.txt    # Fictional TXT sample
│   ├── sample_document.pdf    # Fictional selectable-text PDF sample
│   └── sample_document.docx   # Fictional DOCX sample
├── requirements.txt
├── DEMO_SCRIPT.md             # Hackathon YouTube demo script
└── README.md
```

---

## ⚙️ Installation & Setup

### 1. Prerequisites
- Python **3.10+** (tested on Python 3.13)
- `pip`

### 2. Install Dependencies

```bash
pip install -r requirements.txt
```

*(Optional — for full Presidio spaCy NER person-name detection)*:
```bash
python -m spacy download en_core_web_sm
```

### 3. Generate Sample PDF & DOCX Files (Optional — already included)

```bash
python sample_documents/generate_samples.py
```

### 4. Run the Application

```bash
streamlit run app.py
```

Open the local URL displayed in your terminal (usually `http://localhost:8501`).

---

## ⚠️ Limitations (Honest Scope)

- **No OCR support**: Only selectable-text PDFs are supported. Scanned/image-based PDFs are detected and rejected gracefully with an explanation.
- **No 100% privacy guarantee**: Automated regex/NLP detection cannot guarantee catching every context-dependent secret or custom identifier. Always perform a quick manual review before sharing.
- **Embedded images**: Text redaction removes selectable text layers only; text baked inside images/charts is not inspected.
- **Context ambiguity**: Bank account numbers (9–18 digits) rely on nearby keywords to reduce false positives.

---

## 🚀 Future Enhancements

1. **OCR Integration** (e.g., Tesseract / PaddleOCR) for scanned PDFs and ID card images with pixel-level redaction.
2. **Batch Folder Scanning** for enterprise HR/finance teams.
3. **Additional Regional Formats** (Passport, Voter ID, Driving License, GSTIN, UPI IDs).
4. **Browser Extension / Email Plugin** to warn users automatically before attaching sensitive documents.
5. **Custom Organization Policy Profiles** for configurable masking templates and compliance exports.

---

*Built with fictional test data only. Do not commit real personal or banking records to any repository.*
