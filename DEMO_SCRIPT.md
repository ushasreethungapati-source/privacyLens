# 🎬 PrivacyLens — YouTube Hackathon Demo Script (~2.5 – 3 Minutes)

**Team/Presenter Tip:** Record in 1080p with the browser zoomed to ~100–110% so the dark navy & cyan dashboard looks crisp. Keep the fictional `sample_document.pdf` (or `.txt`) ready.

---

### [0:00 – 0:20] Hook & Introduction (Show Dashboard)
> "Hi everyone! We are presenting **PrivacyLens – Personal Data Leakage Detection and Prevention** for the DevSprint 2027 Hackathon.  
> Every day, people accidentally share resumes, KYC forms, and invoices containing PAN numbers, Aadhaar numbers, bank details, phone numbers, and emails. Even worse, people often just draw black rectangles over PDFs—leaving the real text hidden underneath and copy-pasteable."

### [0:20 – 0:40] Dashboard Overview (Highlight KPI Cards & Security Pill)
> "Here is the **PrivacyLens** dashboard. All metrics—Documents Scanned, Sensitive Findings, High-Risk Documents, and Items Masked—come directly from a local SQLite database.  
> Notice our privacy-first guarantee: we **never** store document contents or raw sensitive values in SQLite—only anonymized counts and risk scores."

### [0:40 – 1:05] Upload & Scan Document (Go to *Scan & Protect* → Upload/Load Sample → Click *Scan Document*)
> "Let's test it with a completely fictional vendor onboarding PDF. PrivacyLens supports selectable-text PDFs, DOCX, and TXT files—and clearly rejects unsupported or scanned image-only PDFs since this prototype does not use OCR.  
> I'll click **Scan Document**. Behind the scenes, PyMuPDF extracts the text via a temporary file that is immediately deleted, and our engine scans it using **Microsoft Presidio** and custom Indian regex patterns."

### [1:05 – 1:30] Show Detected Findings & Risk Score (Scroll Risk Gauge & Findings List)
> "In under a second, PrivacyLens detects the Email, Indian Mobile Number, PAN, Aadhaar-like 12-digit number, Bank Account Number, and IFSC Code.  
> For every finding, we show a **masked preview**, its **location and surrounding context**, **severity**, and **why it's sensitive**.  
> Our transparent rule-based **Risk Engine** calculates a **High Risk** score with a full point breakdown—including bonus risk when a Bank Account Number and IFSC Code appear together."

### [1:30 – 1:55] Select Findings + Manual Entry (Toggle a checkbox, add `DEV-2027-ALPHA`, click *Protect Document*)
> "Users stay in full control: they can select or deselect individual items, use Select All, or even **manually add** a custom value like this internal project code `DEV-2027-ALPHA`.  
> Now I'll click **Protect Document**. For PDFs, PrivacyLens uses **PyMuPDF's true redaction (`apply_redactions`)**—permanently stripping the underlying text characters from the PDF instead of just covering them with a rectangle."

### [1:55 – 2:25] Post-Redaction Verification & Downloads (Show Before/After Gauges & Download Buttons)
> "Immediately after creating the protected copy, PrivacyLens **re-extracts and re-scans** the output to verify protection.  
> We can see the **Risk Score drop** from High Risk down to **Low Risk (0/100)**, along with an honest verification badge confirming no selected items remain. We also never claim 100% perfection if any findings remain.  
> Finally, the user can download the **Redacted PDF** (original file untouched) and a shareable **Privacy Report** in TXT or JSON."

### [2:25 – 2:45] Impact & Closing (Optional: briefly show downloaded redacted PDF / Scan History)
> "You can also view anonymized summaries in **Scan History**. With PrivacyLens, anyone can catch and permanently remove sensitive data in seconds before hitting send—reducing identity theft, phishing, and accidental data leaks.  
> Thank you for watching!"
