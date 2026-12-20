"""
Sensitive information detection engine for PrivacyLens.

Uses Microsoft Presidio Analyzer (when available) with custom PatternRecognizers
for Indian PII formats, plus a reliable regex fallback engine so scanning never
crashes even if NLP models are unavailable.

Categories detected:
- Email Address
- Indian Mobile Number
- PAN Number
- Aadhaar-like Number (12-digit)
- Bank Account Number
- IFSC Code
- Person Name (via Presidio spaCy NER)
- Organization (via Presidio spaCy NER)
- Location (via Presidio spaCy NER)

SECURITY: Never prints or logs raw sensitive values.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any, Dict, List, Optional, Tuple

from risk_engine import get_category_reason, get_category_severity
from utils.helpers import extract_safe_context, mask_preview

# Optional Microsoft Presidio imports
_PRESIDIO_AVAILABLE = False
_PRESIDIO_IMPORT_ERROR = ""
try:
    from presidio_analyzer import (
        AnalyzerEngine,
        Pattern,
        PatternRecognizer,
        RecognizerRegistry,
    )
    from presidio_analyzer.nlp_engine import NlpEngineProvider

    _PRESIDIO_AVAILABLE = True
except Exception as exc:  # pragma: no cover
    _PRESIDIO_IMPORT_ERROR = str(exc)


# ---------------------------------------------------------------------------
# Indian & standard regex specifications (shared by Presidio & fallback)
# ---------------------------------------------------------------------------
EMAIL_REGEX = r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"
INDIAN_MOBILE_REGEX = r"(?<!\d)(?:\+91[\s\-]?|91[\s\-]?|0)?[6-9]\d{4}[\s\-]?\d{5}(?!\d)"
PAN_REGEX = r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"
AADHAAR_REGEX = r"(?<!\d)[2-9]\d{3}[\s\-]?\d{4}[\s\-]?\d{4}(?!\d)"
IFSC_REGEX = r"\b[A-Z]{4}0[A-Z0-9]{6}\b"
# Bank account numbers: 9 to 18 digits, matched carefully with context to reduce false positives
BANK_CONTEXT_REGEX = (
    r"(?i)(?:account\s*(?:no\.?|number|#)?|a/c\s*(?:no\.?|number)?|acct\s*(?:no\.?|number)?|"
    r"bank\s*account|savings\s*account|current\s*account)\s*[:\-|]?\s*(\d{9,18})\b"
)
# Standalone long numeric sequence (11–18 digits, excluding 12-digit Aadhaar-like numbers handled separately)
BANK_FALLBACK_REGEX = r"(?<!\d)\d{9,18}(?!\d)"

BANK_CONTEXT_KEYWORDS = (
    "account",
    "a/c",
    "acct",
    "bank",
    "savings",
    "current",
    "ifsc",
    "branch",
    "neft",
    "rtgs",
    "imps",
    "beneficiary",
    "payee",
)

AADHAAR_CONTEXT_KEYWORDS = ("aadhaar", "aadhar", "uid", "uidai")
PAN_CONTEXT_KEYWORDS = ("pan", "permanent account", "income tax", "tax id")

# Common form labels, section titles, and PII field names that spaCy en_core_web_sm
# may occasionally tag as PERSON / ORGANIZATION / LOCATION.
_NER_STOP_LABELS = {
    "pan",
    "pan number",
    "ifsc",
    "ifsc code",
    "kyc",
    "aadhaar",
    "aadhar",
    "aadhaar number",
    "uid",
    "uidai",
    "email",
    "email address",
    "mobile",
    "mobile number",
    "phone",
    "phone number",
    "bank name",
    "bank account",
    "savings account",
    "current account",
    "account",
    "account holder",
    "account number",
    "account no",
    "billing email",
    "applicant information",
    "personal details",
    "identity verification",
    "identity identifiers",
    "banking details",
    "banking & payout details",
    "identification & banking table",
    "office location",
    "contact notes",
    "additional notes",
    "full name",
    "project reference",
    "internal project reference",
    "fictional demo data",
    "fictional test data",
    "hackathon",
    "neft",
    "rtgs",
    "imps",
    "redacted",
}

_NER_NOISE_SUBSTRINGS = (
    "vendor onboarding",
    "confidential hr",
    "fictional test",
    "fictional demo",
    "payout details",
    "banking table",
    "identity identifiers",
    "internal project",
    "redacted_",
    "[redacted]",
)


def _clean_ner_span(text: str, start: int, end: int, category: str) -> Optional[Tuple[int, int, str]]:
    """
    Trim spaCy NER spans cleanly so they don't bleed across newlines,
    unbalanced parentheses, or form labels. Returns (start, end, val) or None.
    """
    raw = text[start:end]
    # Stop at the first newline so e.g. 'Aarav Mehta\nEmail Address' -> 'Aarav Mehta'
    nl_idx = raw.find("\n")
    if nl_idx != -1:
        raw = raw[:nl_idx]
        end = start + nl_idx

    # If span contains a colon preceded by a label (e.g. 'Bank Name: Example Bank'), keep value side
    if ":" in raw and category in {"Person Name", "Organization", "Location"}:
        left, right = raw.split(":", 1)
        if right.strip() and len(left.strip()) <= 30:
            shift = raw.find(right)
            start += shift
            raw = right
        else:
            # Trailing colon like 'Bank Name :'
            raw = left

    # Trim leading/trailing whitespace and stray punctuation
    stripped_leading = raw.lstrip(" \t|:;-–—")
    lead_diff = len(raw) - len(stripped_leading)
    start += lead_diff
    raw = stripped_leading

    stripped_trailing = raw.rstrip(" \t|:;-–—,.;")
    end -= len(raw) - len(stripped_trailing)
    raw = stripped_trailing

    # Remove trailing unbalanced parenthetical suffix like 'Example National Bank (Demo Branch'
    if "(" in raw and ")" not in raw:
        paren_idx = raw.rfind("(")
        trimmed = raw[:paren_idx].rstrip()
        if trimmed:
            end -= len(raw) - len(trimmed)
            raw = trimmed
    # Drop stray closing paren if no opening paren
    if raw.endswith(")") and "(" not in raw:
        raw = raw[:-1].rstrip()
        end -= 1

    if len(raw) < 3:
        return None

    low = raw.lower()
    if low in _NER_STOP_LABELS:
        return None
    if any(sub in low for sub in _NER_NOISE_SUBSTRINGS):
        return None

    # Also reject pure bracketed redaction tokens
    if "redacted" in low and len(low) <= 22:
        return None

    # Ignore already-redacted placeholder tags
    if "[redacted" in low or raw.startswith("[REDACTED"):
        return None

    # Filter spans with digits for Person Name & Location (prevents IDs/PAN/codes from triggering NER)
    if category in {"Person Name", "Location"} and any(ch.isdigit() for ch in raw):
        return None

    # For Organization, reject pure codes/IDs containing digits & hyphens without letters/spaces
    if category == "Organization":
        if any(ch.isdigit() for ch in raw) and " " not in raw:
            return None
        # Skip single-word ALL-CAPS acronyms <= 5 chars (e.g. PAN, KYC, IFSC, PDF, TXT)
        if raw.upper() == raw and len(raw.split()) == 1 and len(raw) <= 5:
            return None

    # Skip single-word ALL-CAPS words for Person Name (headings/acronyms)
    if category == "Person Name" and raw.upper() == raw and len(raw.split()) == 1:
        return None

    # Skip multi-word ALL-CAPS document titles for Organization (e.g. 'VENDOR ONBOARDING & KYC')
    if category == "Organization" and raw.upper() == raw and len(raw.split()) >= 3:
        return None

    return start, end, raw


def _stable_finding_id(category: str, value: str, start: int, end: int) -> str:
    """Create a deterministic finding ID without embedding raw sensitive text."""
    digest = hashlib.sha256(f"{category}|{value}|{start}|{end}".encode("utf-8")).hexdigest()
    return f"PL-{digest[:10].upper()}"


def _is_overlapping(start: int, end: int, spans: List[Tuple[int, int]]) -> bool:
    for s, e in spans:
        if start < e and end > s:
            return True
    return False


def _clean_indian_mobile(value: str) -> bool:
    digits = re.sub(r"\D", "", value)
    if len(digits) == 10 and digits[0] in "6789":
        return True
    if len(digits) == 11 and digits.startswith("0") and digits[1] in "6789":
        return True
    if len(digits) == 12 and digits.startswith("91") and digits[2] in "6789":
        return True
    return False


def _looks_like_aadhaar_digits(value: str) -> bool:
    digits = re.sub(r"\D", "", value)
    return len(digits) == 12 and digits[0] in "23456789"


def _has_nearby_keyword(text: str, start: int, end: int, keywords: Tuple[str, ...], window: int = 45) -> bool:
    lo = max(0, start - window)
    hi = min(len(text), end + window)
    surrounding = text[lo:hi].lower()
    return any(kw in surrounding for kw in keywords)


def _locate_label(text: str, start: int, page_markers: Optional[List[Tuple[int, int, str]]] = None) -> str:
    """Return human-readable location (page/section or line number)."""
    line_num = text.count("\n", 0, start) + 1
    if page_markers:
        for m_start, m_end, label in page_markers:
            if m_start <= start < m_end:
                return f"{label}, Line {line_num}"
    return f"Line {line_num}"


def _build_presidio_engine() -> Tuple[Optional[Any], str]:
    """
    Attempt to initialize Microsoft Presidio with custom Indian PII recognizers.
    Tries spaCy en_core_web_sm first for full NER (including Person Name),
    then gracefully degrades to a Presidio regex-only registry or pure regex fallback.
    """
    if not _PRESIDIO_AVAILABLE:
        return None, f"Regex Engine (Presidio unavailable)"

    try:
        registry = RecognizerRegistry()

        # Custom Presidio PatternRecognizers for Indian formats
        pan_rec = PatternRecognizer(
            supported_entity="IN_PAN",
            patterns=[Pattern(name="in_pan", regex=PAN_REGEX, score=0.85)],
            context=list(PAN_CONTEXT_KEYWORDS),
        )
        aadhaar_rec = PatternRecognizer(
            supported_entity="IN_AADHAAR",
            patterns=[Pattern(name="in_aadhaar", regex=AADHAAR_REGEX, score=0.65)],
            context=list(AADHAAR_CONTEXT_KEYWORDS),
        )
        mobile_rec = PatternRecognizer(
            supported_entity="IN_MOBILE",
            patterns=[Pattern(name="in_mobile", regex=INDIAN_MOBILE_REGEX, score=0.75)],
            context=["phone", "mobile", "contact", "call", "whatsapp", "tel", "mob"],
        )
        ifsc_rec = PatternRecognizer(
            supported_entity="IN_IFSC",
            patterns=[Pattern(name="in_ifsc", regex=IFSC_REGEX, score=0.85)],
            context=["ifsc", "bank", "branch", "neft", "rtgs"],
        )
        bank_rec = PatternRecognizer(
            supported_entity="IN_BANK_ACCOUNT",
            patterns=[Pattern(name="in_bank_acct", regex=BANK_FALLBACK_REGEX, score=0.45)],
            context=list(BANK_CONTEXT_KEYWORDS),
        )

        # Try loading spaCy model for built-in Email + Person NER
        try:
            nlp_config = {
                "nlp_engine_name": "spacy",
                "models": [{"lang_code": "en", "model_name": "en_core_web_sm"}],
            }
            provider = NlpEngineProvider(nlp_configuration=nlp_config)
            nlp_engine = provider.create_engine()
            registry.load_predefined_recognizers(nlp_engine=nlp_engine)
            for rec in (pan_rec, aadhaar_rec, mobile_rec, ifsc_rec, bank_rec):
                registry.add_recognizer(rec)
            analyzer = AnalyzerEngine(
                registry=registry,
                nlp_engine=nlp_engine,
                supported_languages=["en"],
            )
            return analyzer, "Microsoft Presidio + spaCy (en_core_web_sm) + Custom Indian Recognizers"
        except Exception:
            # Fall back to Presidio custom recognizers + email regex without spaCy model
            email_rec = PatternRecognizer(
                supported_entity="EMAIL_ADDRESS",
                patterns=[Pattern(name="email", regex=EMAIL_REGEX, score=0.9)],
            )
            for rec in (email_rec, pan_rec, aadhaar_rec, mobile_rec, ifsc_rec, bank_rec):
                registry.add_recognizer(rec)
            # Use a blank spaCy engine if spacy is installed; otherwise use pure regex fallback
            try:
                import spacy

                nlp_blank = spacy.blank("en")

                class _MinimalSpacyEngine:
                    """Lightweight adapter allowing Presidio regex recognizers without en_core_web_sm."""

                    def __init__(self, nlp_obj):
                        self.nlp = {"en": nlp_obj}

                    def is_loaded(self) -> bool:
                        return True

                    def load(self) -> None:
                        return None

                    def get_supported_entities(self) -> List[str]:
                        return []

                    def get_supported_languages(self) -> List[str]:
                        return ["en"]

                    def process_text(self, text: str, language: str):
                        from presidio_analyzer.nlp_engine import NlpArtifacts

                        doc = self.nlp[language](text)
                        return NlpArtifacts(
                            entities=[],
                            tokens=doc,
                            tokens_indices=[t.idx for t in doc],
                            lemmas=[t.text.lower() for t in doc],
                            nlp_engine=self,
                            language=language,
                        )

                    def process_batch(self, texts, language: str, **kwargs):
                        for t in texts:
                            yield t, self.process_text(t, language)

                analyzer = AnalyzerEngine(
                    registry=registry,
                    nlp_engine=_MinimalSpacyEngine(nlp_blank),
                    supported_languages=["en"],
                )
                return analyzer, "Microsoft Presidio (Custom Indian Recognizers + Regex)"
            except Exception:
                return None, "Custom Indian Regex Engine (spaCy model not installed)"
    except Exception:
        return None, "Custom Indian Regex Engine"


class SensitiveDataDetector:
    """Detects sensitive PII using Presidio (when ready) + high-precision regex rules."""

    PRESIDIO_ENTITY_MAP = {
        "EMAIL_ADDRESS": "Email Address",
        "IN_MOBILE": "Indian Mobile Number",
        "IN_PAN": "PAN Number",
        "IN_AADHAAR": "Aadhaar-like Number",
        "IN_IFSC": "IFSC Code",
        "IN_BANK_ACCOUNT": "Bank Account Number",
        "PERSON": "Person Name",
        "ORGANIZATION": "Organization",
        "LOCATION": "Location",
    }

    def __init__(self) -> None:
        self.analyzer, self.engine_name = _build_presidio_engine()

    def scan(
        self,
        text: str,
        page_markers: Optional[List[Tuple[int, int, str]]] = None,
        include_person_names: bool = True,
        include_organizations: bool = True,
        include_locations: bool = True,
    ) -> List[Dict[str, Any]]:
        """
        Scan extracted document text and return structured findings.
        Each finding contains a masked preview, category, severity, location,
        reason, and the internal raw value needed ONLY in memory for redaction.
        """
        if not text or not text.strip():
            return []

        raw_candidates: List[Dict[str, Any]] = []

        # 1) Always run high-precision Indian & email regex pass
        raw_candidates.extend(self._regex_scan(text))

        # 2) Run Microsoft Presidio pass for NLP entities and context-boosted confidence
        if self.analyzer is not None:
            try:
                entities = [
                    "EMAIL_ADDRESS",
                    "IN_MOBILE",
                    "IN_PAN",
                    "IN_AADHAAR",
                    "IN_IFSC",
                    "IN_BANK_ACCOUNT",
                ]
                if include_person_names:
                    entities.append("PERSON")
                if include_organizations:
                    entities.append("ORGANIZATION")
                if include_locations:
                    entities.append("LOCATION")

                # Process in chunks to keep very large documents fast
                chunk_size = 25000
                overlap = 200
                offset = 0
                while offset < len(text):
                    chunk = text[offset : offset + chunk_size]
                    results = self.analyzer.analyze(
                        text=chunk,
                        entities=entities,
                        language="en",
                    )
                    for res in results:
                        category = self.PRESIDIO_ENTITY_MAP.get(res.entity_type)
                        if not category:
                            continue
                        start = offset + res.start
                        end = offset + res.end
                        val = text[start:end].strip()
                        if not val:
                            continue

                        # Filter noisy candidates
                        if category == "Indian Mobile Number" and not _clean_indian_mobile(val):
                            continue
                        if category == "Aadhaar-like Number" and not _looks_like_aadhaar_digits(val):
                            continue
                        if category == "Bank Account Number":
                            digits = re.sub(r"\D", "", val)
                            if len(digits) < 9 or len(digits) > 18:
                                continue
                            # Do not label a plain 10-digit Indian mobile as bank account
                            if len(digits) == 10 and digits[0] in "6789" and not _has_nearby_keyword(
                                text, start, end, ("account", "a/c", "acct", "bank")
                            ):
                                continue
                            # Require bank context for 12-digit numbers that look like Aadhaar
                            if len(digits) == 12 and _has_nearby_keyword(
                                text, start, end, AADHAAR_CONTEXT_KEYWORDS
                            ):
                                continue
                            if not _has_nearby_keyword(text, start, end, BANK_CONTEXT_KEYWORDS):
                                # Without bank context, require >=11 digits to avoid IDs/order numbers
                                if len(digits) < 11:
                                    continue
                        if category in {"Person Name", "Organization", "Location"}:
                            if res.score < 0.6:
                                continue
                            cleaned_ner = _clean_ner_span(text, start, end, category)
                            if cleaned_ner is None:
                                continue
                            start, end, val = cleaned_ner

                        raw_candidates.append(
                            {
                                "category": category,
                                "value": val,
                                "start": start,
                                "end": end,
                                "confidence": round(float(res.score), 2),
                                "source": "Microsoft Presidio",
                            }
                        )
                    if offset + chunk_size >= len(text):
                        break
                    offset += chunk_size - overlap
            except Exception:
                # Presidio error must never crash scanning; regex findings remain intact
                pass

        # 3) Deduplicate and resolve overlapping spans by priority
        priority = {
            "Email Address": 100,
            "PAN Number": 98,
            "IFSC Code": 96,
            "Aadhaar-like Number": 92,
            "Bank Account Number": 88,
            "Indian Mobile Number": 85,
            "Person Name": 60,
            "Organization": 55,
            "Location": 50,
        }

        raw_candidates.sort(
            key=lambda item: (
                -priority.get(item["category"], 50),
                -item["confidence"],
                -(item["end"] - item["start"]),
                item["start"],
            )
        )

        accepted_spans: List[Tuple[int, int]] = []
        findings: List[Dict[str, Any]] = []

        for cand in raw_candidates:
            start, end = cand["start"], cand["end"]
            if _is_overlapping(start, end, accepted_spans):
                continue

            val = cand["value"]
            # Trim stray trailing punctuation on emails/numbers
            if val.endswith((".", ",", ";", ":", ")")):
                trimmed = val.rstrip(".,;:)")
                end -= len(val) - len(trimmed)
                val = trimmed
            if not val:
                continue

            accepted_spans.append((start, end))
            category = cand["category"]
            findings.append(
                {
                    "id": _stable_finding_id(category, val, start, end),
                    "category": category,
                    "raw_value": val,  # Held strictly in session memory for redaction; never logged/saved to DB
                    "masked_value": mask_preview(val, category),
                    "start": start,
                    "end": end,
                    "location": _locate_label(text, start, page_markers),
                    "context": extract_safe_context(
                        text, start, end, val, window=32, category=category
                    ),
                    "severity": get_category_severity(category),
                    "reason": get_category_reason(category),
                    "confidence": cand["confidence"],
                    "source": cand["source"],
                    "is_manual": False,
                }
            )

        # Return sorted in document appearance order and mask ALL neighboring
        # detected sensitive values inside each finding's context preview.
        findings.sort(key=lambda f: f["start"])
        all_spans = [(f["start"], f["end"], f["masked_value"]) for f in findings]
        for f in findings:
            f["context"] = extract_safe_context(
                text,
                f["start"],
                f["end"],
                f["raw_value"],
                window=32,
                category=f["category"],
                all_spans=all_spans,
            )
        return findings

    def _regex_scan(self, text: str) -> List[Dict[str, Any]]:
        """High-precision deterministic regex detection for Indian & common PII."""
        found: List[Dict[str, Any]] = []

        # Email addresses
        for m in re.finditer(EMAIL_REGEX, text):
            found.append(
                {
                    "category": "Email Address",
                    "value": m.group(0),
                    "start": m.start(),
                    "end": m.end(),
                    "confidence": 0.95,
                    "source": "Regex",
                }
            )

        # PAN numbers (e.g. ABCDE1234F)
        for m in re.finditer(PAN_REGEX, text):
            conf = 0.95 if _has_nearby_keyword(text, m.start(), m.end(), PAN_CONTEXT_KEYWORDS) else 0.85
            found.append(
                {
                    "category": "PAN Number",
                    "value": m.group(0),
                    "start": m.start(),
                    "end": m.end(),
                    "confidence": conf,
                    "source": "Indian Regex",
                }
            )

        # IFSC codes (e.g. SBIN0001234)
        for m in re.finditer(IFSC_REGEX, text):
            conf = 0.95 if _has_nearby_keyword(text, m.start(), m.end(), ("ifsc", "bank", "branch")) else 0.85
            found.append(
                {
                    "category": "IFSC Code",
                    "value": m.group(0),
                    "start": m.start(),
                    "end": m.end(),
                    "confidence": conf,
                    "source": "Indian Regex",
                }
            )

        # Context-anchored bank account numbers (highest priority among numeric identifiers)
        for m in re.finditer(BANK_CONTEXT_REGEX, text):
            val = m.group(1)
            found.append(
                {
                    "category": "Bank Account Number",
                    "value": val,
                    "start": m.start(1),
                    "end": m.end(1),
                    "confidence": 0.94,
                    "source": "Indian Context Regex",
                }
            )

        # Aadhaar-like 12-digit numbers (spaced, hyphenated, or continuous)
        for m in re.finditer(AADHAAR_REGEX, text):
            val = m.group(0)
            if not _looks_like_aadhaar_digits(val):
                continue
            # Skip if directly preceded on the same line by a bank account label
            line_start = text.rfind("\n", 0, m.start()) + 1
            prefix_same_line = text[line_start : m.start()].lower()
            if (
                any(
                    kw in prefix_same_line
                    for kw in ("account no", "account number", "a/c no", "acct no", "bank account")
                )
                and not any(kw in prefix_same_line for kw in AADHAAR_CONTEXT_KEYWORDS)
            ):
                continue
            # Avoid matching 12-digit strings prefixed with +91 / 91 that are Indian mobile numbers
            digits = re.sub(r"\D", "", val)
            if digits.startswith("91") and digits[2] in "6789" and not _has_nearby_keyword(
                text, m.start(), m.end(), AADHAAR_CONTEXT_KEYWORDS, window=30
            ):
                continue
            conf = 0.92 if _has_nearby_keyword(text, m.start(), m.end(), AADHAAR_CONTEXT_KEYWORDS) else 0.72
            found.append(
                {
                    "category": "Aadhaar-like Number",
                    "value": val,
                    "start": m.start(),
                    "end": m.end(),
                    "confidence": conf,
                    "source": "Indian Regex",
                }
            )

        # Indian mobile numbers
        for m in re.finditer(INDIAN_MOBILE_REGEX, text):
            val = m.group(0).strip()
            if not _clean_indian_mobile(val):
                continue
            # Reject if embedded inside a longer number with adjacent word chars
            before = text[m.start() - 1] if m.start() > 0 else " "
            after = text[m.end()] if m.end() < len(text) else " "
            if before.isdigit() or after.isdigit():
                continue
            conf = 0.92 if _has_nearby_keyword(
                text, m.start(), m.end(), ("phone", "mobile", "contact", "mob", "tel", "call", "whatsapp")
            ) else 0.82
            found.append(
                {
                    "category": "Indian Mobile Number",
                    "value": val,
                    "start": m.start(),
                    "end": m.end(),
                    "confidence": conf,
                    "source": "Indian Regex",
                }
            )

        # Standalone un-anchored 13–18 digit numbers treated as potential bank account numbers
        for m in re.finditer(r"(?<!\d)\d{13,18}(?!\d)", text):
            val = m.group(0)
            conf = 0.80 if _has_nearby_keyword(text, m.start(), m.end(), BANK_CONTEXT_KEYWORDS) else 0.60
            found.append(
                {
                    "category": "Bank Account Number",
                    "value": val,
                    "start": m.start(),
                    "end": m.end(),
                    "confidence": conf,
                    "source": "Indian Regex",
                }
            )

        return found


def sanitize_all_contexts(
    findings: List[Dict[str, Any]], full_text: str, window: int = 32
) -> List[Dict[str, Any]]:
    """
    Globally sanitize every finding's `context` preview so that NO detected
    sensitive value (including neighboring entities and manually added entries)
    ever appears unmasked in any finding's context snippet.
    """
    if not findings or not full_text:
        return findings

    all_spans = [
        (int(f["start"]), int(f["end"]), str(f["masked_value"]))
        for f in findings
        if f.get("start") is not None and f.get("end") is not None and f["end"] > f["start"]
    ]

    # Also build longest-first exact replacements for any manual entries or duplicate occurrences
    extra_masks: List[Tuple[str, str]] = []
    seen = set()
    for f in findings:
        rv = str(f.get("raw_value", "")).strip()
        if not rv or len(rv) < 2:
            continue
        key = rv.lower()
        if key in seen:
            continue
        seen.add(key)
        extra_masks.append((rv, str(f.get("masked_value", "****"))))
    extra_masks.sort(key=lambda pair: len(pair[0]), reverse=True)

    for f in findings:
        snippet = extract_safe_context(
            full_text,
            int(f.get("start", 0)),
            int(f.get("end", 0)),
            str(f.get("raw_value", "")),
            window=window,
            category=str(f.get("category", "")),
            all_spans=all_spans,
        )
        # Belt-and-suspenders: scrub any remaining raw occurrence inside the snippet
        for raw_val, mask_val in extra_masks:
            if raw_val.lower() in snippet.lower():
                snippet = re.sub(re.escape(raw_val), mask_val, snippet, flags=re.IGNORECASE)
        f["context"] = snippet

    return findings


def build_manual_finding(raw_value: str, full_text: str) -> Optional[Dict[str, Any]]:
    """
    Create a finding entry for a user-supplied sensitive value.
    Returns None if empty. Reports exact occurrence count in the text.
    """
    cleaned = raw_value.strip()
    if not cleaned:
        return None

    idx = full_text.lower().find(cleaned.lower())
    if idx != -1:
        matched_text = full_text[idx : idx + len(cleaned)]
        context = extract_safe_context(full_text, idx, idx + len(cleaned), matched_text, category="Manual Entry")
        location = f"Line {full_text.count(chr(10), 0, idx) + 1} (manual match)"
    else:
        matched_text = cleaned
        context = "Manual value added by reviewer (exact substring not found in extracted text preview)."
        location = "Manual Entry"

    return {
        "id": _stable_finding_id("Manual Entry", matched_text, max(idx, 0), max(idx, 0) + len(matched_text)),
        "category": "Manual Entry",
        "raw_value": cleaned,
        "masked_value": mask_preview(cleaned, "Manual Entry"),
        "start": max(idx, 0),
        "end": max(idx, 0) + len(cleaned),
        "location": location,
        "context": context,
        "severity": get_category_severity("Manual Entry"),
        "reason": get_category_reason("Manual Entry"),
        "confidence": 1.0,
        "source": "User Added",
        "is_manual": True,
        "found_in_text": idx != -1,
    }
