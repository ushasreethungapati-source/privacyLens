"""
PrivacyLens — Personal Data Leakage Detection & Prevention

Main Streamlit application integrating:
- Professional cybersecurity dashboard backed by SQLite (metadata only, zero raw PII)
- Strictly isolated demonstration data mode (never mixed with actual user scans)
- Document upload & validation (selectable-text PDF, DOCX, TXT)
- Microsoft Presidio + spaCy NER + custom Indian regex sensitive data detection
- Transparent, configurable rule-based privacy risk scoring
- Interactive findings review + manual sensitive entry addition
- True PDF redaction (PyMuPDF), DOCX & TXT masking
- Post-redaction verification re-scan
- Downloadable redacted document + Privacy Report (TXT & JSON)
"""

from __future__ import annotations

import html
from pathlib import Path
from typing import Any, Dict, List

import altair as alt
import pandas as pd
import streamlit as st

from database import PrivacyLensDB
from detector import SensitiveDataDetector, build_manual_finding, sanitize_all_contexts
from document_processor import ExtractedDocument, extract_text_from_bytes
from redactor import RedactionResult, redact_document
from report_generator import (
    build_report_data,
    render_report_json,
    render_report_txt,
)
from risk_engine import (
    DEFAULT_THRESHOLDS,
    DEFAULT_WEIGHTS,
    calculate_risk_score,
)
from utils.helpers import (
    MAX_FILE_SIZE_MB,
    create_temp_file,
    format_file_size,
    get_file_extension,
    make_protected_filename,
    safe_delete_file,
    validate_upload,
)

# ---------------------------------------------------------------------------
# Paths & Constants
# ---------------------------------------------------------------------------
BASE_DIR = Path(__file__).resolve().parent
CSS_PATH = BASE_DIR / "assets" / "style.css"
SAMPLE_DIR = BASE_DIR / "sample_documents"
TAGLINE = "Personal Data Leakage Detection & Prevention"

SHIELD_SVG = (
    '<svg width="24" height="24" viewBox="0 0 24 24" fill="none" '
    'xmlns="http://www.w3.org/2000/svg" style="flex-shrink:0;">'
    '<path d="M12 2L4 5.5V11.2C4 16.2 7.4 20.8 12 22C16.6 20.8 20 16.2 20 11.2V5.5L12 2Z" '
    'fill="#0E2A47" stroke="#22D3EE" stroke-width="1.8" stroke-linejoin="round"/>'
    '<circle cx="12" cy="11" r="2.8" stroke="#22D3EE" stroke-width="1.6"/>'
    '<path d="M14.1 13.1L16 15" stroke="#22D3EE" stroke-width="1.6" stroke-linecap="round"/>'
    '</svg>'
)

st.set_page_config(
    page_title=f"PrivacyLens — {TAGLINE}",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)


def load_css() -> None:
    if CSS_PATH.exists():
        st.markdown(
            f"<style>{CSS_PATH.read_text(encoding='utf-8')}</style>",
            unsafe_allow_html=True,
        )


def get_db() -> PrivacyLensDB:
    # Return a fresh lightweight wrapper (connections are opened/closed per call)
    # so live Streamlit reloads never hold a stale cached PrivacyLensDB instance.
    return PrivacyLensDB()


@st.cache_resource
def get_detector() -> SensitiveDataDetector:
    return SensitiveDataDetector()


def init_session_state() -> None:
    defaults: Dict[str, Any] = {
        "nav_page": "Dashboard",
        "dashboard_view_mode": "Actual Scans",
        "uploaded_bytes": None,
        "uploaded_name": None,
        "uploaded_size": 0,
        "extracted_doc": None,
        "findings": [],
        "selected_ids": {},
        "risk_before": None,
        "scan_id": None,
        "redaction_result": None,
        "verification": None,
        "report_data": None,
        "temp_files": [],
        "thresholds": dict(DEFAULT_THRESHOLDS),
        "include_ner_entities": True,
        "last_file_signature": None,
    }
    for key, val in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = val


def cleanup_temp_files() -> None:
    for path in st.session_state.get("temp_files", []):
        safe_delete_file(path)
    st.session_state["temp_files"] = []


def reset_scan_results() -> None:
    st.session_state["extracted_doc"] = None
    st.session_state["findings"] = []
    st.session_state["selected_ids"] = {}
    st.session_state["risk_before"] = None
    st.session_state["scan_id"] = None
    st.session_state["redaction_result"] = None
    st.session_state["verification"] = None
    st.session_state["report_data"] = None
    cleanup_temp_files()


def severity_badge_html(severity: str) -> str:
    cls_map = {
        "Critical": "pl-badge-critical",
        "High": "pl-badge-high",
        "Medium": "pl-badge-medium",
        "Low": "pl-badge-low",
    }
    cls = cls_map.get(severity, "pl-badge-cyan")
    return f'<span class="pl-badge {cls}">{html.escape(severity)}</span>'


def risk_level_badge_html(level: str) -> str:
    if level == "High Risk":
        cls = "pl-badge-critical"
    elif level == "Medium Risk":
        cls = "pl-badge-medium"
    else:
        cls = "pl-badge-low"
    return f'<span class="pl-badge {cls}">{html.escape(level)}</span>'


def status_badge_html(status: str) -> str:
    low = (status or "").lower()
    if low.startswith("verified"):
        return '<span class="pl-badge pl-badge-low">Verified</span>'
    if low.startswith("partially"):
        return '<span class="pl-badge pl-badge-medium">Partially Redacted</span>'
    if low.startswith("verification failed") or low.startswith("action required"):
        return '<span class="pl-badge pl-badge-critical">Verification Failed</span>'
    return '<span class="pl-badge pl-badge-muted">Pending Redaction</span>'


def render_page_header(
    title: str, subtitle: str, is_demo: bool = False, is_sample: bool = False
) -> None:
    if is_demo:
        pill = '<div class="pl-demo-pill">DEMO DATA</div>'
    elif is_sample:
        pill = '<div class="pl-demo-pill" style="border-color:rgba(34,211,238,0.45); color:#22D3EE; background:rgba(14,116,144,0.22);">SAMPLE SCANS</div>'
    else:
        pill = '<div class="pl-sec-pill">Local Processing &bull; Metadata Only</div>'
    st.markdown(
        f"""
        <div class="pl-page-header">
            <div>
                <div class="pl-brand-title">{SHIELD_SVG}<span>{html.escape(title)}</span></div>
                <p class="pl-brand-sub">{html.escape(subtitle)}</p>
            </div>
            {pill}
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_risk_gauge(risk: Dict[str, Any], title: str = "Privacy Risk Score") -> None:
    score = int(risk.get("score", 0))
    level = risk.get("level", "Low Risk")
    color = risk.get("color", "#22C55E")
    explanation = risk.get("explanation", "")

    st.markdown(
        f"""
        <div class="pl-gauge-wrap">
            <div class="pl-metric-label">{html.escape(title)}</div>
            <div class="pl-gauge-score" style="color:{color};">{score}<span style="font-size:1rem; color:#94A3B8; font-weight:500;"> / 100</span></div>
            <div style="margin:6px 0;">{risk_level_badge_html(level)}</div>
            <div class="pl-gauge-bar-bg">
                <div class="pl-gauge-bar-fill" style="width:{max(score, 2)}%; background:{color};"></div>
            </div>
            <div style="font-size:0.82rem; color:#CBD5E1; text-align:left; line-height:1.45; margin-top:8px;">
                {html.escape(explanation)}
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_step_bar(has_doc: bool, has_scan: bool, has_redaction: bool) -> None:
    s1 = "done" if has_doc else "active"
    s2 = "done" if has_scan else ("active" if has_doc else "")
    s3 = "done" if has_redaction else ("active" if has_scan else "")
    s4 = "done" if has_redaction else ""
    st.markdown(
        f"""
        <div class="pl-step-row">
            <span class="pl-step-pill {s1}">1. Upload Document</span>
            <span class="pl-step-pill {s2}">2. Scan &amp; Score Risk</span>
            <span class="pl-step-pill {s2}">3. Review &amp; Select</span>
            <span class="pl-step-pill {s3}">4. Protect &amp; Redact</span>
            <span class="pl-step-pill {s4}">5. Verify &amp; Download</span>
        </div>
        """,
        unsafe_allow_html=True,
    )


def _render_actual_scan_delete_control(
    db: PrivacyLensDB, record: Dict[str, Any], key_prefix: str
) -> None:
    """Render individual Delete button with confirmation strictly for actual scans."""
    rec_type = record.get("record_type") or ("demo" if record.get("is_demo") else "actual")
    if rec_type != "actual":
        return

    confirm_key = f"{key_prefix}_confirm_delete_id"
    rec_id = int(record["id"])
    pending = st.session_state.get(confirm_key) == rec_id

    if not pending:
        if st.button("Delete This Scan", key=f"{key_prefix}_del_btn_{rec_id}"):
            st.session_state[confirm_key] = rec_id
            st.rerun()
    else:
        st.warning(
            f"Permanently delete actual scan record **#{rec_id} — {record['filename']}**? "
            "This cannot be undone."
        )
        c_yes, c_no, _ = st.columns([1.2, 1.0, 2.8])
        with c_yes:
            if st.button(
                "Confirm Delete",
                type="primary",
                key=f"{key_prefix}_confirm_yes_{rec_id}",
                width="stretch",
            ):
                try:
                    deleted = db.delete_scan(rec_id)
                    st.session_state[confirm_key] = None
                    if deleted:
                        if st.session_state.get("scan_id") == rec_id:
                            st.session_state["scan_id"] = None
                        st.session_state["flash_message"] = (
                            "success",
                            f"Deleted scan record #{rec_id} ({record['filename']}).",
                        )
                    else:
                        st.session_state["flash_message"] = (
                            "error",
                            f"Could not delete scan record #{rec_id}. It may already be removed.",
                        )
                    st.rerun()
                except Exception as exc:
                    st.error(f"Deletion failed: {exc}")
        with c_no:
            if st.button(
                "Cancel",
                key=f"{key_prefix}_confirm_no_{rec_id}",
                width="stretch",
            ):
                st.session_state[confirm_key] = None
                st.rerun()


def _render_clear_all_actual_control(
    db: PrivacyLensDB, has_records: bool, key_prefix: str
) -> None:
    """Render Clear All Actual Scans button with confirmation dialog."""
    confirm_key = f"{key_prefix}_confirm_clear_all_actual"
    pending = bool(st.session_state.get(confirm_key, False))

    if not pending:
        if st.button(
            "Clear All Actual Scans",
            key=f"{key_prefix}_clear_all_btn",
            width="stretch",
            disabled=not has_records,
        ):
            st.session_state[confirm_key] = True
            st.rerun()
    else:
        st.warning(
            "Permanently delete **all actual scan records** from SQLite? "
            "Sample Scans and Demo Data will NOT be affected."
        )
        c_yes, c_no, _ = st.columns([1.3, 1.0, 2.7])
        with c_yes:
            if st.button(
                "Confirm Clear All",
                type="primary",
                key=f"{key_prefix}_clear_all_yes",
                width="stretch",
            ):
                try:
                    removed = db.clear_history()
                    st.session_state[confirm_key] = False
                    st.session_state["scan_id"] = None
                    st.session_state["flash_message"] = (
                        "success",
                        f"Deleted {removed} actual scan record(s). Sample Scans and Demo Data were preserved.",
                    )
                    st.rerun()
                except Exception as exc:
                    st.error(f"Failed to clear actual scans: {exc}")
        with c_no:
            if st.button(
                "Cancel",
                key=f"{key_prefix}_clear_all_no",
                width="stretch",
            ):
                st.session_state[confirm_key] = False
                st.rerun()


def render_scan_details_panel(record: Dict[str, Any]) -> None:
    """Reusable individual scan detail inspector for Dashboard & Scan History."""
    rec_type = record.get("record_type") or ("demo" if record.get("is_demo") else "actual")
    if rec_type == "demo":
        source_badge = '<span class="pl-badge pl-badge-medium">DEMO DATA</span>'
    elif rec_type == "sample":
        source_badge = '<span class="pl-badge pl-badge-cyan">SAMPLE SCAN</span>'
    else:
        source_badge = '<span class="pl-badge pl-badge-cyan">Actual Scan</span>'
    risk_after_display = (
        f"{record['risk_score_after']} / 100 ({record['risk_level_after']})"
        if record.get("risk_score_after") is not None
        else "Pending Protection"
    )
    score_reduction = (
        max(0, int(record["risk_score_before"]) - int(record["risk_score_after"]))
        if record.get("risk_score_after") is not None
        else 0
    )

    st.markdown(
        f"""
        <div class="pl-card" style="margin-top:8px;">
            <div class="pl-card-header">
                <div style="display:flex; align-items:center; gap:8px; flex-wrap:wrap;">
                    <span style="color:#F8FAFC; font-weight:700;">{html.escape(record['filename'])}</span>
                    {source_badge}
                </div>
                <div style="display:flex; gap:6px; align-items:center; flex-wrap:wrap;">
                    {risk_level_badge_html(record['risk_level_before'])}
                    {status_badge_html(record['verification_status'])}
                </div>
            </div>
            <div class="pl-detail-grid">
                <div class="pl-detail-item">
                    <div class="pl-detail-key">Scan Date</div>
                    <div class="pl-detail-val">{html.escape(record['scanned_at'])}</div>
                </div>
                <div class="pl-detail-item">
                    <div class="pl-detail-key">Format / Size</div>
                    <div class="pl-detail-val">{html.escape(record['file_type'])} &bull; {html.escape(format_file_size(record['file_size_bytes']))}</div>
                </div>
                <div class="pl-detail-item">
                    <div class="pl-detail-key">Risk Before</div>
                    <div class="pl-detail-val">{record['risk_score_before']} / 100 ({html.escape(record['risk_level_before'])})</div>
                </div>
                <div class="pl-detail-item">
                    <div class="pl-detail-key">Risk After</div>
                    <div class="pl-detail-val">{html.escape(risk_after_display)}</div>
                </div>
                <div class="pl-detail-item">
                    <div class="pl-detail-key">Detected / Selected</div>
                    <div class="pl-detail-val">{record['total_findings']} detected &bull; {record['selected_for_masking']} selected</div>
                </div>
                <div class="pl-detail-item">
                    <div class="pl-detail-key">Masked / Remaining</div>
                    <div class="pl-detail-val">{record['masked_count']} masked &bull; {record['remaining_findings']} remaining</div>
                </div>
            </div>
            <div style="font-size:0.82rem; color:#94A3B8; margin-top:4px;">
                <strong style="color:#CBD5E1;">Verification Status:</strong> {html.escape(record['verification_status'])}
                &nbsp;&bull;&nbsp; <strong style="color:#CBD5E1;">Risk Reduction:</strong> -{score_reduction} pts
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    cat_counts = record.get("category_counts") or {}
    if cat_counts:
        cat_df = pd.DataFrame(
            [
                {"Category": cat, "Detected Count": int(cnt)}
                for cat, cnt in sorted(cat_counts.items(), key=lambda x: (-x[1], x[0]))
            ]
        )
        st.dataframe(cat_df, width="stretch", hide_index=True)
    else:
        st.caption("No sensitive categories recorded for this scan.")

    st.caption(
        "Privacy note: SQLite stores only scan metadata, counts, and risk scores. "
        "Document text and raw sensitive values are never saved."
    )


# ---------------------------------------------------------------------------
# Sidebar
# ---------------------------------------------------------------------------
def render_sidebar(detector: SensitiveDataDetector) -> str:
    with st.sidebar:
        st.markdown(
            f"""
            <div class="pl-sidebar-brand">
                {SHIELD_SVG}
                <div>
                    <div class="pl-sidebar-brand-title">Privacy<span>Lens</span></div>
                    <div class="pl-sidebar-brand-sub">{html.escape(TAGLINE)}</div>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        st.markdown('<div class="pl-nav-label">Navigation</div>', unsafe_allow_html=True)
        pages = [
            "Dashboard",
            "Scan & Protect",
            "Scan History",
            "Risk Rules & Security",
        ]
        choice = st.radio(
            "Navigation",
            pages,
            key="nav_page",
            label_visibility="collapsed",
        )

        st.markdown("<div style='height:14px;'></div>", unsafe_allow_html=True)

        st.markdown(
            f"""
            <div class="pl-sidebar-meta">
                <div class="pl-sidebar-meta-title">Detection Engine</div>
                <div style="color:#E2E8F0;">{html.escape(detector.engine_name)}</div>
            </div>
            <div class="pl-sidebar-meta">
                <div class="pl-sidebar-meta-title">Supported Formats</div>
                <div style="color:#E2E8F0;">PDF (selectable text only), DOCX, TXT</div>
                <div style="color:#94A3B8; margin-top:3px;">Maximum upload size: {MAX_FILE_SIZE_MB} MB</div>
            </div>
            <div class="pl-sidebar-meta">
                <div class="pl-sidebar-meta-title">Privacy Architecture</div>
                <div style="color:#94A3B8;">
                    Uploaded files are processed in temporary storage and deleted after use.
                    SQLite retains only scan counts, risk scores, and verification statuses.
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        if st.button("Clear Session Data", width="stretch"):
            reset_scan_results()
            st.session_state["uploaded_bytes"] = None
            st.session_state["uploaded_name"] = None
            st.session_state["uploaded_size"] = 0
            st.session_state["last_file_signature"] = None
            st.rerun()

    return choice


# ---------------------------------------------------------------------------
# Page 1: Dashboard
# ---------------------------------------------------------------------------
def _build_risk_distribution_chart(risk_dist: Dict[str, int]) -> alt.Chart:
    order = ["Low Risk", "Medium Risk", "High Risk"]
    df = pd.DataFrame(
        [{"Risk Level": lvl, "Documents": int(risk_dist.get(lvl, 0))} for lvl in order]
    )
    color_scale = alt.Scale(
        domain=order,
        range=["#22C55E", "#F59E0B", "#EF4444"],
    )
    chart = (
        alt.Chart(df)
        .mark_bar(cornerRadiusTopLeft=4, cornerRadiusTopRight=4, size=44)
        .encode(
            x=alt.X("Risk Level:N", sort=order, title="", axis=alt.Axis(labelAngle=0)),
            y=alt.Y("Documents:Q", title="Documents", axis=alt.Axis(tickMinStep=1)),
            color=alt.Color("Risk Level:N", scale=color_scale, legend=None),
            tooltip=["Risk Level", "Documents"],
        )
        .properties(height=230, background="transparent")
        .configure_axis(
            labelColor="#CBD5E1",
            titleColor="#94A3B8",
            gridColor="rgba(148,163,184,0.12)",
            domainColor="rgba(148,163,184,0.22)",
        )
        .configure_view(strokeOpacity=0)
    )
    return chart


def _build_category_chart(category_totals: Dict[str, int]) -> alt.Chart:
    df = pd.DataFrame(
        [
            {"Category": k, "Count": int(v)}
            for k, v in sorted(category_totals.items(), key=lambda x: -x[1])
        ]
    )
    chart = (
        alt.Chart(df)
        .mark_bar(cornerRadiusTopRight=4, cornerRadiusBottomRight=4, color="#22D3EE")
        .encode(
            x=alt.X("Count:Q", title="Detections", axis=alt.Axis(tickMinStep=1)),
            y=alt.Y("Category:N", sort="-x", title=""),
            tooltip=["Category", "Count"],
        )
        .properties(height=230, background="transparent")
        .configure_axis(
            labelColor="#CBD5E1",
            titleColor="#94A3B8",
            gridColor="rgba(148,163,184,0.12)",
            domainColor="rgba(148,163,184,0.22)",
        )
        .configure_view(strokeOpacity=0)
    )
    return chart


def _render_protection_status_card(status_counts: Dict[str, int], total_docs: int) -> None:
    color_map = {
        "Verified": "#22C55E",
        "Partially Redacted": "#F59E0B",
        "Pending Redaction": "#60A5FA",
        "Verification Failed": "#EF4444",
    }
    rows_html = ""
    for label in ("Verified", "Partially Redacted", "Pending Redaction", "Verification Failed"):
        cnt = int(status_counts.get(label, 0))
        pct = (cnt / total_docs * 100.0) if total_docs > 0 else 0.0
        col = color_map[label]
        rows_html += (
            f'<div class="pl-status-row">'
            f'<div style="color:#E2E8F0;"><span class="pl-status-dot" style="background:{col};"></span>{html.escape(label)}</div>'
            f'<div style="color:#F8FAFC; font-weight:600; font-variant-numeric:tabular-nums;">'
            f'{cnt} <span style="color:#64748B; font-weight:400; font-size:0.78rem;">({pct:.0f}%)</span></div>'
            f'</div>'
        )
    st.markdown(
        f"""
        <div class="pl-card" style="height:100%;">
            <div class="pl-card-header">Document Protection Status</div>
            {rows_html}
            <div style="margin-top:12px; font-size:0.76rem; color:#64748B;">
                Total tracked documents in active view: <strong style="color:#CBD5E1;">{total_docs}</strong>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def _go_to_scan_page() -> None:
    st.session_state["nav_page"] = "Scan & Protect"


def _load_sample_scan_records(
    db: PrivacyLensDB, detector: SensitiveDataDetector
) -> int:
    """
    Process the sample documents in `sample_documents/` through the real extraction,
    Presidio + spaCy detection, and risk-scoring pipeline, then persist them as
    isolated `record_type = 'sample'` rows in SQLite (replacing prior sample rows
    so repeated clicks never create duplicates).
    """
    sample_paths = [
        SAMPLE_DIR / "sample_document.pdf",
        SAMPLE_DIR / "sample_document.docx",
        SAMPLE_DIR / "sample_document.txt",
    ]
    records: List[Dict[str, Any]] = []
    ner_enabled = bool(st.session_state.get("include_ner_entities", True))

    for path in sample_paths:
        if not path.exists():
            continue
        file_bytes = path.read_bytes()
        extracted = extract_text_from_bytes(file_bytes, path.name)
        findings = detector.scan(
            extracted.text,
            page_markers=extracted.page_markers,
            include_person_names=ner_enabled,
            include_organizations=ner_enabled,
            include_locations=ner_enabled,
        )
        risk = calculate_risk_score(
            findings,
            weights=DEFAULT_WEIGHTS,
            thresholds=st.session_state["thresholds"],
        )
        records.append(
            {
                "filename": path.name,
                "file_type": extracted.file_type,
                "file_size_bytes": len(file_bytes),
                "total_findings": len(findings),
                "risk_score_before": risk["score"],
                "risk_level_before": risk["level"],
                "category_counts": risk["category_counts"],
            }
        )

    if not records:
        return 0
    return db.save_sample_scans(records)


def page_dashboard(db: PrivacyLensDB, detector: SensitiveDataDetector) -> None:
    sample_exists = db.has_sample_data()
    demo_exists = db.has_demo_data()

    all_modes = ["Actual Scans", "Sample Scans", "Demo Data"]
    if st.session_state["dashboard_view_mode"] not in all_modes:
        st.session_state["dashboard_view_mode"] = "Actual Scans"

    active_mode = st.session_state["dashboard_view_mode"]
    is_sample_view = active_mode == "Sample Scans"
    is_demo_view = active_mode == "Demo Data"
    active_record_type = (
        "sample" if is_sample_view else ("demo" if is_demo_view else "actual")
    )

    render_page_header(
        title="PrivacyLens",
        subtitle=TAGLINE,
        is_demo=is_demo_view,
        is_sample=is_sample_view,
    )

    # Always show all three independent dataset views
    nav_c1, nav_c2 = st.columns([2.2, 1.0])
    with nav_c1:
        mode = st.radio(
            "Dataset View",
            all_modes,
            index=all_modes.index(active_mode),
            horizontal=True,
            label_visibility="collapsed",
        )
        if mode != st.session_state["dashboard_view_mode"]:
            st.session_state["dashboard_view_mode"] = mode
            st.rerun()
    with nav_c2:
        st.button(
            "New Document Scan",
            type="primary",
            width="stretch",
            on_click=_go_to_scan_page,
        )

    # Action bar for isolated Sample Scans & Demo Data
    act_c1, act_c2, act_c3, act_c4 = st.columns(4)
    with act_c1:
        if st.button("Load Sample Scan Records", width="stretch"):
            with st.spinner("Processing sample PDF, DOCX, and TXT documents..."):
                count = _load_sample_scan_records(db, detector)
            if count > 0:
                st.session_state["dashboard_view_mode"] = "Sample Scans"
                st.success(f"Loaded {count} sample scan record(s) using the live detection pipeline.")
                st.rerun()
            else:
                st.warning("No sample documents were found in the sample_documents folder.")
    with act_c2:
        if st.button("Clear Sample Scan Records", width="stretch"):
            removed = db.clear_sample_data()
            if st.session_state["dashboard_view_mode"] == "Sample Scans":
                st.session_state["dashboard_view_mode"] = "Actual Scans"
            if removed > 0:
                st.session_state["flash_message"] = (
                    "success",
                    f"Cleared {removed} sample scan record(s). Actual Scans and Demo Data were not affected.",
                )
            else:
                st.session_state["flash_message"] = (
                    "info",
                    "No sample scan records to clear.",
                )
            st.rerun()
    with act_c3:
        if st.button("Load Demo Data", width="stretch"):
            db.load_demo_data()
            st.session_state["dashboard_view_mode"] = "Demo Data"
            st.rerun()
    with act_c4:
        if st.button("Clear Demo Data", width="stretch", disabled=not demo_exists):
            db.clear_demo_data()
            if st.session_state["dashboard_view_mode"] == "Demo Data":
                st.session_state["dashboard_view_mode"] = "Actual Scans"
            st.rerun()

    if is_sample_view:
        st.markdown(
            """
            <div class="pl-demo-banner" style="border-color:rgba(34,211,238,0.45); background:rgba(14,116,144,0.16); color:#E0F2FE;">
                <div>
                    <strong>PRELOADED SAMPLE SCANS</strong> — These results were generated by running the
                    sample PDF, DOCX, and TXT files through the actual extraction, Presidio + spaCy detection,
                    and risk-scoring pipeline. They are stored separately from your actual user scans and demo data.
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    elif is_demo_view:
        st.markdown(
            """
            <div class="pl-demo-banner">
                <div>
                    <strong>DEMO DATA</strong> — You are viewing fictional demonstration records stored
                    separately from your actual scan history and sample scans. Click
                    <strong>Clear Demo Data</strong> to remove these sample entries without affecting actual scans.
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    stats = db.get_dashboard_stats(record_type=active_record_type)
    recent = db.get_recent_scans(limit=25, record_type=active_record_type)
    if is_sample_view:
        metric_note = "Preloaded sample documents (live scan)"
        view_suffix = " (SAMPLE SCANS)"
    elif is_demo_view:
        metric_note = "DEMO DATA (fictional)"
        view_suffix = " (DEMO DATA)"
    else:
        metric_note = "From actual SQLite scans"
        view_suffix = ""

    # Row 1: Four KPI cards
    c1, c2, c3, c4 = st.columns(4)
    with c1:
        st.markdown(
            f"""
            <div class="pl-metric-card">
                <div class="pl-metric-label">Documents Scanned</div>
                <div class="pl-metric-value cyan">{stats['total_documents_scanned']}</div>
                <div class="pl-metric-note">{html.escape(metric_note)}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with c2:
        st.markdown(
            f"""
            <div class="pl-metric-card neutral">
                <div class="pl-metric-label">Total Sensitive Findings</div>
                <div class="pl-metric-value blue">{stats['total_sensitive_findings']}</div>
                <div class="pl-metric-note">Detected across scanned files</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with c3:
        st.markdown(
            f"""
            <div class="pl-metric-card danger">
                <div class="pl-metric-label">High-Risk Documents</div>
                <div class="pl-metric-value danger">{stats['high_risk_documents']}</div>
                <div class="pl-metric-note">Classified High Risk before redaction</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with c4:
        st.markdown(
            f"""
            <div class="pl-metric-card safe">
                <div class="pl-metric-label">Items Masked / Redacted</div>
                <div class="pl-metric-value safe">{stats['total_items_masked']}</div>
                <div class="pl-metric-note">Verified post-redaction count</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    st.markdown("<div style='height:16px;'></div>", unsafe_allow_html=True)

    # Row 2: Risk Distribution, Sensitive Information Categories, Protection Status
    col_risk, col_cat, col_status = st.columns([1.15, 1.35, 1.0])

    with col_risk:
        risk_title = f"Risk Distribution{view_suffix}"
        st.markdown(f'<div class="pl-section-title">{html.escape(risk_title)}</div>', unsafe_allow_html=True)
        if stats["total_documents_scanned"] > 0:
            st.altair_chart(
                _build_risk_distribution_chart(stats["risk_distribution"]),
                width="stretch",
            )
        else:
            st.markdown(
                '<div class="pl-card" style="color:#94A3B8; font-size:0.86rem;">'
                'No scan records yet. Scan a document or click <strong>Load Sample Scan Records</strong> '
                'to populate this view with real detection results.'
                '</div>',
                unsafe_allow_html=True,
            )

    with col_cat:
        cat_title = f"Sensitive Information Categories{view_suffix}"
        st.markdown(f'<div class="pl-section-title">{html.escape(cat_title)}</div>', unsafe_allow_html=True)
        if stats["category_totals"]:
            st.altair_chart(
                _build_category_chart(stats["category_totals"]),
                width="stretch",
            )
        else:
            st.markdown(
                """
                <div class="pl-card">
                    <div style="font-weight:600; color:#F1F5F9; font-size:0.88rem; margin-bottom:6px;">
                        Supported Detection Categories
                    </div>
                    <ul style="color:#94A3B8; font-size:0.84rem; margin:0; padding-left:18px; line-height:1.65;">
                        <li>Email Addresses &amp; Indian Mobile Numbers</li>
                        <li>PAN Numbers &amp; Aadhaar-like 12-Digit IDs</li>
                        <li>Bank Account Numbers &amp; IFSC Codes</li>
                        <li>Person Names, Organizations &amp; Locations (spaCy NER)</li>
                        <li>Manual Custom Entries</li>
                    </ul>
                </div>
                """,
                unsafe_allow_html=True,
            )

    with col_status:
        st.markdown('<div class="pl-section-title">Protection Summary</div>', unsafe_allow_html=True)
        _render_protection_status_card(
            stats["protection_status"], stats["total_documents_scanned"]
        )

    # Show flash message from a completed delete/clear action across st.rerun()
    flash = st.session_state.pop("flash_message", None)
    if flash:
        kind, msg = flash
        if kind == "success":
            st.success(msg)
        elif kind == "info":
            st.info(msg)
        else:
            st.error(msg)

    # Row 3: Recent Scan Activity + Individual Scan Details Inspector
    activity_title = f"Recent Scan Activity{view_suffix}"
    if active_record_type == "actual":
        hdr_c1, hdr_c2 = st.columns([3.0, 1.2])
        with hdr_c1:
            st.markdown(f'<div class="pl-section-title">{html.escape(activity_title)}</div>', unsafe_allow_html=True)
        with hdr_c2:
            _render_clear_all_actual_control(db, bool(recent), key_prefix="dash")
    else:
        st.markdown(f'<div class="pl-section-title">{html.escape(activity_title)}</div>', unsafe_allow_html=True)

    if recent:
        df = pd.DataFrame(
            [
                {
                    "Document Name": r["filename"],
                    "Scan Date": r["scanned_at"],
                    "Findings": r["total_findings"],
                    "Risk Score": f"{r['risk_score_before']} / 100",
                    "Risk Category": r["risk_level_before"],
                    "Protection Status": r["status_bucket"],
                }
                for r in recent
            ]
        )
        st.dataframe(df, width="stretch", hide_index=True)

        options = {
            f"{r['filename']}  —  {r['scanned_at']}  ({r['risk_level_before']}, {r['status_bucket']})": r
            for r in recent
        }
        selected_label = st.selectbox(
            "Open individual scan details",
            list(options.keys()),
            key="dashboard_scan_detail_selector",
        )
        if selected_label:
            selected_record = options[selected_label]
            render_scan_details_panel(selected_record)
            if active_record_type == "actual":
                _render_actual_scan_delete_control(db, selected_record, key_prefix="dash")
    else:
        st.info(
            "No actual scan records found in SQLite. Upload a document in **Scan & Protect** "
            "to generate real scan statistics, or click **Load Sample Scan Records** above "
            "to inspect preloaded sample documents processed through the live detection pipeline."
        )

    st.caption(
        "Supported formats: selectable-text PDF, DOCX, and TXT. "
        "Scanned/image PDF OCR is not supported in this version."
    )


# ---------------------------------------------------------------------------
# Page 2: Scan & Protect (Core Workflow)
# ---------------------------------------------------------------------------
def _perform_scan(
    db: PrivacyLensDB,
    detector: SensitiveDataDetector,
) -> None:
    file_bytes = st.session_state["uploaded_bytes"]
    filename = st.session_state["uploaded_name"]
    file_size = st.session_state["uploaded_size"]

    if not file_bytes or not filename:
        st.error("Please upload a document or load a sample file first.")
        return

    ext = get_file_extension(filename)
    temp_path = None
    try:
        temp_path = create_temp_file(file_bytes, suffix=ext)
        st.session_state["temp_files"].append(temp_path)
        with open(temp_path, "rb") as fh:
            temp_bytes = fh.read()

        extracted = extract_text_from_bytes(temp_bytes, filename)
        ner_enabled = bool(st.session_state["include_ner_entities"])
        findings = detector.scan(
            extracted.text,
            page_markers=extracted.page_markers,
            include_person_names=ner_enabled,
            include_organizations=ner_enabled,
            include_locations=ner_enabled,
        )
        risk = calculate_risk_score(
            findings,
            weights=DEFAULT_WEIGHTS,
            thresholds=st.session_state["thresholds"],
        )

        scan_id = db.record_scan(
            filename=filename,
            file_type=extracted.file_type,
            file_size_bytes=file_size,
            total_findings=len(findings),
            risk_score_before=risk["score"],
            risk_level_before=risk["level"],
            category_counts=risk["category_counts"],
        )

        st.session_state["extracted_doc"] = extracted
        st.session_state["findings"] = findings
        st.session_state["selected_ids"] = {f["id"]: True for f in findings}
        st.session_state["risk_before"] = risk
        st.session_state["scan_id"] = scan_id
        st.session_state["redaction_result"] = None
        st.session_state["verification"] = None
        st.session_state["report_data"] = None
        # Switch dashboard view back to Actual Scans when user performs a real scan
        st.session_state["dashboard_view_mode"] = "Actual Scans"
    except ValueError as exc:
        st.error(f"Validation / Extraction Error: {exc}")
    except RuntimeError as exc:
        st.error(f"Configuration Error: {exc}")
    except Exception:
        st.error(
            "An unexpected error occurred while scanning this document. "
            "Please verify the file is valid and try again."
        )
    finally:
        safe_delete_file(temp_path)
        if temp_path in st.session_state["temp_files"]:
            st.session_state["temp_files"].remove(temp_path)


def _perform_protection_and_verification(
    db: PrivacyLensDB,
    detector: SensitiveDataDetector,
) -> None:
    file_bytes = st.session_state["uploaded_bytes"]
    filename = st.session_state["uploaded_name"]
    findings: List[Dict[str, Any]] = st.session_state["findings"]
    selected_ids: Dict[str, bool] = st.session_state["selected_ids"]
    risk_before: Dict[str, Any] = st.session_state["risk_before"]
    scan_id = st.session_state["scan_id"]

    selected_findings = [f for f in findings if selected_ids.get(f["id"], False)]
    if not selected_findings:
        st.warning("Select at least one finding (or add a manual value) before clicking Protect Document.")
        return

    try:
        redaction: RedactionResult = redact_document(file_bytes, filename, selected_findings)
    except ValueError as exc:
        st.error(f"Redaction Error: {exc}")
        return
    except RuntimeError as exc:
        st.error(f"Configuration Error: {exc}")
        return
    except Exception:
        st.error("Redaction failed unexpectedly. Your original document was not modified.")
        return

    # --- Post-Redaction Verification ---
    remaining_selected: List[Dict[str, Any]] = []
    remaining_detected: List[Dict[str, Any]] = []
    verify_error = None

    try:
        re_extracted = extract_text_from_bytes(
            redaction.output_bytes, make_protected_filename(filename)
        )
        re_text_lower = re_extracted.text.lower()

        for f in selected_findings:
            raw_val = str(f.get("raw_value", "")).strip()
            if raw_val and raw_val.lower() in re_text_lower:
                remaining_selected.append(f)

        ner_enabled = bool(st.session_state["include_ner_entities"])
        remaining_detected = detector.scan(
            re_extracted.text,
            page_markers=re_extracted.page_markers,
            include_person_names=ner_enabled,
            include_organizations=ner_enabled,
            include_locations=ner_enabled,
        )
    except ValueError:
        remaining_selected = []
        remaining_detected = []
        verify_error = "Redacted file contains no remaining selectable text after masking."
    except Exception:
        verify_error = "Post-redaction verification could not re-parse the generated file."

    risk_after = calculate_risk_score(
        remaining_detected,
        weights=DEFAULT_WEIGHTS,
        thresholds=st.session_state["thresholds"],
    )

    if verify_error and "could not re-parse" in verify_error.lower():
        status = "Verification Failed"
        notes = verify_error
    elif remaining_selected:
        status = "Verification Failed"
        notes = (
            f"{len(remaining_selected)} selected sensitive item(s) were still detected in the "
            "extracted text after redaction. Do NOT share this file as protected."
        )
    elif remaining_detected:
        status = "Partially Redacted"
        notes = (
            f"None of the {len(selected_findings)} selected items remain, but "
            f"{len(remaining_detected)} other detectable sensitive item(s) (not selected) are still present."
        )
    else:
        status = "Verified"
        notes = (
            "Post-redaction re-scan found none of the selected items and no remaining "
            "detectable patterns. Always perform a quick manual review before external sharing."
        )

    masked_categories: Dict[str, int] = {}
    remaining_sel_ids = {f["id"] for f in remaining_selected}
    successfully_masked = 0
    for f in selected_findings:
        if f["id"] not in remaining_sel_ids:
            successfully_masked += 1
            cat = f.get("category", "Unknown")
            masked_categories[cat] = masked_categories.get(cat, 0) + 1

    if scan_id is not None:
        db.update_redaction_summary(
            scan_id=scan_id,
            selected_for_masking=len(selected_findings),
            masked_count=successfully_masked,
            remaining_findings=len(remaining_detected),
            risk_score_after=risk_after["score"],
            risk_level_after=risk_after["level"],
            verification_status=status,
        )

    report_data = build_report_data(
        filename=filename,
        file_type=redaction.file_type,
        total_detected=len(findings),
        selected_count=len(selected_findings),
        masked_count=successfully_masked,
        risk_before=risk_before,
        risk_after=risk_after,
        remaining_selected_count=len(remaining_selected),
        remaining_total_count=len(remaining_detected),
        verification_status=status,
        verification_notes=notes,
        remaining_findings=remaining_detected,
        masked_categories=masked_categories,
        detection_engine=detector.engine_name,
    )

    st.session_state["redaction_result"] = redaction
    st.session_state["verification"] = {
        "status": status,
        "notes": notes,
        "risk_after": risk_after,
        "remaining_selected": remaining_selected,
        "remaining_detected": remaining_detected,
        "successfully_masked": successfully_masked,
        "selected_count": len(selected_findings),
        "verify_error": verify_error,
    }
    st.session_state["report_data"] = report_data


def page_scan_and_protect(db: PrivacyLensDB, detector: SensitiveDataDetector) -> None:
    render_page_header(
        title="Scan & Protect",
        subtitle="Upload, detect sensitive data, review findings, redact permanently, and verify output.",
    )

    has_doc = st.session_state["uploaded_bytes"] is not None
    has_scan = st.session_state["extracted_doc"] is not None
    has_redaction = st.session_state["redaction_result"] is not None
    render_step_bar(has_doc, has_scan, has_redaction)

    # --- STEP 1: Upload / Load Sample ---
    st.markdown('<div class="pl-section-title">1. Upload Document</div>', unsafe_allow_html=True)
    up_col, sample_col = st.columns([2, 1])

    with up_col:
        uploaded = st.file_uploader(
            f"Choose a PDF (selectable text), DOCX, or TXT file (max {MAX_FILE_SIZE_MB} MB)",
            type=["pdf", "docx", "txt"],
            help=f"Supports selectable-text PDF, DOCX, and TXT up to {MAX_FILE_SIZE_MB} MB. Scanned PDF OCR is not supported.",
        )
        if uploaded is not None:
            sig = f"{uploaded.name}:{uploaded.size}"
            if st.session_state["last_file_signature"] != sig:
                valid, msg = validate_upload(uploaded.name, uploaded.size)
                if not valid:
                    st.error(msg)
                    reset_scan_results()
                    st.session_state["uploaded_bytes"] = None
                    st.session_state["uploaded_name"] = None
                    st.session_state["last_file_signature"] = sig
                else:
                    reset_scan_results()
                    st.session_state["uploaded_bytes"] = uploaded.getvalue()
                    st.session_state["uploaded_name"] = uploaded.name
                    st.session_state["uploaded_size"] = uploaded.size
                    st.session_state["last_file_signature"] = sig

    with sample_col:
        st.markdown(
            """
            <div class="pl-card" style="padding:12px 14px; margin-bottom:8px;">
                <div style="font-weight:600; font-size:0.88rem; color:#F8FAFC;">Sample Test Documents</div>
                <div style="font-size:0.77rem; color:#94A3B8; margin-top:3px;">
                    Load a fictional file containing example PAN, Aadhaar-like, Email, Mobile, Bank Account, and IFSC data.
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        s_cols = st.columns(3)
        sample_options = [
            ("TXT", SAMPLE_DIR / "sample_document.txt"),
            ("PDF", SAMPLE_DIR / "sample_document.pdf"),
            ("DOCX", SAMPLE_DIR / "sample_document.docx"),
        ]
        for idx, (label, path) in enumerate(sample_options):
            with s_cols[idx]:
                if st.button(
                    f"Load {label}",
                    key=f"load_sample_{label}",
                    width="stretch",
                    disabled=not path.exists(),
                ):
                    data = path.read_bytes()
                    reset_scan_results()
                    st.session_state["uploaded_bytes"] = data
                    st.session_state["uploaded_name"] = path.name
                    st.session_state["uploaded_size"] = len(data)
                    st.session_state["last_file_signature"] = f"sample:{path.name}:{len(data)}"
                    st.rerun()

    if st.session_state["uploaded_bytes"] is not None:
        fname = st.session_state["uploaded_name"]
        fsize = st.session_state["uploaded_size"]
        ext = get_file_extension(fname).upper().lstrip(".")

        info_c1, info_c2, info_c3 = st.columns([2.1, 1.5, 1])
        with info_c1:
            st.success(f"Ready to scan: **{fname}** ({ext} • {format_file_size(fsize)})")
        with info_c2:
            st.session_state["include_ner_entities"] = st.checkbox(
                "Detect Names, Orgs & Locations (NER)",
                value=st.session_state["include_ner_entities"],
                help="Uses Microsoft Presidio with spaCy en_core_web_sm to detect PERSON, ORGANIZATION, and LOCATION.",
            )
        with info_c3:
            if st.button("Scan Document", type="primary", width="stretch"):
                with st.spinner("Extracting text and analyzing for sensitive data..."):
                    _perform_scan(db, detector)
                st.rerun()

    # --- STEP 2 & 3: Results, Risk Score & Findings Review ---
    extracted: ExtractedDocument | None = st.session_state["extracted_doc"]
    if extracted is None:
        return

    for warn in extracted.warnings:
        st.warning(warn)

    findings: List[Dict[str, Any]] = st.session_state["findings"]
    risk_before: Dict[str, Any] = st.session_state["risk_before"]

    st.markdown("---")
    st.markdown('<div class="pl-section-title">2. Privacy Risk Assessment &amp; Score</div>', unsafe_allow_html=True)

    r_col1, r_col2 = st.columns([1, 1.4])
    with r_col1:
        render_risk_gauge(risk_before, title="Risk Score Before Protection")

    with r_col2:
        st.markdown('<div class="pl-card">', unsafe_allow_html=True)
        st.markdown(
            f"**Detected Findings:** `{len(findings)}` &nbsp;|&nbsp; "
            f"**Pages / Sections:** `{extracted.page_count}` &nbsp;|&nbsp; "
            f"**Extracted Length:** `{len(extracted.text):,}` chars"
        )
        if risk_before["breakdown"]:
            bd_df = pd.DataFrame(
                [
                    {
                        "Category": b["category"],
                        "Count": b["count"],
                        "Severity": b["severity"],
                        "Points": b["points"],
                        "Rule Formula": b["formula"],
                    }
                    for b in risk_before["breakdown"]
                ]
            )
            st.dataframe(bd_df, width="stretch", hide_index=True)
        else:
            st.caption("No scoring triggers were activated.")

        if risk_before.get("bonuses"):
            for bn in risk_before["bonuses"]:
                st.caption(f"**+{bn['points']} pts — {bn['label']}:** {bn['reason']}")
        st.markdown("</div>", unsafe_allow_html=True)

    # --- STEP 3: Findings Review & Manual Entry ---
    st.markdown('<div class="pl-section-title">3. Review &amp; Select Sensitive Findings</div>', unsafe_allow_html=True)

    st.caption("Review detected findings and confirm which items to redact. Nothing is modified until you click Protect Document.")
    toolbar_c1, toolbar_c2, toolbar_c3, toolbar_c4 = st.columns([1, 1, 2.2, 1.2])
    with toolbar_c1:
        if st.button("Select All", width="stretch", disabled=not findings):
            st.session_state["selected_ids"] = {f["id"]: True for f in findings}
            st.rerun()
    with toolbar_c2:
        if st.button("Deselect All", width="stretch", disabled=not findings):
            st.session_state["selected_ids"] = {f["id"]: False for f in findings}
            st.rerun()
    with toolbar_c3:
        selected_count = sum(
            1 for f in findings if st.session_state["selected_ids"].get(f["id"], False)
        )
        st.markdown(
            f"<div style='padding-top:7px; color:#CBD5E1; font-size:0.88rem;'>"
            f"Selected for masking: <strong style='color:#22D3EE;'>{selected_count}</strong> of "
            f"<strong>{len(findings)}</strong> findings</div>",
            unsafe_allow_html=True,
        )
    with toolbar_c4:
        st.caption("Raw values are masked in previews.")

    with st.expander("Manually add a missed sensitive value for masking"):
        m_c1, m_c2 = st.columns([3, 1])
        with m_c1:
            manual_val = st.text_input(
                "Exact text/value to mask",
                placeholder="e.g., Internal reference code or Aarav Mehta",
                label_visibility="collapsed",
            )
        with m_c2:
            if st.button("Add to Findings", width="stretch"):
                if not manual_val.strip():
                    st.warning("Enter a non-empty value.")
                else:
                    entry = build_manual_finding(manual_val, extracted.text)
                    if entry is not None:
                        existing_ids = {f["id"] for f in st.session_state["findings"]}
                        if entry["id"] in existing_ids:
                            st.info("That exact manual value is already in the findings list.")
                        else:
                            st.session_state["findings"].append(entry)
                            sanitize_all_contexts(st.session_state["findings"], extracted.text)
                            st.session_state["selected_ids"][entry["id"]] = True
                            st.session_state["risk_before"] = calculate_risk_score(
                                st.session_state["findings"],
                                weights=DEFAULT_WEIGHTS,
                                thresholds=st.session_state["thresholds"],
                            )
                            st.success("Added manual finding and selected it for masking.")
                            st.rerun()

    if not findings:
        st.info("No sensitive patterns were automatically detected. You can still add manual values above.")
    else:
        for idx, finding in enumerate(findings):
            fid = finding["id"]
            is_sel = bool(st.session_state["selected_ids"].get(fid, False))
            card_cls = "pl-finding-card selected" if is_sel else "pl-finding-card"

            chk_col, card_col = st.columns([0.05, 0.95])
            with chk_col:
                st.markdown("<div style='height:14px;'></div>", unsafe_allow_html=True)
                new_val = st.checkbox(
                    f"Select finding {idx + 1}",
                    value=is_sel,
                    key=f"chk_{fid}_{idx}",
                    label_visibility="collapsed",
                )
                st.session_state["selected_ids"][fid] = new_val
            with card_col:
                sel_tag = (
                    '<span class="pl-badge pl-badge-cyan">Selected for Masking</span>'
                    if is_sel
                    else '<span class="pl-badge pl-badge-muted">Skipped</span>'
                )
                manual_tag = (
                    ' &nbsp;<span class="pl-badge pl-badge-cyan">Manual</span>'
                    if finding.get("is_manual")
                    else ""
                )
                card_html = (
                    f'<div class="{card_cls}">'
                    f'<div class="pl-finding-header">'
                    f'<div><span class="pl-finding-cat">{html.escape(finding["category"])}</span>'
                    f'&nbsp;<span class="pl-finding-mask">{html.escape(finding["masked_value"])}</span>'
                    f'{manual_tag}</div>'
                    f'<div style="display:flex; gap:6px; align-items:center;">'
                    f'{severity_badge_html(finding["severity"])}{sel_tag}</div>'
                    f'</div>'
                    f'<div class="pl-finding-meta">'
                    f'<strong>Location:</strong> {html.escape(finding["location"])}'
                    f' &nbsp;&bull;&nbsp; <strong>Confidence:</strong> {int(round(float(finding.get("confidence", 0)) * 100))}%'
                    f' &nbsp;&bull;&nbsp; <strong>Engine:</strong> {html.escape(finding.get("source", "Detector"))}'
                    f' &nbsp;&bull;&nbsp; <strong>Why sensitive:</strong> {html.escape(finding["reason"])}'
                    f'</div>'
                    f'<div class="pl-finding-context">{html.escape(finding["context"])}</div>'
                    f'</div>'
                )
                st.markdown(card_html, unsafe_allow_html=True)

    # --- STEP 4: Protect Document ---
    st.markdown("<div style='height:10px;'></div>", unsafe_allow_html=True)
    prot_c1, prot_c2 = st.columns([1.15, 2.35])
    with prot_c1:
        if st.button("Protect Document", type="primary", width="stretch", disabled=not findings):
            with st.spinner("Redacting selected items and running post-redaction verification..."):
                _perform_protection_and_verification(db, detector)
            st.rerun()
    with prot_c2:
        ext_upper = extracted.file_type.upper().lstrip(".")
        if ext_upper == "PDF":
            st.caption("Uses **PyMuPDF true redaction** to permanently remove underlying PDF text rather than drawing rectangles.")
        elif ext_upper == "DOCX":
            st.caption("Replaces selected items across DOCX paragraphs, tables, headers, and footers while preserving formatting.")
        else:
            st.caption("Generates a new masked TXT copy. Your original uploaded file is never overwritten.")

    # --- STEP 5: Verification, Report & Downloads ---
    redaction: RedactionResult | None = st.session_state["redaction_result"]
    verification: Dict[str, Any] | None = st.session_state["verification"]
    report_data: Dict[str, Any] | None = st.session_state["report_data"]

    if redaction is None or verification is None or report_data is None:
        return

    st.markdown("---")
    st.markdown('<div class="pl-section-title">4. Post-Redaction Verification &amp; Privacy Report</div>', unsafe_allow_html=True)

    status = verification["status"]
    if status.startswith("Verified"):
        box_cls = "pl-verify-ok"
    elif status.startswith("Partially"):
        box_cls = "pl-verify-warn"
    else:
        box_cls = "pl-verify-fail"

    st.markdown(
        f"""
        <div class="{box_cls}" style="margin-bottom:14px;">
            <div style="font-size:0.98rem; font-weight:700; margin-bottom:4px;">{html.escape(status)}</div>
            <div style="font-size:0.86rem;">{html.escape(verification['notes'])}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    for w in redaction.warnings:
        st.warning(w)

    vc1, vc2, vc3 = st.columns([1, 1, 1.2])
    with vc1:
        render_risk_gauge(risk_before, title="Before Protection")
    with vc2:
        render_risk_gauge(verification["risk_after"], title="After Protection")
    with vc3:
        st.markdown(
            f"""
            <div class="pl-card" style="height:100%;">
                <div class="pl-card-header">Redaction Summary</div>
                <div style="line-height:1.9; font-size:0.88rem; color:#E2E8F0;">
                    <div><strong>Total Detected:</strong> {report_data['summary']['total_detected_findings']}</div>
                    <div><strong>Selected for Masking:</strong> {report_data['summary']['findings_selected_for_masking']}</div>
                    <div><strong>Successfully Masked:</strong> <span style="color:#4ADE80; font-weight:600;">{report_data['summary']['findings_successfully_masked']}</span></div>
                    <div><strong>Replacements Applied:</strong> {redaction.replacements_applied}</div>
                    <div><strong>Remaining Selected:</strong> {report_data['summary']['remaining_selected_findings']}</div>
                    <div><strong>Remaining Detectable (All):</strong> {report_data['summary']['remaining_detectable_findings_total']}</div>
                    <div><strong>Score Reduction:</strong> <span style="color:#22D3EE; font-weight:600;">-{report_data['risk_assessment']['score_reduction']} pts</span></div>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    if verification["remaining_detected"]:
        with st.expander(f"View {len(verification['remaining_detected'])} remaining detectable finding(s) (masked preview)"):
            rem_df = pd.DataFrame(
                [
                    {
                        "Category": f["category"],
                        "Masked Preview": f["masked_value"],
                        "Severity": f["severity"],
                        "Location": f["location"],
                    }
                    for f in verification["remaining_detected"]
                ]
            )
            st.dataframe(rem_df, width="stretch", hide_index=True)

    if redaction.file_type == ".txt":
        with st.expander("Preview Redacted TXT Output"):
            st.code(redaction.output_bytes.decode("utf-8", errors="replace"), language="text")

    st.markdown('<div class="pl-section-title">5. Download Protected Files &amp; Report</div>', unsafe_allow_html=True)

    protected_name = make_protected_filename(st.session_state["uploaded_name"])
    mime_map = {
        ".pdf": "application/pdf",
        ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        ".txt": "text/plain",
    }
    label_map = {
        ".pdf": "Download Redacted PDF",
        ".docx": "Download Redacted DOCX",
        ".txt": "Download Redacted TXT",
    }

    report_txt = render_report_txt(report_data)
    report_json = render_report_json(report_data)
    report_stem = Path(st.session_state["uploaded_name"]).stem

    dl1, dl2, dl3 = st.columns(3)
    with dl1:
        st.download_button(
            label=label_map.get(redaction.file_type, "Download Redacted File"),
            data=redaction.output_bytes,
            file_name=protected_name,
            mime=mime_map.get(redaction.file_type, "application/octet-stream"),
            type="primary",
            width="stretch",
        )
    with dl2:
        st.download_button(
            label="Download Privacy Report (TXT)",
            data=report_txt.encode("utf-8"),
            file_name=f"{report_stem}_privacy_report.txt",
            mime="text/plain",
            width="stretch",
        )
    with dl3:
        st.download_button(
            label="Download Privacy Report (JSON)",
            data=report_json.encode("utf-8"),
            file_name=f"{report_stem}_privacy_report.json",
            mime="application/json",
            width="stretch",
        )


# ---------------------------------------------------------------------------
# Page 3: Scan History (Actual Scans Only — strictly separated from demo data)
# ---------------------------------------------------------------------------
def page_history(db: PrivacyLensDB) -> None:
    render_page_header(
        title="Scan History",
        subtitle="Anonymized records of actual user scans (counts, risk scores, and statuses only).",
    )

    flash = st.session_state.pop("flash_message", None)
    if flash:
        kind, msg = flash
        if kind == "success":
            st.success(msg)
        elif kind == "info":
            st.info(msg)
        else:
            st.error(msg)

    scans = db.get_recent_scans(limit=100, record_type="actual")
    sample_count = db.get_sample_record_count()
    demo_count = db.get_demo_record_count()

    top_c1, top_c2 = st.columns([3, 1.2])
    with top_c1:
        note = (
            "SQLite stores only filenames, file types, timestamps, finding counts, risk scores, "
            "and verification status—never document contents or raw sensitive values."
        )
        if sample_count > 0:
            note += f" ({sample_count} isolated SAMPLE SCAN record(s) are excluded.)"
        if demo_count > 0:
            note += f" ({demo_count} isolated DEMO DATA record(s) are excluded.)"
        st.caption(note)
    with top_c2:
        _render_clear_all_actual_control(db, bool(scans), key_prefix="hist")

    if not scans:
        st.info("No actual scans stored yet. Run a scan in **Scan & Protect** to populate history.")
        return

    df = pd.DataFrame(
        [
            {
                "ID": r["id"],
                "Scan Date": r["scanned_at"],
                "Document Name": r["filename"],
                "Format": r["file_type"],
                "Size": format_file_size(r["file_size_bytes"]),
                "Findings": r["total_findings"],
                "Selected": r["selected_for_masking"],
                "Masked": r["masked_count"],
                "Remaining": r["remaining_findings"],
                "Risk Score": f"{r['risk_score_before']} / 100",
                "Risk Category": r["risk_level_before"],
                "Protection Status": r["status_bucket"],
            }
            for r in scans
        ]
    )
    st.dataframe(df, width="stretch", hide_index=True)

    st.markdown('<div class="pl-section-title">Inspect Individual Scan Record</div>', unsafe_allow_html=True)
    options = {
        f"#{r['id']}  —  {r['filename']}  ({r['scanned_at']}, {r['status_bucket']})": r
        for r in scans
    }
    chosen = st.selectbox(
        "Select a scan record",
        list(options.keys()),
        key="history_scan_detail_selector",
    )
    if chosen:
        chosen_record = options[chosen]
        render_scan_details_panel(chosen_record)
        _render_actual_scan_delete_control(db, chosen_record, key_prefix="hist")


# ---------------------------------------------------------------------------
# Page 4: Risk Rules & Security Architecture
# ---------------------------------------------------------------------------
def page_security_and_rules(detector: SensitiveDataDetector) -> None:
    render_page_header(
        title="Risk Rules & Security",
        subtitle="Transparent scoring rules, privacy architecture guarantees, and scope limitations.",
    )

    c1, c2 = st.columns([1.25, 1])
    with c1:
        st.markdown('<div class="pl-section-title">Rule-Based Scoring Weights</div>', unsafe_allow_html=True)
        rows = [
            {
                "Category": cat,
                "Severity": cfg["severity"],
                "First Match": f"+{cfg['base_points']} pts",
                "Each Repeat": f"+{cfg['repeat_points']} pts",
                "Cap": f"{cfg['max_points']} pts",
            }
            for cat, cfg in DEFAULT_WEIGHTS.items()
        ]
        st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)
        st.caption(
            "Combination bonuses: **+10 pts** if Bank Account Number and IFSC Code appear together; "
            "**+8 pts** if 3+ distinct medium/high/critical categories are exposed. Total score capped at **100**."
        )

    with c2:
        st.markdown('<div class="pl-section-title">Session Thresholds</div>', unsafe_allow_html=True)
        low_max = st.slider("Low Risk max score", 10, 45, int(st.session_state["thresholds"]["low_max"]))
        med_max = st.slider(
            "Medium Risk max score",
            max(low_max + 10, 40),
            85,
            max(low_max + 10, int(st.session_state["thresholds"]["medium_max"])),
        )
        st.session_state["thresholds"] = {"low_max": low_max, "medium_max": med_max}
        st.markdown(
            f"""
            <div class="pl-card" style="margin-top:8px;">
                <div>{risk_level_badge_html('Low Risk')} &nbsp; <code>0 – {low_max}</code></div>
                <div style="margin:8px 0;">{risk_level_badge_html('Medium Risk')} &nbsp; <code>{low_max + 1} – {med_max}</code></div>
                <div>{risk_level_badge_html('High Risk')} &nbsp; <code>{med_max + 1} – 100</code></div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    st.markdown('<div class="pl-section-title">Security Design &amp; Scope Limitations</div>', unsafe_allow_html=True)
    s1, s2 = st.columns(2)
    with s1:
        st.markdown(
            """
            <div class="pl-card">
                <div class="pl-card-header" style="color:#22D3EE;">Security Design</div>
                <ul style="color:#CBD5E1; font-size:0.86rem; line-height:1.7; padding-left:18px; margin:0;">
                    <li>Uploaded documents are processed temporarily and deleted immediately after extraction.</li>
                    <li>SQLite stores only counts, risk scores, timestamps, and verification statuses.</li>
                    <li>Actual scan records and optional demonstration records are strictly isolated.</li>
                    <li>No raw sensitive values are logged, saved to disk, or displayed unmasked in reports.</li>
                    <li>PDF redaction uses PyMuPDF <code>apply_redactions()</code> to permanently strip underlying text.</li>
                    <li>Original uploaded files are never overwritten.</li>
                </ul>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with s2:
        st.markdown(
            """
            <div class="pl-card">
                <div class="pl-card-header" style="color:#F59E0B;">Known Limitations</div>
                <ul style="color:#CBD5E1; font-size:0.86rem; line-height:1.7; padding-left:18px; margin:0;">
                    <li><strong>No OCR:</strong> Only selectable-text PDFs are supported; scanned/image PDFs are rejected gracefully.</li>
                    <li><strong>No 100% Privacy Guarantee:</strong> Automated regex/NER rules cannot catch every context-specific secret.</li>
                    <li><strong>Embedded Images:</strong> Text redaction removes text streams only and does not inspect image pixels.</li>
                    <li><strong>NER Variability:</strong> Small spaCy models (<code>en_core_web_sm</code>) may occasionally miss unusual names or flag headings; review findings before redacting.</li>
                </ul>
            </div>
            """,
            unsafe_allow_html=True,
        )
    st.caption(f"Current Detection Engine: {detector.engine_name}")


# ---------------------------------------------------------------------------
# Entry Point
# ---------------------------------------------------------------------------
def main() -> None:
    load_css()
    init_session_state()
    db = get_db()
    detector = get_detector()

    page = render_sidebar(detector)

    if page == "Dashboard":
        page_dashboard(db, detector)
    elif page == "Scan & Protect":
        page_scan_and_protect(db, detector)
    elif page == "Scan History":
        page_history(db)
    else:
        page_security_and_rules(detector)


if __name__ == "__main__":
    main()
