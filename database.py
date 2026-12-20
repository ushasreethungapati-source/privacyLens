"""
SQLite storage layer for PrivacyLens.

SECURITY GUARANTEE:
Stores ONLY anonymized scan summaries, counts, risk scores, and timestamps.
NEVER stores original document contents, extracted text, or raw sensitive values.

DATA SEPARATION GUARANTEE:
Actual user scans are stored with `record_type = 'actual'` (`is_demo = 0`).
Preloaded sample document scans are stored with `record_type = 'sample'` (`is_demo = 0`).
Optional fictional demonstration records are stored with `record_type = 'demo'` (`is_demo = 1`).
Queries strictly filter by `record_type` so actual, sample, and demo records
are never mixed in statistics, charts, or history views.
"""

from __future__ import annotations

from contextlib import closing
import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List

DEFAULT_DB_PATH = Path(__file__).resolve().parent / "privacylens.db"


def _build_demo_records() -> List[Dict[str, Any]]:
    """Return realistic fictional demonstration records (metadata only)."""
    now = datetime.now(timezone.utc)

    def _ts(hours_ago: int, minutes_ago: int = 0) -> str:
        return (now - timedelta(hours=hours_ago, minutes=minutes_ago)).strftime(
            "%Y-%m-%d %H:%M:%S UTC"
        )

    return [
        {
            "scanned_at": _ts(2, 15),
            "filename": "Sample_Resume.pdf",
            "file_type": "PDF",
            "file_size_bytes": 248320,
            "total_findings": 7,
            "selected_for_masking": 6,
            "masked_count": 6,
            "remaining_findings": 1,
            "risk_score_before": 78,
            "risk_level_before": "High Risk",
            "risk_score_after": 12,
            "risk_level_after": "Low Risk",
            "verification_status": "Partially Redacted — Unselected Findings Remain",
            "category_counts": {
                "PAN Number": 1,
                "Indian Mobile Number": 2,
                "Email Address": 2,
                "Person Name": 1,
                "Location": 1,
            },
        },
        {
            "scanned_at": _ts(6, 40),
            "filename": "Sample_Application.docx",
            "file_type": "DOCX",
            "file_size_bytes": 184960,
            "total_findings": 10,
            "selected_for_masking": 10,
            "masked_count": 10,
            "remaining_findings": 0,
            "risk_score_before": 96,
            "risk_level_before": "High Risk",
            "risk_score_after": 0,
            "risk_level_after": "Low Risk",
            "verification_status": "Verified — No Detectable Findings Remain",
            "category_counts": {
                "Aadhaar-like Number": 1,
                "PAN Number": 1,
                "Bank Account Number": 1,
                "IFSC Code": 1,
                "Indian Mobile Number": 1,
                "Email Address": 2,
                "Person Name": 1,
                "Organization": 1,
                "Location": 1,
            },
        },
        {
            "scanned_at": _ts(19, 10),
            "filename": "Sample_Letter.pdf",
            "file_type": "PDF",
            "file_size_bytes": 142080,
            "total_findings": 4,
            "selected_for_masking": 0,
            "masked_count": 0,
            "remaining_findings": 4,
            "risk_score_before": 44,
            "risk_level_before": "Medium Risk",
            "risk_score_after": None,
            "risk_level_after": None,
            "verification_status": "Pending Redaction",
            "category_counts": {
                "Email Address": 1,
                "Indian Mobile Number": 1,
                "Organization": 1,
                "Location": 1,
            },
        },
        {
            "scanned_at": _ts(30, 5),
            "filename": "Sample_Report.txt",
            "file_type": "TXT",
            "file_size_bytes": 18432,
            "total_findings": 2,
            "selected_for_masking": 2,
            "masked_count": 2,
            "remaining_findings": 0,
            "risk_score_before": 22,
            "risk_level_before": "Low Risk",
            "risk_score_after": 0,
            "risk_level_after": "Low Risk",
            "verification_status": "Verified — No Detectable Findings Remain",
            "category_counts": {
                "Email Address": 1,
                "Organization": 1,
            },
        },
    ]


def _classify_protection_status(status: str) -> str:
    """Normalize detailed verification status strings into clean dashboard buckets."""
    low = (status or "").lower()
    if low.startswith("verified"):
        return "Verified"
    if low.startswith("partially"):
        return "Partially Redacted"
    if low.startswith("verification failed") or low.startswith("action required"):
        return "Verification Failed"
    return "Pending Redaction"


class PrivacyLensDB:
    """Lightweight SQLite store for scan metadata only (with isolated demo records)."""

    def __init__(self, db_path: str | Path = DEFAULT_DB_PATH) -> None:
        self.db_path = str(db_path)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with closing(self._connect()) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scanned_at TEXT NOT NULL,
                    filename TEXT NOT NULL,
                    file_type TEXT NOT NULL,
                    file_size_bytes INTEGER NOT NULL,
                    total_findings INTEGER NOT NULL,
                    selected_for_masking INTEGER NOT NULL DEFAULT 0,
                    masked_count INTEGER NOT NULL DEFAULT 0,
                    remaining_findings INTEGER NOT NULL DEFAULT 0,
                    risk_score_before INTEGER NOT NULL,
                    risk_level_before TEXT NOT NULL,
                    risk_score_after INTEGER,
                    risk_level_after TEXT,
                    verification_status TEXT NOT NULL DEFAULT 'Pending Redaction',
                    category_counts_json TEXT NOT NULL DEFAULT '{}',
                    is_demo INTEGER NOT NULL DEFAULT 0,
                    record_type TEXT NOT NULL DEFAULT 'actual'
                )
                """
            )
            # Non-destructive migration for existing databases
            cols = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(scans)").fetchall()
            }
            if "is_demo" not in cols:
                conn.execute(
                    "ALTER TABLE scans ADD COLUMN is_demo INTEGER NOT NULL DEFAULT 0"
                )
            if "record_type" not in cols:
                conn.execute(
                    "ALTER TABLE scans ADD COLUMN record_type TEXT NOT NULL DEFAULT 'actual'"
                )
                conn.execute(
                    "UPDATE scans SET record_type = 'demo' WHERE is_demo = 1"
                )
                conn.execute(
                    "UPDATE scans SET record_type = 'actual' WHERE is_demo = 0"
                )
            conn.commit()

    def record_scan(
        self,
        filename: str,
        file_type: str,
        file_size_bytes: int,
        total_findings: int,
        risk_score_before: int,
        risk_level_before: str,
        category_counts: Dict[str, int],
    ) -> int:
        """Insert a new actual scan summary (is_demo = 0) and return scan ID."""
        scanned_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        safe_filename = Path(filename).name[:180]
        with closing(self._connect()) as conn:
            cursor = conn.execute(
                """
                INSERT INTO scans (
                    scanned_at, filename, file_type, file_size_bytes,
                    total_findings, risk_score_before, risk_level_before,
                    category_counts_json, is_demo, record_type
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, 'actual')
                """,
                (
                    scanned_at,
                    safe_filename,
                    file_type.upper().lstrip("."),
                    int(file_size_bytes),
                    int(total_findings),
                    int(risk_score_before),
                    risk_level_before,
                    json.dumps(category_counts),
                ),
            )
            conn.commit()
            return int(cursor.lastrowid)

    def update_redaction_summary(
        self,
        scan_id: int,
        selected_for_masking: int,
        masked_count: int,
        remaining_findings: int,
        risk_score_after: int,
        risk_level_after: str,
        verification_status: str,
    ) -> None:
        """Update an existing actual scan row with post-redaction counts and verification status."""
        with closing(self._connect()) as conn:
            conn.execute(
                """
                UPDATE scans
                SET selected_for_masking = ?,
                    masked_count = ?,
                    remaining_findings = ?,
                    risk_score_after = ?,
                    risk_level_after = ?,
                    verification_status = ?
                WHERE id = ? AND record_type = 'actual'
                """,
                (
                    int(selected_for_masking),
                    int(masked_count),
                    int(remaining_findings),
                    int(risk_score_after),
                    risk_level_after,
                    verification_status,
                    int(scan_id),
                ),
            )
            conn.commit()

    def load_demo_data(self) -> int:
        """
        Populate isolated fictional demonstration records (is_demo = 1).
        Replaces any previous demo records without affecting actual scan history.
        """
        records = _build_demo_records()
        with closing(self._connect()) as conn:
            conn.execute("DELETE FROM scans WHERE record_type = 'demo'")
            for rec in records:
                conn.execute(
                    """
                    INSERT INTO scans (
                        scanned_at, filename, file_type, file_size_bytes,
                        total_findings, selected_for_masking, masked_count,
                        remaining_findings, risk_score_before, risk_level_before,
                        risk_score_after, risk_level_after, verification_status,
                        category_counts_json, is_demo, record_type
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 'demo')
                    """,
                    (
                        rec["scanned_at"],
                        rec["filename"],
                        rec["file_type"],
                        rec["file_size_bytes"],
                        rec["total_findings"],
                        rec["selected_for_masking"],
                        rec["masked_count"],
                        rec["remaining_findings"],
                        rec["risk_score_before"],
                        rec["risk_level_before"],
                        rec["risk_score_after"],
                        rec["risk_level_after"],
                        rec["verification_status"],
                        json.dumps(rec["category_counts"]),
                    ),
                )
            conn.commit()
        return len(records)

    def clear_demo_data(self) -> int:
        """Delete ONLY demonstration records (record_type = 'demo'); preserve actual and sample scans."""
        with closing(self._connect()) as conn:
            cursor = conn.execute("DELETE FROM scans WHERE record_type = 'demo'")
            conn.commit()
            return int(cursor.rowcount)

    def get_demo_record_count(self) -> int:
        """Return count of stored demo records."""
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM scans WHERE record_type = 'demo'"
            ).fetchone()
            return int(row["cnt"])

    def has_demo_data(self) -> bool:
        return self.get_demo_record_count() > 0

    def save_sample_scans(self, records: List[Dict[str, Any]]) -> int:
        """
        Store processed sample document scan summaries (record_type = 'sample').
        Replaces any previous sample records so repeated clicks never create duplicates.
        Never touches actual user scans or demo records.
        """
        scanned_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        with closing(self._connect()) as conn:
            conn.execute("DELETE FROM scans WHERE record_type = 'sample'")
            for rec in records:
                safe_filename = Path(str(rec["filename"])).name[:180]
                total_findings = int(rec["total_findings"])
                conn.execute(
                    """
                    INSERT INTO scans (
                        scanned_at, filename, file_type, file_size_bytes,
                        total_findings, selected_for_masking, masked_count,
                        remaining_findings, risk_score_before, risk_level_before,
                        risk_score_after, risk_level_after, verification_status,
                        category_counts_json, is_demo, record_type
                    )
                    VALUES (?, ?, ?, ?, ?, 0, 0, ?, ?, ?, NULL, NULL, 'Pending Redaction', ?, 0, 'sample')
                    """,
                    (
                        rec.get("scanned_at", scanned_at),
                        safe_filename,
                        str(rec["file_type"]).upper().lstrip("."),
                        int(rec["file_size_bytes"]),
                        total_findings,
                        total_findings,
                        int(rec["risk_score_before"]),
                        str(rec["risk_level_before"]),
                        json.dumps(rec.get("category_counts", {})),
                    ),
                )
            conn.commit()
        return len(records)

    def clear_sample_data(self) -> int:
        """Delete ONLY sample scan records (record_type = 'sample'); preserve actual and demo records."""
        with closing(self._connect()) as conn:
            cursor = conn.execute("DELETE FROM scans WHERE record_type = 'sample'")
            conn.commit()
            return int(cursor.rowcount)

    def get_sample_record_count(self) -> int:
        """Return count of stored sample scan records."""
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM scans WHERE record_type = 'sample'"
            ).fetchone()
            return int(row["cnt"])

    def has_sample_data(self) -> bool:
        return self.get_sample_record_count() > 0

    def get_dashboard_stats(
        self, demo_only: bool = False, record_type: str | None = None
    ) -> Dict[str, Any]:
        """
        Aggregate metrics strictly from SQLite records for the selected dataset:
        - record_type='actual' -> actual user scan records
        - record_type='sample' -> preloaded sample document scan records
        - record_type='demo'   -> fictional demonstration records
        (Falls back to `demo_only` when `record_type` is not provided.)
        """
        if record_type is None:
            record_type = "demo" if demo_only else "actual"
        with closing(self._connect()) as conn:
            row = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_docs,
                    COALESCE(SUM(total_findings), 0) AS total_findings,
                    COALESCE(SUM(CASE WHEN risk_level_before = 'High Risk' THEN 1 ELSE 0 END), 0) AS high_risk_docs,
                    COALESCE(SUM(masked_count), 0) AS total_masked
                FROM scans
                WHERE record_type = ?
                """,
                (record_type,),
            ).fetchone()

            detail_rows = conn.execute(
                """
                SELECT risk_level_before, verification_status, category_counts_json
                FROM scans
                WHERE record_type = ?
                """,
                (record_type,),
            ).fetchall()

        category_totals: Dict[str, int] = {}
        risk_distribution: Dict[str, int] = {
            "Low Risk": 0,
            "Medium Risk": 0,
            "High Risk": 0,
        }
        protection_status: Dict[str, int] = {
            "Verified": 0,
            "Partially Redacted": 0,
            "Pending Redaction": 0,
            "Verification Failed": 0,
        }

        for r in detail_rows:
            lvl = r["risk_level_before"]
            if lvl in risk_distribution:
                risk_distribution[lvl] += 1
            else:
                risk_distribution[lvl] = 1

            bucket = _classify_protection_status(r["verification_status"])
            protection_status[bucket] = protection_status.get(bucket, 0) + 1

            try:
                counts = json.loads(r["category_counts_json"] or "{}")
                for k, v in counts.items():
                    category_totals[k] = category_totals.get(k, 0) + int(v)
            except (json.JSONDecodeError, TypeError, ValueError):
                continue

        return {
            "total_documents_scanned": int(row["total_docs"]),
            "total_sensitive_findings": int(row["total_findings"]),
            "high_risk_documents": int(row["high_risk_docs"]),
            "total_items_masked": int(row["total_masked"]),
            "category_totals": category_totals,
            "risk_distribution": risk_distribution,
            "protection_status": protection_status,
            "is_demo": record_type == "demo",
            "record_type": record_type,
        }

    def get_recent_scans(
        self, limit: int = 20, demo_only: bool = False, record_type: str | None = None
    ) -> List[Dict[str, Any]]:
        """
        Return most recent scan summaries without any sensitive contents.
        Strictly filters by `record_type` so actual, sample, and demo records never mix.
        """
        if record_type is None:
            record_type = "demo" if demo_only else "actual"
        with closing(self._connect()) as conn:
            rows = conn.execute(
                """
                SELECT
                    id, scanned_at, filename, file_type, file_size_bytes,
                    total_findings, selected_for_masking, masked_count,
                    remaining_findings, risk_score_before, risk_level_before,
                    risk_score_after, risk_level_after, verification_status,
                    category_counts_json, is_demo, record_type
                FROM scans
                WHERE record_type = ?
                ORDER BY scanned_at DESC, id DESC
                LIMIT ?
                """,
                (record_type, int(limit)),
            ).fetchall()

        results: List[Dict[str, Any]] = []
        for r in rows:
            item = dict(r)
            item["is_demo"] = bool(item.get("is_demo", 0))
            item["record_type"] = item.get("record_type") or ("demo" if item["is_demo"] else "actual")
            item["status_bucket"] = _classify_protection_status(item.get("verification_status", ""))
            try:
                item["category_counts"] = json.loads(item.pop("category_counts_json", "{}"))
            except json.JSONDecodeError:
                item["category_counts"] = {}
            results.append(item)
        return results

    def delete_scan(self, scan_id: int) -> bool:
        """
        Delete a single actual user scan record (record_type = 'actual') by ID.
        Uses a transaction and strictly refuses to delete sample or demo records.
        Returns True if a row was deleted, False otherwise.
        """
        with closing(self._connect()) as conn:
            with conn:
                cursor = conn.execute(
                    "DELETE FROM scans WHERE id = ? AND record_type = 'actual'",
                    (int(scan_id),),
                )
            return cursor.rowcount > 0

    def clear_history(self) -> int:
        """Delete ONLY actual user scan summaries (record_type = 'actual'); sample and demo rows untouched."""
        with closing(self._connect()) as conn:
            with conn:
                cursor = conn.execute("DELETE FROM scans WHERE record_type = 'actual'")
            return int(cursor.rowcount)
