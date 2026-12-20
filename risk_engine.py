"""
Transparent, rule-based Privacy Risk Scoring Engine for PrivacyLens.

Calculates a 0–100 privacy risk score based on the categories, severity,
and count of detected sensitive items, then explains every point.
"""

from __future__ import annotations

from collections import Counter
from typing import Any, Dict, List


# Configurable severity weights per finding category (points per unique type + repetition bonus)
DEFAULT_WEIGHTS: Dict[str, Dict[str, Any]] = {
    "Aadhaar-like Number": {
        "base_points": 30,
        "repeat_points": 10,
        "max_points": 45,
        "severity": "Critical",
        "reason": "12-digit Aadhaar-like identifiers can expose national identity details and enable identity theft.",
    },
    "PAN Number": {
        "base_points": 25,
        "repeat_points": 8,
        "max_points": 40,
        "severity": "High",
        "reason": "Permanent Account Numbers (PAN) link directly to tax records, financial accounts, and KYC profiles.",
    },
    "Bank Account Number": {
        "base_points": 25,
        "repeat_points": 8,
        "max_points": 40,
        "severity": "High",
        "reason": "Exposed bank account numbers increase risk of financial fraud, phishing, and unauthorized debits.",
    },
    "IFSC Code": {
        "base_points": 10,
        "repeat_points": 3,
        "max_points": 16,
        "severity": "Medium",
        "reason": "IFSC codes pinpoint a specific bank branch and amplify risk when paired with an account number.",
    },
    "Indian Mobile Number": {
        "base_points": 12,
        "repeat_points": 4,
        "max_points": 24,
        "severity": "Medium",
        "reason": "Mobile numbers can be targeted for spam, SIM-swap attacks, social engineering, and OTP phishing.",
    },
    "Email Address": {
        "base_points": 10,
        "repeat_points": 3,
        "max_points": 20,
        "severity": "Medium",
        "reason": "Email addresses enable targeted phishing, credential stuffing, and account enumeration.",
    },
    "Person Name": {
        "base_points": 5,
        "repeat_points": 2,
        "max_points": 12,
        "severity": "Low",
        "reason": "Personal names become sensitive when combined with contact, financial, or government ID numbers.",
    },
    "Organization": {
        "base_points": 4,
        "repeat_points": 2,
        "max_points": 10,
        "severity": "Low",
        "reason": "Organization or employer names can reveal affiliations, client relationships, or internal counterparties.",
    },
    "Location": {
        "base_points": 4,
        "repeat_points": 2,
        "max_points": 10,
        "severity": "Low",
        "reason": "Cities, branches, or addresses can narrow down an individual's physical location or identity.",
    },
    "Manual Entry": {
        "base_points": 12,
        "repeat_points": 4,
        "max_points": 24,
        "severity": "Medium",
        "reason": "Manually flagged as sensitive by the reviewer for mandatory redaction before sharing.",
    },
}

DEFAULT_THRESHOLDS = {
    "low_max": 29,       # 0–29: Low Risk
    "medium_max": 64,    # 30–64: Medium Risk
    # 65–100: High Risk
}


def get_category_severity(category: str, weights: Dict[str, Dict[str, Any]] | None = None) -> str:
    config = weights or DEFAULT_WEIGHTS
    return config.get(category, {}).get("severity", "Medium")


def get_category_reason(category: str, weights: Dict[str, Dict[str, Any]] | None = None) -> str:
    config = weights or DEFAULT_WEIGHTS
    return config.get(category, {}).get(
        "reason",
        "This item matches a sensitive data pattern and should be reviewed before sharing.",
    )


def calculate_risk_score(
    findings: List[Dict[str, Any]],
    weights: Dict[str, Dict[str, Any]] | None = None,
    thresholds: Dict[str, int] | None = None,
) -> Dict[str, Any]:
    """
    Compute a transparent 0–100 risk score and detailed breakdown.

    Rules:
    - Each category contributes `base_points` for its first occurrence,
      plus `repeat_points` for each additional occurrence, capped at `max_points`.
    - Co-occurrence bonus: +10 points when a Bank Account Number and IFSC Code
      appear together (complete bank transfer profile).
    - Co-occurrence bonus: +8 points when >= 3 distinct sensitive categories appear.
    - Total score is capped at 100.
    """
    cfg_weights = weights or DEFAULT_WEIGHTS
    cfg_thresholds = thresholds or DEFAULT_THRESHOLDS

    if not findings:
        return {
            "score": 0,
            "level": "Low Risk",
            "color": "#22C55E",
            "breakdown": [],
            "bonuses": [],
            "explanation": (
                "No detectable sensitive information matched the active rules. "
                "Note: automated scans cannot guarantee zero risk—always review documents manually "
                "before sharing, especially for context-specific secrets or images."
            ),
            "category_counts": {},
        }

    counts = Counter(f.get("category", "Unknown") for f in findings)
    total_score = 0
    breakdown: List[Dict[str, Any]] = []

    for category, count in sorted(counts.items(), key=lambda x: (-x[1], x[0])):
        rule = cfg_weights.get(
            category,
            {"base_points": 10, "repeat_points": 3, "max_points": 20, "severity": "Medium"},
        )
        raw_pts = rule["base_points"] + max(0, count - 1) * rule["repeat_points"]
        pts = min(rule["max_points"], raw_pts)
        total_score += pts
        breakdown.append(
            {
                "category": category,
                "count": count,
                "severity": rule["severity"],
                "points": pts,
                "formula": f"{rule['base_points']} + ({count - 1} × {rule['repeat_points']}) capped at {rule['max_points']}",
            }
        )

    bonuses: List[Dict[str, Any]] = []
    if "Bank Account Number" in counts and "IFSC Code" in counts:
        total_score += 10
        bonuses.append(
            {
                "label": "Bank Account + IFSC Co-occurrence",
                "points": 10,
                "reason": "Both an account number and IFSC branch code appear in the same document.",
            }
        )

    distinct_high_risk_types = sum(
        1
        for cat in counts
        if cfg_weights.get(cat, {}).get("severity") in {"Critical", "High", "Medium"}
    )
    if distinct_high_risk_types >= 3:
        total_score += 8
        bonuses.append(
            {
                "label": "Multi-Category Exposure",
                "points": 8,
                "reason": f"{distinct_high_risk_types} distinct sensitive categories increase cross-linking risk.",
            }
        )

    score = min(100, int(total_score))

    if score <= cfg_thresholds["low_max"]:
        level = "Low Risk"
        color = "#22C55E"
        summary = "Minimal sensitive identifiers were detected, though manual review is still advised."
    elif score <= cfg_thresholds["medium_max"]:
        level = "Medium Risk"
        color = "#F59E0B"
        summary = "Moderate personal or contact information is exposed. Mask selected items before sharing."
    else:
        level = "High Risk"
        color = "#EF4444"
        summary = (
            "Critical identity or financial identifiers were found. Do NOT share this document "
            "without redacting the highlighted items."
        )

    top_cats = ", ".join(f"{b['category']} ({b['count']})" for b in breakdown[:4])
    explanation = f"{summary} Primary drivers: {top_cats}."
    if bonuses:
        bonus_labels = "; ".join(f"{bn['label']} (+{bn['points']})" for bn in bonuses)
        explanation += f" Combination risk factors: {bonus_labels}."

    return {
        "score": score,
        "level": level,
        "color": color,
        "breakdown": breakdown,
        "bonuses": bonuses,
        "explanation": explanation,
        "category_counts": dict(counts),
    }
