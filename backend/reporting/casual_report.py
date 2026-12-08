"""Plain-language report for non-technical users."""
from __future__ import annotations

ADVICE = {
    "Low Risk": ("No strong warning signs were found.",
                 "This is not proof the app is safe. Install only if you trust where it came from, "
                 "and check that the permissions make sense for what the app does."),
    "Suspicious": ("Some behaviour deserves caution.",
                   "Do not install unless you trust the publisher and understand why the app needs these "
                   "abilities. Prefer an official app store version."),
    "High Risk": ("There is significant evidence of harmful or dangerous behaviour.",
                  "Do not install it. If it is already installed, remove it, change important passwords from "
                  "another device and watch your accounts and phone bill."),
    "Inconclusive": ("The app could not be examined well enough to judge it.",
                     "Treat it as untrusted. Do not install it unless a security professional has checked it."),
}
IMPORTANCE = {"Critical": "Very serious", "High": "Serious", "Medium": "Worth attention",
              "Low": "Minor", "Informational": "For information"}


def build(result: dict) -> dict:
    label = result.get("risk_classification") or "Inconclusive"
    summary, recommendation = ADVICE[label]
    concerns, notes = [], []
    for finding in result["findings"]:
        item = {"title": finding["title"], "importance": IMPORTANCE[finding["severity"]],
                "explanation": finding["description"], "confidence": finding["confidence"],
                "evidence": [f"{e['value']} ({e['location']})" if e["location"] else e["value"]
                             for e in finding["evidence"][:4]]}
        (notes if finding["severity"] == "Informational" else concerns).append(item)
    incomplete = [f"{a['name']}: {a['detail'] or a['status']}" for a in result["analyzers"]
                  if a["status"] != "completed"]
    return dict(result, report_type="casual", casual={
        "headline": summary, "recommendation": recommendation, "concerns": concerns, "notes": notes,
        "checks_not_completed": incomplete,
        "score_explanation": "The score is a rule-based estimate from 0 to 100, not a percentage chance.",
    })
