"""Plain-language report for non-technical users."""
from __future__ import annotations

from backend.reporting.finding_text import FINDING_TEXT, PERMISSION_ACTIONS

ADVICE = {
    "Low Risk": ("No strong warning signs were found.",
                 "This is not proof the app is safe. Install only if you trust where it came from, "
                 "and check that the permissions make sense for what the app does."),
    "Suspicious": ("Some behaviour deserves caution.",
                   "Do not install unless you trust the publisher and understand why the app needs these "
                   "abilities. Prefer an official app store version."),
    "High Risk": ("The scan found strong signs that this app could harm you or your phone.",
                  "Do not install it. If it is already installed, remove it, change important passwords from "
                  "another device and watch your accounts and phone bill."),
    "Inconclusive": ("The scanner couldn’t check enough of the app to judge the risk.",
                     "Treat it as untrusted. Do not install it unless a security professional has checked it."),
}
IMPORTANCE = {"Critical": "Very serious", "High": "Serious", "Medium": "Worth attention",
              "Low": "Minor", "Informational": "For information"}


def _permission_examples(records: list[dict]) -> str:
    actions = []
    for record in records:
        name = record["value"].removeprefix("android.permission.")
        if name in PERMISSION_ACTIONS:
            actions.append(PERMISSION_ACTIONS[name])
        if len(actions) == 3:
            break
    if not actions:
        return ""
    intro = "For example, it asks to " if len(records) > len(actions) else "It asks to "
    if len(actions) == 1:
        return intro + actions[0] + ". "
    return intro + ", ".join(actions[:-1]) + " and " + actions[-1] + ". "


def _wording(finding: dict) -> tuple[str, str]:
    rule_id = finding["rule_id"]
    original = finding["title"], finding["description"]
    if rule_id.endswith("-PARTIAL"):
        title, _ = FINDING_TEXT.get(rule_id.removesuffix("-PARTIAL"), original)
        return title, ("The scanner found only some of the signs it looks for. "
                       "It couldn’t confirm that the app has this ability.")

    title, explanation = FINDING_TEXT.get(rule_id, original)
    if rule_id == "MAL-PERM-SENSITIVE":
        count = len(finding["evidence"])
        noun = "permission" if count == 1 else "permissions"
        title = f"The app asks for {count} sensitive {noun}"
        explanation = _permission_examples(finding["evidence"]) + explanation
    return title, explanation


def _summarise_finding(finding: dict) -> dict:
    title, explanation = _wording(finding)
    evidence = []
    for record in finding["evidence"][:4]:
        text = record["value"]
        if record["location"]:
            text = f"{text} ({record['location']})"
        evidence.append(text)
    return {
        "title": title,
        "importance": IMPORTANCE[finding["severity"]],
        "explanation": explanation,
        "confidence": finding["confidence"],
        "evidence": evidence,
    }


def build(result: dict) -> dict:
    label = result.get("risk_classification") or "Inconclusive"
    summary, recommendation = ADVICE[label]
    concerns, notes = [], []
    for finding in result["findings"]:
        section = notes if finding["severity"] == "Informational" else concerns
        section.append(_summarise_finding(finding))

    incomplete = []
    for check in result["analyzers"]:
        if check["status"] != "completed":
            incomplete.append(f"{check['name']}: {check['detail'] or check['status']}")

    casual = {
        "headline": summary,
        "recommendation": recommendation,
        "concerns": concerns,
        "notes": notes,
        "checks_not_completed": incomplete,
        "score_explanation": "The score is a rule-based estimate from 0 to 100, not a percentage chance.",
    }
    return dict(result, report_type="casual", casual=casual)
