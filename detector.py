import re
from urllib.parse import unquote

# Starter heuristic rules. This is not a complete WAF or an AI model.
RULES = [
    (
        "possible_sql_injection",
        re.compile(
            r"(?i)(\\bunion\\s+select\\b|\\bor\\s+\\d+\\s*=\\s*\\d+|--|/\\*|\\bdrop\\s+table\\b)"
        ),
        "high",
    ),
    (
        "possible_xss",
        re.compile(r"(?i)(<\\s*script\\b|javascript\\s*:|onerror\\s*=|onload\\s*=)"),
        "high",
    ),
    (
        "possible_path_traversal",
        re.compile(r"(?i)(\\.\\./|%2e%2e%2f)"),
        "medium",
    ),
]


def analyze_request(method: str, path: str, user_agent: str = "") -> dict:
    decoded_path = unquote(path or "")
    findings = []

    for rule_name, pattern, severity in RULES:
        if pattern.search(decoded_path):
            findings.append(
                {
                    "type": rule_name,
                    "severity": severity,
                    "description": (
                        "Request contains a pattern commonly associated with this attack."
                    ),
                }
            )

    allowed_methods = {
        "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"
    }
    if method.upper() not in allowed_methods:
        findings.append(
            {
                "type": "unusual_http_method",
                "severity": "low",
                "description": "The HTTP method is uncommon or unrecognized.",
            }
        )

    risk = (
        "high"
        if any(item["severity"] == "high" for item in findings)
        else "medium"
        if findings
        else "low"
    )

    return {
        "risk_level": risk,
        "suspicious": bool(findings),
        "findings": findings,
        "note": (
            "Heuristic demo only. Human review is required; false positives "
            "and false negatives are possible."
        ),
    }
