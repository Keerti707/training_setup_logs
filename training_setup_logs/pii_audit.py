import json
import re
from pathlib import Path


PII_PATTERNS = {
    "email": r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+",
    "phone": r"\b\d{10}\b",
    "api_key": r"sk-[A-Za-z0-9]{20,}",
    "token": r"token\s*[:=]\s*[A-Za-z0-9-_]+",
}


def detect_pii(text):
    findings = []

    for pii_type, pattern in PII_PATTERNS.items():
        matches = re.findall(pattern, text)

        if matches:
            findings.append(
                {
                    "type": pii_type,
                    "matches_found": len(matches),
                }
            )

    return findings


def audit_jsonl(file_path):
    report = {
        "rows_scanned": 0,
        "suspected_pii": 0,
        "findings": [],
    }

    path = Path(file_path)

    with path.open("r", encoding="utf-8") as file:
        for line_number, line in enumerate(file, start=1):
            report["rows_scanned"] += 1

            data = json.loads(line)

            text = json.dumps(data)

            findings = detect_pii(text)

            if findings:
                report["suspected_pii"] += 1

                report["findings"].append(
                    {
                        "line": line_number,
                        "issues": findings,
                    }
                )

    if report["suspected_pii"] == 0:
        report["risk_level"] = "low"
    elif report["suspected_pii"] < 3:
        report["risk_level"] = "medium"
    else:
        report["risk_level"] = "high"

    return report


if __name__ == "__main__":
    report = audit_jsonl("examples/redacted_sample.jsonl")

    print(json.dumps(report, indent=2))