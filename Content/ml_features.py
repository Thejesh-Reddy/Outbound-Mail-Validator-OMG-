from collections import Counter

from .fraud_detection import inspect_fraud_patterns


def extract_fraud_features(subject, body, html=""):
    findings = inspect_fraud_patterns(
        subject=subject,
        body=body,
        html=html
    )

    severity_counts = Counter(
        str(f.get("severity", "")).upper()
        for f in findings
    )

    features = {
        "fraud_count": len(findings),
        "critical_count": severity_counts["CRITICAL"],
        "high_count": severity_counts["HIGH"],
        "medium_count": severity_counts["MEDIUM"],
        "low_count": severity_counts["LOW"],

        "confirmed_count": sum(
            f.get("confirmed") is True
            for f in findings
        ),

        "max_rule_confidence": max(
            (
                float(f.get("confidence", 0))
                for f in findings
            ),
            default=0.0
        )
    }

    for finding in findings:
        code = finding.get("code", "UNKNOWN")
        features[f"rule_{code}"] = 1

    return features