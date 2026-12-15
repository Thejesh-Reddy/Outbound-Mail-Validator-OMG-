
"""Low-severity advisory patterns for the attachment content gate.

Advisory rules identify suspicious or potentially risky content
requiring user review.

These rules NEVER downgrade malware, phishing, confirmed threats,
scanner failures, or other blocking security findings.
"""

from __future__ import annotations

import re


# ---------------------------------------------------------
# RULE 1: RAPID REPLY REQUEST
# ---------------------------------------------------------

SOFT_DEADLINE = re.compile(
    r"\b(?:please|kindly)\s+"
    r"(?:respond|reply)\s+"
    r"(?:asap|soon|today|immediately)\b",
    re.I
)


# ---------------------------------------------------------
# RULE 2: PAYMENT DETAILS CHANGE
# ---------------------------------------------------------

PAYMENT_CHANGE = re.compile(
    r"\b(?:"
    r"(?:change|changes|update|updates|modify|"
    r"modification|revision|replacement|revise|replace)"
    r"\s+(?:to\s+|of\s+|in\s+)?"
    r"(?:the\s+|our\s+|your\s+)?"
    r"(?:payment\s+details|"
    r"bank\s+details|"
    r"bank\s+account\s+details|"
    r"payment\s+instructions|"
    r"beneficiary\s+details|"
    r"remittance\s+details)"
    r"|"
    r"(?:payment\s+details|"
    r"bank\s+details|"
    r"bank\s+account\s+details|"
    r"payment\s+instructions|"
    r"beneficiary\s+details|"
    r"remittance\s+details)"
    r"\b.{0,60}?\b"
    r"(?:change|changed|updated|modified|revised|new)"
    r")\b",
    re.I
)


# ---------------------------------------------------------
# RULE 3: URGENT DOCUMENT REVIEW
# ---------------------------------------------------------

URGENT_REVIEW = re.compile(
    r"\b(?:urgent|urgently|"
    r"immediate\s+attention|"
    r"immediate\s+action|"
    r"time[- ]sensitive)\b"
    r".{0,150}?"
    r"\b(?:review|respond|reply|check|confirm|"
    r"acknowledge)\b",
    re.I
)


# ---------------------------------------------------------
# ADVISORY DETECTION ENGINE
# ---------------------------------------------------------

def detect_minor_advisories(
    text: str
) -> list[dict[str, str | int]]:

    if not text:
        return []

    normalized = re.sub(r"\s+", " ", text).strip()

    advisories: list[dict[str, str | int]] = []

    # -----------------------------------------------------
    # CHECK 1: RAPID REPLY REQUEST
    # -----------------------------------------------------

    matches = list(
        SOFT_DEADLINE.finditer(normalized)
    )

    if matches:

        cues = [
            m.group(0).split()[-1].lower()
            for m in matches
        ]

        cue = next(
            (
                item
                for item in (
                    "immediately",
                    "asap",
                    "today",
                    "soon"
                )
                if item in cues
            ),
            "soon"
        )

        advisories.append({
            "code": "SOFT_REPLY_URGENCY",
            "reason": (
                "Attachment requests a rapid reply; "
                "verify the urgency and recipient "
                "before sending"
            ),
            "severity": "MINOR",
            "urgency_cue": cue,
            "occurrences": min(len(matches), 5),
        })

    # -----------------------------------------------------
    # CHECK 2: PAYMENT DETAILS CHANGE
    # -----------------------------------------------------

    matches = list(
        PAYMENT_CHANGE.finditer(normalized)
    )

    if matches:

        advisories.append({
            "code": "PAYMENT_DETAILS_CHANGE_REVIEW",
            "reason": (
                "Attachment references changes to "
                "payment or banking information. "
                "Independent verification is recommended."
            ),
            "severity": "MINOR",
            "occurrences": min(len(matches), 5),
        })

    # -----------------------------------------------------
    # CHECK 3: URGENT DOCUMENT REVIEW
    # -----------------------------------------------------

    matches = list(
        URGENT_REVIEW.finditer(normalized)
    )

    if matches:

        advisories.append({
            "code": "URGENT_DOCUMENT_REVIEW",
            "reason": (
                "Attachment contains an urgent document "
                "review or response request."
            ),
            "severity": "MINOR",
            "urgency_cue": "urgent",
            "occurrences": min(len(matches), 5),
        })

    return advisories
