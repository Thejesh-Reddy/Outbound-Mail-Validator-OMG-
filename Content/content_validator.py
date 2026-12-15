"""Independent email text + HTML + optional source ML validation."""
from __future__ import annotations
import logging
import os
import re
from bs4 import BeautifulSoup
from .rule_checks import inspect_patterns
from .contextual_risk import inspect_contextual_risks
from .html_inspection import inspect_html_content
from .classifier import classify_email
from .fraud_detection import SCAM_CATEGORIES, inspect_fraud_patterns
from .config import settings
from .compound_fraud import inspect_compound_fraud

logger = logging.getLogger(__name__)

# Weak context signals that never change a verdict on their own. They keep the
# reported score informative for clean mail instead of returning a constant 100
# for every message. The total is capped at MAX_CONTEXT_PENALTY by the caller.
_CONTEXT_SIGNALS = (
    (re.compile(r"\b(?:urgent(?:ly)?|immediately|asap|right\s+away)\b", re.I), 2.0),
    (re.compile(r"\b(?:deadline|overdue|expir(?:e|es|ed|ing|y)|final\s+warning)\b", re.I), 2.0),
    (re.compile(r"\b(?:payment|invoice|bank(?:ing)?|wire|transfer|salary|payroll|refund)\b", re.I), 2.0),
    (re.compile(r"\b(?:password|passcode|otp|one[ -]?time|login|credentials?)\b", re.I), 2.0),
    (re.compile(r"\b(?:verify|confirm|validate|review|update|submit)\b", re.I), 1.0),
    (re.compile(r"\b(?:https?://|www\.)", re.I), 1.0),
    (re.compile(r"\b(?:attached|attachment|enclosed)\b", re.I), 1.0),
    (re.compile(r"!{2,}"), 1.0),
)


def contextual_penalty(subject: str, body: str = "", html: str = "") -> float:
    """Return a small, explainable deduction for weak contextual signals."""
    text = " ".join(
        part for part in (subject or "", BeautifulSoup(body or "", "html.parser").get_text(" ", strip=True),
                          BeautifulSoup(html or "", "html.parser").get_text(" ", strip=True))
        if part
    )
    penalty = sum(weight for pattern, weight in _CONTEXT_SIGNALS if pattern.search(text))
    if re.search(r"\b[A-Z]{4,}\b", subject or ""):
        penalty += 1.0
    return round(min(12.0, penalty), 2)

def validate_content(subject: str, body: str = "", html: str = "") -> dict:
    """Preserve original OMG text/HTML checks. Optional ML is explicitly opt-in.

    The original sklearn artifact is retained but MUST be trusted before enabling
    deserialization. ML confidence is NOT a calibrated security safety score.
    """
    combined = "\n\n".join(x.strip() for x in (body,html) if x and x.strip())
    findings = []
    coverage = {"runtime_text_rules": "complete", "html_inspection": "complete", "ml_classifier": "disabled_optional"}
    for name, fn in (("runtime_text_rules",lambda: inspect_patterns(subject,combined)),
                     ("html_inspection",lambda: inspect_html_content(subject,html or body)),
                     ("fraud_pattern_detection",lambda: inspect_fraud_patterns(subject,body,html)),
                     ("compound_fraud_detection",lambda: inspect_compound_fraud(subject,body,html))):
        try:
            result = fn()
            if not isinstance(result,list):raise TypeError("Invalid inspection response")
            findings.extend(result)
            coverage[name] = "complete"
        except Exception as exc:
            logger.exception("Content inspection failed: %s",name)
            coverage[name] = "failed"
            findings.append({"code": name.upper()+"_FAILED", "category":"INSPECTION_FAILURE",
                             "severity":"HIGH", "confidence":1.0,
                             "message":f"{name} failed ({type(exc).__name__})"})
    try:
        findings.extend(inspect_contextual_risks(subject, body, html))
        coverage["contextual_text_rules"] = "complete"
    except Exception as exc:
        logger.exception("Contextual content inspection failed")
        coverage["contextual_text_rules"] = "failed"
        findings.append({"code": "CONTEXTUAL_TEXT_RULES_FAILED", "category": "INSPECTION_FAILURE",
                         "severity": "CRITICAL", "message": f"Contextual inspection failed ({type(exc).__name__})"})

    # The message's own text already instructs the recipient to verify a
    # payment/account change independently via a previously known channel
    # (VERIFICATION_REQUEST_REVIEW). A genuine attacker never coaches the
    # recipient to call a number they already trust, since that would expose
    # the deception, so demote the overlapping payment-redirection findings
    # to unconfirmed review items instead of an automatic hard block.
    #
    # Guard: skip this downgrade when the message also shows secrecy or
    # call-avoidance language ("keep this confidential", "unavailable for a
    # call", "confirm by replying"). Those counter-signals mean any "verify"
    # wording is a fake self-verification loop back to the attacker, not a
    # genuine instruction to check an independent, already-known channel.
    _secrecy_or_evasion = bool(re.search(
        r"\b(?:keep this (?:confidential|between us|private)|do not (?:tell|mention|inform)|"
        r"don.t (?:tell|mention|inform)|without informing|discreetly)\b"
        r"|\b(?:unavailable|unable|cannot|can.t)\b.{0,15}\b(?:take|answer)\b.{0,10}\bcalls?\b"
        r"|\b(?:unavailable|unable|cannot|can.t)\b.{0,15}\bcall\b"
        r"|\bconfirm\b.{0,20}\bby\s+repl(?:y|ying)\b|\breply\s+to\s+confirm\b",
        combined, re.IGNORECASE,
    ))
    if not _secrecy_or_evasion and any(item.get("code") == "VERIFICATION_REQUEST_REVIEW" for item in findings):
        _PAYMENT_REDIRECTION_CODES = {
            "PAYMENT_REDIRECTION", "INVOICE_PAYMENT_FRAUD",
            "BUSINESS_EMAIL_COMPROMISE", "VENDOR_IMPERSONATION", "PAYMENT_DIVERSION",
        }
        for item in findings:
            if item.get("code") in _PAYMENT_REDIRECTION_CODES and item.get("confirmed") is True:
                item["confirmed"] = False
                item["confidence"] = min(float(item.get("confidence", 0.9) or 0.9), 0.5)
                item["message"] = (
                    str(item.get("message", ""))
                    + " The message itself asks the recipient to verify this change "
                    "independently via a previously known contact, which reduces "
                    "confidence that this is a confirmed live attack."
                )

    if settings.ENABLE_EXPERIMENTAL_TFIDF:
        # Small synthetic catalogue: review-only evidence, never automatic block.
        try:
            from .experimental_tfidf import inspect_patterns as inspect_legacy_patterns
            legacy = inspect_legacy_patterns(subject, combined)
            if legacy:
                risk = float(legacy[0].get("risk_score", 0.0) or 0.0)
                findings.append({
                    "code": "EXPERIMENTAL_TFIDF_REVIEW",
                    "category": "EXPERIMENTAL_REVIEW",
                    "severity": "MEDIUM" if risk >= 65.0 else "LOW",
                    "confidence": 0.5,
                    "message": "Experimental synthetic TF-IDF catalogue matched. Manual review recommended; not a validated model.",
                })
                coverage["experimental_tfidf"] = "matched_review_only"
            else:
                coverage["experimental_tfidf"] = "no_match"
        except Exception as exc:
            logger.exception("Optional experimental TF-IDF inspection failed")
            coverage["experimental_tfidf"] = "optional_unavailable"
    else:
        coverage["experimental_tfidf"] = "disabled_optional"
    model_version="rules-plus-fraud-patterns-v2"
    ml = {"completed": False, "reason": "disabled"}
    if settings.ENABLE_ML or settings.REQUIRE_ML:
        try:
            ml = classify_email(subject,combined)
        except Exception as exc:
            logger.exception("ML inspection failed")
            ml={"completed":False,"reason":type(exc).__name__}
        if ml.get("completed") is True:
            coverage["ml_classifier"]="complete"
            model_version=ml.get("model_version",model_version)
            if ml.get("finding"):
                findings.append(ml["finding"])
        else:
            coverage["ml_classifier"]="required_unavailable" if settings.REQUIRE_ML else "optional_unavailable"
            if settings.REQUIRE_ML:
                findings.append({"code":"ML_INSPECTION_INCOMPLETE","category":"INSPECTION_FAILURE",
                                 "severity":"HIGH", "confidence":1.0,
                                 "message":"Required email ML inspection unavailable."})
    elif settings.REQUIRE_ML:
        coverage["ml_classifier"]="required_unavailable"
        findings.append({"code":"ML_INSPECTION_INCOMPLETE","category":"INSPECTION_FAILURE",
                         "severity":"HIGH", "confidence":1.0,
                         "message":"Required email ML inspection disabled."})
    
    multilingual = {
        "completed": False,
        "reason": "disabled"
    }

    enable_multilingual = (
        os.getenv(
            "OMG_ENABLE_MULTILINGUAL_ML",
            "false"
        ).strip().lower()
        in {"true", "1", "yes", "on"}
    )

    if enable_multilingual:

        try:

            from .multilingual_classifier import classify_multilingual
            multilingual = classify_multilingual(
                subject,
                combined
            )

            if multilingual.get("completed") is True:

                coverage["multilingual_ml"] = "complete"

                finding = multilingual.get("finding")

                if finding:

                    existing_ml_review = any(
                        item.get("category")
                        == "ML_CLASSIFICATION"
                        and item.get("severity")
                        == "MEDIUM"
                        for item in findings
                    )

                    if not existing_ml_review:
                        findings.append(finding)

            else:

                coverage["multilingual_ml"] = (
                    "optional_unavailable"
                )

        except Exception:

            logger.exception(
                "Multilingual ML inspection failed"
            )

            coverage["multilingual_ml"] = (
                "optional_unavailable"
            )

    else:

        coverage["multilingual_ml"] = (
            "disabled_optional"
        )

    try:
        penalty = contextual_penalty(subject, body, html)
        coverage["contextual_signals"] = "complete"
    except Exception as exc:
        logger.exception("Contextual signal scoring failed")
        penalty = 0.0
        coverage["contextual_signals"] = "optional_unavailable"
    detected_categories = sorted({str(item.get("category")) for item in findings if item.get("category") in SCAM_CATEGORIES})

    logger.info(
        "OMG CONTENT VALIDATION: findings=%s, codes=%s, coverage=%s",
        len(findings),
        [item.get("code") for item in findings],
        coverage,
    )
    
    
    return {
        "findings": findings,
        "coverage": coverage,
        "model_version": model_version,
        "context_penalty": penalty,
        "detected_scam_categories": detected_categories,

        "ml_prediction": {
            k: v
            for k, v in ml.items()
            if k != "finding"
        },

        "multilingual_prediction": {
            k: v
            for k, v in multilingual.items()
            if k != "finding"
        }
    }
