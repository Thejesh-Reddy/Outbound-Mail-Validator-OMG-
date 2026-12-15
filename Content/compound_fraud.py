"""Compound outbound policy findings; not proof of sender identity."""
import re
from bs4 import BeautifulSoup
from .context_analysis import credential_requests

def inspect_compound_fraud(subject, body, html=""):
    text = BeautifulSoup((body or "") + "\n" + (html or ""), "html.parser").get_text(" ", strip=True)[:100000]
    # Remove explicit preventive clauses, not entire messages.
    clauses = re.split(r"(?<=[.!?;])\s+|\n+|\b(?:but|however|instead)\b", text, flags=re.I)
    active = " ".join(c for c in clauses if not re.match(r"\s*(?:please\s+)?(?:never|do not|don't|must not|should not)\s+(?:send|share|provide|transfer|pay|approve|disclose|purchase)\b", c, re.I))
    def has(pattern):
        return bool(re.search(pattern, active, re.I))
    findings = []
    def add(code, reason, severity="HIGH"):
        findings.append(dict(code=code, category=code, severity=severity, confidence=0.95, confirmed=True, message=reason))
    secret = r"\b(?:passwords?|recovery codes?|authentication codes?|verification codes?|six[- ]digit codes?|one[- ]time (?:banking )?codes?|otps?)\b"
    if credential_requests(active) or (has(secret) and has(r"\b(?:we need|reply with|send (?:it|both|us the code)|email a copy)\b")):
        add("AUTH_SECRET_DISCLOSURE", "Request to disclose authentication secrets.", "CRITICAL")
    if has(secret) and has(r"\b(?:reply with|send us|send it)\b") and has(r"\bapprove (?:the |a )?(?:sign[- ]in prompt|request|authentication prompt)\b"):
        add("MFA_APPROVAL_MANIPULATION", "Authentication code disclosure combined with approval of a sign-in request.", "CRITICAL")
    payment = has(r"\b(?:arrange|make|handle|release|process|send|transfer|wire|pay|replace|update)\b.{0,85}\b(?:transfer|payment|amount|funds|bank details|reimbursement|account|invoice)\b|\b(?:transfer|pay|wire)\s+(?:the|an?|your|funds|money)\b")
    bypass = has(r"\b(?:cannot wait for|no need to contact|do not wait for|do not delay.{0,45}usual|do not involve|do not call|not available for a call|cannot take calls|rather than the finance)\b")
    secrecy = has(r"\b(?:keep|maintain)\b.{0,45}\b(?:confidential|private|secret|between us)\b|\bdo not circulate\b")
    if payment and (bypass or secrecy):
        add("PAYMENT_CONTROL_BYPASS", "Payment instruction combined with secrecy or avoidance of normal verification.")
    if has(r"\b(?:gift cards?|vouchers?)\b") and has(r"\b(?:purchase|buy)\b") and has(r"\b(?:email|send|reply with|share)\b.{0,65}\b(?:redemption|activation|voucher) codes?\b"):
        add("GIFT_CARD_CODE_HARVESTING", "Purchase of gift cards or vouchers combined with disclosure of redemption codes.")
    if has(r"\b(?:reward|prize|winnings)\b") and has(r"\b(?:deposit|fee)\b") and has(r"\b(?:required before|before it can be issued|release|claim)\b") and payment:
        add("ADVANCE_FEE_REWARD_FRAUD", "Payment required before a reward or prize is released.")
    if payment and has(r"\b(?:return is guaranteed|guaranteed returns?|risk[- ]free|no risk to your principal)\b"):
        add("GUARANTEED_RETURN_FRAUD", "Payment solicitation combined with guaranteed or risk-free returns.")
    if has(r"\bwallet\b") and has(r"\b(?:send|transfer)\b.{0,70}\b(?:amount|funds|money)\b") and has(r"\b(?:returned with a bonus|double your|doubled|twice the amount)\b"):
        add("CRYPTO_DOUBLING_FRAUD", "Wallet transfer combined with a promise of multiplied returns.")
    return findings
