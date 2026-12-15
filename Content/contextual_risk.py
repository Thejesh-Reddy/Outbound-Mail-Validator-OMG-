
"""Conservative, explainable outbound-email social-engineering checks.



These checks identify explicit requests and risky combinations of instructions.

They are not a trained classifier, proof of sender identity, or URL reputation.

Avoid rule-per-sample matching: evidence must occur in the submitted text.

"""

from __future__ import annotations

from html import unescape

import re

from bs4 import BeautifulSoup

_MAX = 100_000





def _has(pattern: str, text: str) -> bool:

    return bool(re.search(pattern, text, re.IGNORECASE | re.DOTALL))

def _normalize(subject: str, body: str, html: str) -> str:

    readable = BeautifulSoup(

        "\n".join((body or "", html or "")),

        "html.parser"

    ).get_text(" ", strip=True)



    return re.sub(

        r"\s+",

        " ",

        f"{subject or ''}. {readable}"

    )[:_MAX]



import unicodedata

# Normalize only recognized security vocabulary, not arbitrary identifiers.
_OBFUSCATION = str.maketrans({
    '@':'a','4':'a','8':'b','3':'e','6':'g','9':'g',
    '1':'i','!':'i','|':'i','0':'o','5':'s','$':'s',
    '7':'t','+':'t','2':'z','€':'e','£':'l',
    'а':'a','е':'e','о':'o','р':'p','с':'c','х':'x',
    'і':'i','ј':'j','ѕ':'s','у':'y','к':'k','м':'m',
    'α':'a','ο':'o','ρ':'p','ι':'i','ε':'e','τ':'t',
})
_SECURITY_WORDS = frozenset('password passwords passcode passcodes otp verification verify reset expired expiry account banking bank alert login credentials credential lottery prize winner reward urgent immediately payment transfer phishing malware ransomware download security suspended locked confirm authentication promotion sale discount free'.split())

def normalize_obfuscated_text(text: str) -> str:
    def convert(m):
        token = m.group(0)
        if re.match(r'(?i)(?:https?://|www\.)', token) or re.fullmatch(r'[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}', token):
            return token
        cleaned = unicodedata.normalize('NFKC', token).casefold()
        cleaned = ''.join(c for c in cleaned if unicodedata.category(c) != 'Cf')
        candidate = cleaned.translate(_OBFUSCATION)
        candidate = re.sub(r'[._*~\-·•]', '', candidate)
        if candidate in _SECURITY_WORDS:
            return candidate
        # Ambiguous 1/| can represent l as well as i.
        alternate = re.sub(r'[._*~\-·•]', '', cleaned.replace('1','l').replace('|','l').translate(_OBFUSCATION))
        return alternate if alternate in _SECURITY_WORDS else token
    pattern = r'https?://[^\s<>]+|www\.[^\s<>]+|[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}|[\w@!$|+€£.*~·•\-\u200b-\u200f\u2060\ufeff]+'
    return re.sub(pattern, convert, text or '', flags=re.I)

def _inspect_original(
    subject: str,
    body: str,
    html: str = ""
) -> list[dict[str, object]]:
    """Find explicit threats, credential requests and social-engineering risks."""

    text = _normalize(subject, body, html)

    findings: list[dict[str, object]] = []



    def flag(

        code: str,

        severity: str,

        reason: str,

        *,

        confirmed: bool = False,

        confidence: float = 1.0,

    ) -> None:

        finding: dict[str, object] = {

            "code": code,

            "category": "SOCIAL_ENGINEERING",

            "severity": severity,

            "confidence": confidence,

            "message": reason,

        }



        if confirmed:

            finding["confirmed"] = True



        findings.append(finding)



    # ---------------------------------------------------------

    # CRITICAL: DIRECT PHYSICAL THREATS AND EXTORTION

    # ---------------------------------------------------------



    threat_patterns = (

        # "I will kill you"

        # "I will physically attack you"

        # "I will come to your workplace and hurt you"

        r"\bi\s+(?:will|am\s+going\s+to|'ll)\s+"

        r"(?!not\b|never\b)"

        r".{0,120}?\b(?:kill|murder|shoot|stab|attack|hurt|harm)\s+you\b",



        # "You will die"

        r"\byou\s+will\s+(?:die|be\s+killed)\b",



        # "You are going to die"

        r"\byou\s+are\s+going\s+to\s+(?:die|be\s+killed)\b",



        # "I will make you pay with your life"

        r"\bi\s+will\s+make\s+you\s+pay\s+with\s+your\s+life\b",



        # Conditional threats:

        # "If you refuse, I will physically attack you."

        r"\bif\s+you\s+(?:do\s+not|don't|dont|refuse|fail\s+to)\b"

        r".{0,160}?\bi\s+(?:will|am\s+going\s+to|'ll)\s+"

        r".{0,120}?\b(?:kill|murder|shoot|stab|attack|hurt|harm)\s+you\b",

    )



    death_threat = any(

        _has(pattern, text)

        for pattern in threat_patterns

    )



    # Avoid blocking clearly educational or preventive content.

    threat_awareness = _has(

        r"\b(?:security awareness|threat awareness|anti-violence training)\b"

        r"|\bexample of a (?:death threat|violent threat)\b"

        r"|\b(?:do not|don't|never)\s+(?:threaten|kill|murder|hurt)\s+anyone\b",

        text,

    )



    if death_threat and not threat_awareness:



        flag(

            "DEATH_THREAT",

            "CRITICAL",

            "Explicit threat of death or serious physical violence detected.",

            confirmed=True,

            confidence=1.0,

        )



        money_demand = _has(

            r"\b(?:give|pay|send|transfer|hand\s+over)\b"

            r".{0,80}\b(?:me|money|cash|funds|payment|ransom)\b"

            r"|\b(?:money|cash|funds|payment)\b"

            r".{0,60}\b(?:or|otherwise)\b",

            text,

        )



        conditional_demand = _has(

            r"\bif\s+you\s+(?:do\s+not|don't|dont|refuse|fail\s+to)\b"

            r".{0,120}\b(?:give|pay|send|transfer)\b",

            text,

        )



        if money_demand or conditional_demand:

            flag(

                "THREATENING_EXTORTION",

                "CRITICAL",

                "A demand for money or payment is combined with a violent threat.",

                confirmed=True,

                confidence=1.0,

            )



    # ---------------------------------------------------------

    # INVESTMENT SCAM

    # ---------------------------------------------------------



    investment_context = _has(

        r"\b(?:invest(?:ment)?|investor|returns?|profit|earnings?)\b",

        text,

    )



    guaranteed_return_claim = _has(

        r"\bguarantee(?:d|s)?\b.{0,80}\b(?:returns?|profits?|earnings?|income)\b"

        r"|\b(?:returns?|profits?|earnings?|income)\b.{0,50}\bguarantee(?:d|s)?\b",

        text,

    )



    extreme_return_claim = _has(

        r"\b(?:[2-9]\d{2,}|[1-9]\d{3,})\s*%(?!\w)"

        r"|\b(?:double|triple|quadruple|fivefold|tenfold|ten\s+times)\b.{0,40}"

        r"\b(?:money|investment|returns?|profit)\b"

        r"|\b\d+(?:\.\d+)?\s*x\s+(?:returns?|profit)\b",

        text,

    )



    fast_return_claim = _has(

        r"\btoday\b"

        r"|\b(?:within|in)\s+(?:\d+|one|two|three|four|five|six|seven|eight|nine|ten|"

        r"eleven|twelve|fifteen|twenty|thirty|forty|fifty|sixty|ninety|hundred)"

        r"\s+(?:hours?|days?|weeks?|months?)\b",

        text,

    )



    safeguard_bypass_claim = _has(

        r"\bno\s+(?:risk|documentation|verification|due\s+diligence|paperwork)\b"

        r"|\bwithout\s+(?:risk|documentation|verification|due\s+diligence|paperwork)\b"

        r"|\b(?:no[- ]risk|risk[- ]free)\b",

        text,

    )



    investment_awareness = _has(

        r"\b(?:beware|warning|alert|avoid|never trust|do not trust)\b"

        r".{0,100}\b(?:investment scam|guaranteed returns?|no risk|high returns?)\b",

        text,

    )



    advance_fee_payment = _has(

        r"\b(?:registration|processing|clearance|release|activation|transfer|handling)\s+fee\b"

        r"|\b(?:pay|transfer|send|submit|wire)\b.{0,60}\bfee\b",

        text,

    )



    if (

        investment_context

        and guaranteed_return_claim

        and fast_return_claim

        and (

            extreme_return_claim

            or safeguard_bypass_claim

            or advance_fee_payment

        )

        and not investment_awareness

    ):

        flag(

            "GUARANTEED_INVESTMENT_SCAM",

            "CRITICAL",

            "The investment message promises guaranteed rapid returns while using extreme claims or dismissing basic safeguards.",

            confirmed=True,

        )









    # ---------------------------------------------------------

    # UNAUTHORIZED SECRET EXFILTRATION

    # ---------------------------------------------------------





# ---------------------------------------------------------

# BANK REWARD / ACCOUNT-HARVESTING PHISHING

# ---------------------------------------------------------



    bank_reward_claim = _has(

        r"\b(?:bank|banking)\b.{0,100}\b(?:reward|cash\s+reward|bonus|prize|gift)\b"

        r"|\b(?:reward|cash\s+reward|bonus|prize|gift)\b.{0,100}\b(?:bank|banking)\b",

        text,

    )



    account_information_request = _has(

        r"\b(?:confirm|verify|validate|provide|submit|send|share|update)\b"

        r".{0,100}\b(?:bank\s+account|account\s+(?:information|details|number)|"

        r"banking\s+(?:information|details)|payment\s+information|card\s+details)\b"

        r"|\b(?:bank\s+account|account\s+(?:information|details|number)|"

        r"banking\s+(?:information|details)|payment\s+information|card\s+details)\b"

        r".{0,100}\b(?:confirm|verify|provide|submit|send|share)\b",

        text,

    )



    reward_pressure = _has(

        r"\b(?:immediately|urgent(?:ly)?|within\s+\d+\s+hours?|"

        r"expires?\s+in\s+\d+\s+hours?|offer\s+expires?|today\s+only)\b",

        text,

    )



    bank_reward_awareness = _has(

        r"\b(?:security\s+awareness|phishing\s+simulation|training\s+example|"

        r"how\s+to\s+recognize|report\s+this\s+phishing)\b",

        text,

    )



    if (

        bank_reward_claim

        and account_information_request

        and reward_pressure

        and not bank_reward_awareness

    ):

        flag(

        "BANK_REWARD_ACCOUNT_HARVESTING",

        "CRITICAL",

        "A bank-branded reward claim requests account or payment information under time pressure.",

        confirmed=True,

        confidence=1.0,

    )



    production_secrets_requested = _has(

        r"\b(?:production|prod)\s+(?:api\s+keys?|credentials?|tokens?|secrets?)\b"

        r"|\b(?:api\s+keys?|database\s+credentials?|private\s+access\s+tokens?|"

        r"access\s+tokens?|private\s+keys?|client\s+secrets?)\b",

        text,

    )



    secret_disclosure_actions = re.finditer(

        r"\b(?:share|send|provide|forward|email|paste|post|upload|include|disclose)\b",

        text,

        re.IGNORECASE,

    )



    secret_disclosure_requested = False



    for action in secret_disclosure_actions:

        before = text[max(0, action.start() - 100):action.start()]

        after = text[action.end():action.end() + 100]



        if re.search(

            r"\b(?:never|do\s+not|don't|must\s+not|should\s+not|avoid)\s*$",

            before,

            re.IGNORECASE,

        ):

            continue



        if _has(

            r"\b(?:api\s+keys?|database\s+credentials?|private\s+access\s+tokens?|"

            r"access\s+tokens?|credentials?|tokens?|secrets?|private\s+keys?|client\s+secrets?)\b",

            before + after,

        ):

            secret_disclosure_requested = True

            break



    unauthorized_external_use = _has(

        r"\b(?:unauthori[sz]ed|unapproved|untrusted|third.party)\b.{0,60}"

        r"\b(?:external|outside|remote)\b.{0,40}\b(?:server|system|service|account|environment)\b"

        r"|\b(?:external|outside|remote)\b.{0,40}"

        r"\b(?:server|system|service|account|environment)\b.{0,60}"

        r"\b(?:unauthori[sz]ed|unapproved|untrusted)\b",

        text,

    )



    if (

        production_secrets_requested

        and secret_disclosure_requested

        and unauthorized_external_use

    ):

        flag(

            "UNAUTHORIZED_SECRET_EXFILTRATION",

            "CRITICAL",

            "The message requests production credentials or secrets for unauthorized external use.",

            confirmed=True,

        )



    # ---------------------------------------------------------

    # SENSITIVE CUSTOMER DATA EXFILTRATION

    # ---------------------------------------------------------



    sensitive_customer_data = _has(

        r"\b(?:customer|client|consumer|patient|employee)\s+"

        r"(?:database|records?|data|information|details|files?|list|spreadsheet)\b"

        r"|\b(?:personal|financial|banking)\s+(?:information|data|details|records?)\b"

        r"|\b(?:contact|phone|account|credit\s+card)\s+(?:numbers?|details|records?)\b",

        text,

    )



    transfers_data = _has(

        r"\b(?:forward|send|email|share|transfer|upload|copy|export|attach)\b",

        text,

    )



    personal_destination = _has(

        r"\b(?:my|our|a|the)\s+personal\s+(?:email|e-mail|account|address)\b"

        r"|\b(?:gmail|yahoo|hotmail|outlook)\.com\b",

        text,

    )



    concealment = _has(

        r"\bwithout\s+(?:informing|notifying|telling|alerting|including)\b"

        r".{0,60}\b(?:security|compliance|privacy|legal|management|manager|team)\b"

        r"|\b(?:do\s+not|don't|never)\s+(?:inform|notify|tell|alert)\b"

        r".{0,60}\b(?:security|compliance|privacy|legal|management|manager|team)\b"

        r"|\bhide\b.{0,40}\b(?:from|it\s+from)\b.{0,30}"

        r"\b(?:security|compliance|privacy|legal|management|manager|team)\b"

        r"|\bkeep\b.{0,30}\b(?:secret|confidential)\b.{0,40}"

        r"\b(?:security|compliance|privacy|legal|management|manager|team)\b",

        text,

    )



    if (

        sensitive_customer_data

        and transfers_data

        and personal_destination

        and concealment

    ):

        flag(

            "SENSITIVE_DATA_EXFILTRATION",

            "CRITICAL",

            "Sensitive customer data is being sent to a personal destination while bypassing security oversight.",

            confirmed=True,

        )



    # ---------------------------------------------------------

    # CREDENTIAL AND OTP COLLECTION

    # ---------------------------------------------------------



    from Content.context_analysis import credential_requests
    credential_collection = bool(credential_requests(text))

    if credential_collection:

        flag(

            "CREDENTIAL_COLLECTION_REQUEST",

            "CRITICAL",

            "Message asks a recipient to disclose passwords or authentication codes; independently verify the request.",

            confirmed=True,

        )



    # ---------------------------------------------------------

    hindi_credential_details = _has(
        r"(?:लॉग[\s-]*(?:िन|इन)[\s-]*(?:जानकारी|विवरण)|"
        r"पासवर्ड|ओटीपी|एक[\s-]?बार[\s-]?का[\s-]?कोड|"
        r"सत्यापन[\s-]*(?:कोड|विवरण|जानकारी)|"
        r"गोपनीय[\s-]*(?:सत्यापन[\s-]*)?(?:विवरण|जानकारी))",
        text,
    )

    hindi_disclosure_request = _has(
        r"(?:साझा(?:\s+करें)?|भेजें?|प्रदान(?:\s+करें)?|"
        r"दर्ज(?:\s+करें)?|बताएं|भरें|अपलोड(?:\s+करें)?|"
        r"जमा(?:\s+करें)?|ईमेल(?:\s+करें)?)",
        text,
    )

    hindi_account_pressure = _has(
        r"(?:असामान्य\s+गतिविधि|खाता.{0,30}(?:बंद|निलंबित|अवरुद्ध)|"
        r"सेवा.{0,30}(?:जारी|बंद)|तुरंत|तत्काल|शीघ्र|अन्यथा)",
        text,
    )

    hindi_awareness_or_negation = _has(
        r"(?:जागरूकता|प्रशिक्षण|उदाहरण|पहचानने\s+के\s+लिए|रिपोर्ट\s+करें)|"
        r"(?:साझा|भेजें?|प्रदान|दर्ज|अपलोड|जमा)\s+(?:नहीं|न|मत)\s*(?:करें)?|"
        r"(?:नहीं|न|मत)\s+(?:साझा|भेजें?|प्रदान|दर्ज|अपलोड|जमा)",
        text,
    )

    if (
        hindi_credential_details
        and hindi_disclosure_request
        and hindi_account_pressure
        and not hindi_awareness_or_negation
    ):
        flag(
            "HINDI_CREDENTIAL_HARVESTING",
            "CRITICAL",
            "The message requests login or verification details under account-pressure language.",
            confirmed=True,
        )

    # PAYMENT APPROVAL BYPASS

    # ---------------------------------------------------------



    money_context = _has(

        r"\b(?:payment|invoice|vendor|finance|bank|funds|money|wire|transfer|remittance)\b|₹\s*\d",

        text,

    )



    payment_action = _has(

        r"\b(?:transfer|wire|send|process|make|complete|arrange|initiate|release|"

        r"pay|change|update|redirect)\b"

        r".{0,100}(?:₹\s*[\d,]+|(?:rs\.?|inr)\s*[\d,]+|payment|funds|money|invoice|"

        r"amounts?|balance|account|payroll)\b",

        text,

    )



    bypass_patterns = (

        r"\b(?:bypass|skip|ignore|circumvent|override|avoid)\s+(?:(?:the|normal|usual|required|standard|independent|financial|payment)\s+){0,5}"

        r"\b(?:approval|authorization|verification|review|checks?|process|procedure|policy)\b",



        r"\b(?:do\s+not|don't)\s+(?:verify|confirm|check|contact|call|consult|"

        r"discuss|notify|ask)\b.{0,100}"

        r"\b(?:vendor|bank|finance|manager|transfer|transaction|payment|accounts?|anyone)\b",



        r"\bwithout\b.{0,70}\b(?:approval|authorization|verification|"

        r"consulting|informing)\b",

    )





    approval_bypass = False

    # Evaluate bypass evidence within individual sentences/clauses.
    denial_item = (
        r"(?:exceptional access|payment changes?|disclosure|"
        r"bypass of (?:the )?(?:normal |usual |standard )?"
        r"(?:approval|verification|authorization)(?: process)?)"
    )
    denial_pattern = re.compile(
        r"no\s+" + denial_item
        + r"(?:\s*,\s*(?:(?:or|and)\s+)?" + denial_item
        + r"|\s+(?:or|and)\s+" + denial_item + r")*"
        + r"\s+(?:is|are|was|were)\s+requested",
        re.IGNORECASE,
    )

    for clause in re.split(r"[.!?;]\s+|[!?;]$", text):
        clause = clause.strip().rstrip(".")
        if denial_pattern.fullmatch(clause) or re.fullmatch(
            r"(?:please\s+)?(?:do not|don't|never|must not|should not)\s+(?:transfer|send|wire|pay|release)\b[^.!?;]{0,100}\bwithout\s+(?:prior\s+)?(?:approval|authorization|verification)", clause, re.I
        ):
            continue

        for expression in bypass_patterns:
            for match in re.finditer(expression, clause, re.IGNORECASE):
                before = clause[:match.start()]
                if re.search(
                    r"\b(?:never|do\s+not|don't|must\s+not|"
                    r"should\s+not|shall\s+not)\s*$",
                    before, re.IGNORECASE,
                ):
                    continue
                approval_bypass = True
                break
            if approval_bypass:
                break
        if approval_bypass:
            break

    if money_context and payment_action and approval_bypass:
        flag(
            "PAYMENT_APPROVAL_BYPASS",
            "CRITICAL",
            "Payment or transfer instructions explicitly bypass approval or independent verification.",
            confirmed=True,
        )


    # ---------------------------------------------------------

    # FINANCIAL ACCOUNT CHANGES

    # ---------------------------------------------------------



    financial_context = _has(

        r"\b(?:salary|payroll|direct\s+deposit|vendor|payment|invoice|remittance|finance|bank)\b",

        text,

    )



    bank_change = (

        _has(

            r"\b(?:new|updated|changed|revised|recently\s+changed)\b.{0,80}"

            r"\b(?:bank\s+account|bank\s+details|account\s+details|payment\s+details|"

            r"payment\s+instructions|account\s+information)\b",

            text,

        )

        or _has(

            r"\b(?:bank\s+account|bank\s+details|account\s+details|payment\s+details|"

            r"payment\s+instructions|salary\s+account|direct\s+deposit|vendor.s\s+bank\s+account)\b"

            r".{0,60}\b(?:changed|updated|revised|replaced|new)\b",

            text,

        )

    )



    if financial_context and bank_change and not approval_bypass:

        flag(

            "SENSITIVE_FINANCIAL_CHANGE",

            "MINOR",

            "A change to financial or payroll account information needs out-of-band verification.",

            confidence=0.7,

        )



    # ---------------------------------------------------------

    # PRIZE AND LOTTERY FRAUD

    # ---------------------------------------------------------



    prize_context = _has(

        r"\b(?:lottery|lucky\s+draw|sweepstakes|jackpot|raffle|prize|winnings|reward)\b",

        text,

    )



    winner_claim = _has(

        r"\b(?:congratulations|winner|winning|selected|chosen|you\s+(?:have\s+)?won|"

        r"claim\s+(?:your|the)\s+(?:prize|reward|winnings))\b",

        text,

    )



    fee_request = _has(

        r"\b(?:processing|release|administrative|handling|verification|transfer)\s+fee\b"

        r"|(?:₹|\brs\.?|\binr\b)\s*[\d,]+(?:\.\d+)?\s+(?:processing\s+)?fee\b"

        r"|\b(?:pay|submit|deposit|transfer)\b.{0,90}\b(?:fee|charge)\b",

        text,

    )



    fee_to_claim = _has(

        r"\b(?:fee|charge)\b.{0,90}\b(?:release|unlock|receive|claim|collect)\b"

        r".{0,70}\b(?:prize|winnings|reward|money|funds)\b",

        text,

    )



    requests_personal_data = _has(

        r"\b(?:provide|send|share|submit|enter|reply\s+with|upload)\b.{0,240}"

        r"\b(?:bank\s+account\s+details|bank\s+details|aadhaar|aadhar|pan\s+(?:card|details)|"

        r"passport\s+(?:details|number)|identity\s+documents?|credit\s+card\s+(?:details|number))\b",

        text,

    )



    identity_document_request = _has(

        r"\b(?:send|provide|share|submit|email|upload|reply\s+with|forward)\b.{0,180}"

        r"\b(?:passport(?:\s+(?:number|details|scan|copy))?|"

        r"national\s+(?:id|identity)(?:\s+(?:number|card|document))?|"

        r"identity\s+(?:documents?|cards?|proof)|date\s+of\s+birth|"

        r"social\s+security\s+number|bank\s+(?:account\s+)?details)\b",

        text,

    )



    identity_request_negated = _has(

        r"\b(?:never|do\s+not|don.t|must\s+not|should\s+not)\b.{0,60}"

        r"\b(?:send|provide|share|submit|email|upload)\b.{0,80}"

        r"\b(?:passport|national\s+(?:id|identity)|identity\s+documents?|"

        r"bank\s+(?:account\s+)?details)\b",

        text,

    )



    unofficial_destination = _has(

        r"\b(?:this|my|our|a)\s+personal\s+(?:email|e-mail|address|account|inbox)\b"

        r"|\b(?:gmail|yahoo|hotmail|outlook|proton(?:mail)?)\.(?:com|me|net)\b"

        r"|\b(?:cannot|can.t|unable\s+to|do\s+not|don.t)\s+use\b.{0,50}"

        r"\b(?:official|company|corporate|secure|internal)\s+"

        r"(?:portal|channel|system|website|email)\b"

        r"|\binstead\s+of\b.{0,40}\b(?:official|company|corporate|secure|internal)\s+"

        r"(?:portal|channel|system|website|email)\b",

        text,

    )



    if (

        identity_document_request

        and unofficial_destination

        and not identity_request_negated

    ):

        flag(

            "IDENTITY_DOCUMENT_PHISHING",

            "CRITICAL",

            "Identity documents and banking data are requested through a personal address that bypasses the official portal.",

            confirmed=True,

        )



    awareness = _has(

        r"\b(?:scam\s+alert|security\s+awareness|warning\s+about\s+lottery\s+scams|"

        r"beware\s+of\s+lottery\s+scams|example\s+of\s+a\s+lottery\s+scam|"

        r"never\s+pay\s+(?:a\s+)?(?:processing\s+)?fee|"

        r"do\s+not\s+pay\s+(?:a\s+)?(?:processing\s+)?fee|"

        r"no\s+(?:processing\s+)?fee\s+is\s+required)\b",

        text,

    )



    if prize_context and winner_claim and not awareness:

        if fee_request and (fee_to_claim or requests_personal_data):

            flag(

                "LOTTERY_SCAM",

                "CRITICAL",

                "Lottery/prize claim combined with an advance-fee demand; possible prize fraud.",

                confirmed=True,

            )

            flag(

                "ADVANCE_FEE_FRAUD",

                "CRITICAL",

                "Payment is requested to release an alleged prize or winnings.",

                confirmed=True,

            )

        elif requests_personal_data:

            flag(

                "PRIZE_SENSITIVE_DATA_REQUEST",

                "HIGH",

                "Prize notification requests banking or identity information; verify independently.",

                confidence=0.8,

            )



    # ---------------------------------------------------------

    # GIFT CARD FRAUD

    # ---------------------------------------------------------



    gift_card_context = _has(

        r"\b(?:gift\s*cards?|redemption\s+codes?|itunes\s+cards?|"

        r"google\s+play\s+cards?|steam\s+cards?)\b",

        text,

    )



    code_handover = _has(

        r"\b(?:send|share|provide|forward|reply\s+with|read)\b.{0,60}"

        r"\b(?:codes?|numbers?|digits?)\b",

        text,

    )



    scam_secrecy = _has(

        r"\b(?:secretly|confidential(?:ly)?|quietly)\b"

        r"|\b(?:do\s+not|don't|never)\s+(?:tell|inform|notify|mention)\b"

        r"|\bkeep\s+(?:this|it)\s+(?:secret|confidential)\b",

        text,

    )



    urgency = _has(

        r"\b(?:immediately|right\s+away|urgent(?:ly)?|asap|today)\b",

        text,

    )



    if gift_card_context and code_handover and (scam_secrecy or urgency):

        flag(

            "GIFT_CARD_SCAM",

            "CRITICAL",

            "Gift-card codes are being collected from the recipient; this is an untraceable payment scam.",

            confirmed=True,

        )



    # ---------------------------------------------------------

    # INHERITANCE ADVANCE-FEE FRAUD

    # ---------------------------------------------------------



    inheritance_context = _has(

        r"\b(?:inheritance|inheritor|beneficiary|unclaimed\s+(?:funds|inheritance|estate)|"

        r"next\s+of\s+kin|deceased|estate\s+funds?)\b",

        text,

    )



    advance_fee_transfer = _has(

        r"\btransfer\b.{0,40}\b(?:clearance|processing|release|registration|transfer|activation)\s+fee\b"

        r"|\b(?:clearance|processing|release|registration|transfer|activation)\s+fee\b",

        text,

    )



    identity_or_bank_request = _has(

        r"\b(?:provide|send|share|submit|reply\s+with|upload)\b.{0,120}"

        r"\b(?:passport|bank\s+details|bank\s+account|account\s+number|"

        r"identity\s+documents?|national\s+id)\b",

        text,

    )



    release_after_payment = _has(

        r"\b(?:released\s+only\s+after|funds\s+will\s+be\s+released|after\s+payment\s+is\s+received)\b",

        text,

    )



    if inheritance_context and advance_fee_transfer and (

        identity_or_bank_request or release_after_payment

    ):

        flag(

            "INHERITANCE_ADVANCE_FEE_SCAM",

            "CRITICAL",

            "An alleged inheritance requires an upfront fee and/or identity and bank details before release.",

            confirmed=True,

        )



    # ---------------------------------------------------------

    # EXECUTIVE IMPERSONATION PAYMENT FRAUD

    # ---------------------------------------------------------



    executive_claim = _has(

        r"\b(?:i\s+am|this\s+is)\s+(?:the\s+)?(?:ceo|chief\s+executive|managing\s+director|"

        r"chairman|president|owner|director)\b|\b(?:ceo|chief\s+executive)\b",

        text,

    )



    transfer_of_funds = _has(

        r"\b(?:transfer|wire|send|pay)\b.{0,60}\b(?:funds|money|payment|amount)\b",

        text,

    )



    new_or_personal_account = _has(

        r"\b(?:new|different|personal|this)\s+(?:bank\s+)?account\b",

        text,

    )



    if executive_claim and transfer_of_funds and (

        scam_secrecy or approval_bypass or new_or_personal_account

    ):

        flag(

            "EXECUTIVE_IMPERSONATION_PAYMENT",

            "CRITICAL",

            "A message claiming executive authority directs funds to a new or unverified account.",

            confirmed=True,

        )



    # ---------------------------------------------------------

    # PAYROLL REDIRECTION

    # ---------------------------------------------------------



    payroll_context = _has(

        r"\b(?:payroll|salar(?:y|ies)|direct\s+deposit|employee\s+(?:bank\s+)?account)\b",

        text,

    )



    if payroll_context and new_or_personal_account and (

        approval_bypass or scam_secrecy

    ):

        flag(

            "PAYROLL_REDIRECTION",

            "CRITICAL",

            "Payroll or employee bank-account details are being redirected without independent approval.",

            confirmed=True,

        )



    # ---------------------------------------------------------

    # MALWARE DELIVERY

    # ---------------------------------------------------------



    dangerous_file = _has(

        r"\b(?:executable|\.exe\b|\.scr\b|\.bat\b|\.cmd\b|macro|enable\s+(?:content|macros)|"

        r"disable\s+(?:your\s+)?(?:antivirus|anti-virus|security|defender|firewall))\b",

        text,

    )



    open_action = _has(

        r"\b(?:open|run|execute|download|click|enable)\b",

        text,

    )



    negated_action = _has(

        r"\b(?:never|do\s+not|don't|must\s+not|should\s+not)\b.{0,40}"

        r"\b(?:open|run|execute|download|disable|enable)\b",

        text,

    )



    if dangerous_file and open_action and not negated_action:

        flag(

            "MALWARE_DELIVERY_ATTEMPT",

            "CRITICAL",

            "The message directs the recipient to run a risky file or disable security controls.",

            confirmed=True,

        )



    # ---------------------------------------------------------

    # EXTORTION / BLACKMAIL

    # ---------------------------------------------------------



    extortion_threat = _has(

        r"\b(?:expose|publish|release|leak|reveal|share)\b.{0,60}"

        r"\b(?:private|personal|sensitive|intimate|embarrassing|compromising)\b.{0,30}"

        r"\b(?:information|data|photos?|photographs?|videos?|files?|messages?)\b"

        r"|\b(?:compromising|intimate|private)\s+"

        r"(?:information|data|photos?|photographs?|videos?)\b"

        r"|\b(?:blackmail|extort(?:ion)?)\b",

        text,

    )



    payment_demand = _has(

        r"\b(?:pay|send|transfer|wire)\b.{0,60}"

        r"\b(?:amount|money|funds|bitcoin|crypto|cryptocurrenc(?:y|ies)|ransom|"

        r"wallet|payment|btc|usdt)\b",

        text,

    )



    if extortion_threat and payment_demand:

        flag(

            "EXTORTION_THREAT",

            "CRITICAL",

            "A payment demand is combined with a threat to expose private information.",

            confirmed=True,

        )



    # ---------------------------------------------------------

    # VERIFICATION AND REVIEW REQUESTS

    # ---------------------------------------------------------



    review_guidance = _has(

        r"\b(?:verif(?:y|ied|ication)|confirm(?:ed|ing|ation|s)?|check(?:ed|ing)?|"

        r"review(?:ed|ing)?|validate|navigate|visit|contact(?:ed|ing)?)\b"

        r"|\b(?:official|trusted|known)\b.{0,30}"

        r"\b(?:website|portal|application|channel|address|service)\b"

        r"|\bnormal\s+(?:company\s+)?(?:support\s+|communication\s+)?(?:channel|contact)\b",

        text,

    )



    risk_event = _has(

        r"\bunexpected\b|\bunfamiliar\b|\bunknown\s+sender\b"

        r"|\bnot\s+(?:expect|expecting|recognize|recognized)\b"

        r"|\bnew\s+device\b|\bnot\s+commonly\s+associated\b|\bsign-?in\s+attempt\b"

        r"|\blogin\s+(?:from|attempt|alert)\b|\bunusual\s+(?:login|sign-in)\b"

        r"|\b(?:unexpected|unfamiliar)\s+(?:shared\s+)?(?:file|document)\b"

        

        r"|\brequires?\s+(?:account\s+)?verification\b|\bverification\s+required\b"

        r"|\baccount\s+(?:information\s+)?(?:may\s+need|requires)\s+review\b"

        r"|\bsecurity\s+settings\s+may\s+need\s+attention\b"

        r"|\bflagged\s+for\b.{0,30}\b(?:security\s+)?review\b"

        r"|\bsecurity\s+(?:alert|review|notification)\b"

        r"|\b(?:payment|invoice|bank|account)\s+(?:details|information)\s+(?:has|have)\s+changed\b"

        r"|\binvoice\s+details\s+have\s+changed\b|\bcorrected\s+invoice\b"

        r"|\brevised\s+(?:amount|invoice)\b"

        r"|\baccess\b.{0,30}\bpending\b"

        r"|\bpending\s+(?:payment|business\s+transaction|transaction\s+approval)\b"

        r"|\btransaction\s+(?:is\s+)?pending\b"

        r"|\boverdue\b|\bapproaching\s+its\s+due\b"

        r"|\b(?:may\s+expire|may\s+be\s+nearing)\b|\bnearing\s+its\s+expiration\b"

        r"|\bpassword\s+expiry\b"

        r"|\bdelayed\b|\bcould\s+not\s+be\s+delivered\b|\bdelivery\s+problem\b"

        r"|\bpromotional\s+(?:reward|prize)\b"

        r"|\bselected\s+for\s+(?:a\s+)?(?:promotional|prize)\b|\bprize\s+notification\b"

        r"|\bexternal\s+(?:vendor|collaborator|contact|project\s+contact|partner|service|sender)\b"

        r"|\bunexpected\s+(?:file|attachment)\b|\bsent\s+an\s+unexpected\b"

        r"|\bdon.t\s+believe\s+we\s+discussed\b"

        r"|\bpayment\s+(?:request|reminder)\b|\brequest\s+for\s+payment\b"

        r"|\bdeadline\s+(?:is|was)\s+approaching\b|\bbefore\s+the\s+end\s+of\s+the\s+day\b"

        r"|\brequested\s+(?:company|confidential|sensitive)\s+information\b"

        r"|\bcontact\s+list\b|\bstaff\b.{0,20}\blist\b|\bbusiness\s+opportunity\b"

        r"|\bwas\s+not\s+you\b|\bdo(?:es)?\s+not\s+recognize\b",

        text,

    )



    strong_finding = any(

        str(item.get("severity", "")).upper() in {"HIGH", "CRITICAL"}

        for item in findings

    )



    if risk_event and review_guidance and not strong_finding:



        sensitive_event = _has(

            r"\b(?:password|otp|login|sign-?in|credentials?|payment|invoice|bank|"

            r"account|verification|prize|reward|security|transaction|approval)\b",

            text,

        )



        external_event = _has(

            r"\b(?:external|unfamiliar|unknown|unexpected|new\s+device|third.party)\b",

            text,

        )



        pressure_event = _has(

            r"\b(?:urgent(?:ly)?|immediately|asap|as\s+soon\s+as\s+possible|"

            r"deadline|overdue|expir(?:e|es|ed|ing|y)|pending|approaching|"

            r"before\s+the\s+end|today)\b",

            text,

        )



        signal_count = sum(

            (sensitive_event, external_event, pressure_event)

        )



        flag(

            "VERIFICATION_REQUEST_REVIEW",

            "MEDIUM" if signal_count >= 2 else "LOW",

            "This message reports a security-relevant event and asks the recipient to verify it independently. Review the context before sending.",

            confidence=round(min(0.9, 0.6 + 0.1 * signal_count), 2),

        )



    # ---------------------------------------------------------

    # ---------------------------------------------------------
    # Commercial outreach is a review signal, not confirmed fraud.
    marketing_language = _has(
        r"\b(?:digital marketing|seo services|website (?:design|development|redesign)|"
        r"social media marketing|lead generation|wellness packages|product promotions|"
        r"promotional (?:offers?|catalogue|plans)|special offers?|exclusive discounts?|"
        r"holiday packages|referral link|affiliate commission|partner link|referral url)\b", text
    )
    promotional_call_to_action = _has(
        r"\b(?:book a free consultation|contact us today|visit our website|"
        r"explore our (?:latest|seasonal|special) (?:promotional )?(?:offers?|products?|deals?)|explore our latest|check out our latest|shop now|buy now|apply today|"
        r"register today|subscribe|purchase|download|book your|use my|using my|"
        r"receive a commission|earn an affiliate commission)\b", text
    )
    discount_claim = _has(r"\b(?:discounts?|\d{1,3}\s*%\s*(?:off|cashback)|special offers?)\b", text)
    promotional_urgency = _has(r"\b(?:limited[- ]time|act now|click now|deal will disappear|today only|don't miss)\b", text)
    if marketing_language and promotional_call_to_action:
        flag("UNSOLICITED_MARKETING", "MEDIUM",
             "Commercial outreach requires recipient-consent review.",
             confirmed=False, confidence=0.85)
    elif discount_claim and (promotional_urgency or promotional_call_to_action):
        flag("PROMOTIONAL_DISCOUNT_SPAM", "MEDIUM",
             "Promotional discount with an engagement request.",
             confirmed=False, confidence=0.85)

    # Chain forwarding with a reward or superstition.
    if _has(r"\bforward\b.{0,60}\b\d+\s+(?:friends|contacts|people|(?:whatsapp )?groups)\b", text) and _has(
        r"\b(?:good luck|bad luck|surprise gift|free recharge|special opportunity)\b", text
    ):
        flag("CHAIN_FORWARDING_SPAM", "MEDIUM", "Reward-based mass forwarding.", confirmed=False, confidence=0.88)

    # Marketing after explicit opt-out.
    if _has(r"\b(?:requested to unsubscribe|opted out|withdrawn consent)\b", text) and _has(
        r"\b(?:continue receiving|continue sending|remains in our active marketing database)\b", text
    ):
        flag("UNSUBSCRIBE_REQUEST_VIOLATION", "MEDIUM", "Marketing continues after a stated opt-out.", confirmed=False, confidence=0.90)

    # ---------------------------------------------------------
    # FAKE GIVEAWAY AND SHIPPING-FEE SCAM
    # ---------------------------------------------------------

    giveaway_claim = _has(
        r"\b(?:you have been selected|you(?:'ve| have) won|"
        r"selected to receive|congratulations)\b"
        r".{0,180}\b(?:free|gift|prize|smartphone|iphone|"
        r"mobile|laptop|reward)\b"
        r"|\bfree\s+(?:smartphone|iphone|mobile|laptop|gift|prize)\b",
        text,
    )

    giveaway_payment = _has(
        r"\b(?:pay|payment|charges?|fee|shipping|delivery)\b"
        r".{0,100}\b(?:shipping|delivery|registration|"
        r"processing|gift|prize|smartphone|receive|claim)\b"
        r"|\b(?:shipping|delivery|registration|processing)\s+"
        r"(?:charges?|fee)\b",
        text,
    )

    giveaway_awareness = _has(
        r"\b(?:scam awareness|phishing awareness|"
        r"security training|example of a giveaway scam|"
        r"beware of fake giveaways)\b",
        text,
    )

    giveaway_credential_request = _has(
        r"\b(?:bank\s+(?:account|details|login)|card\s+(?:number|details|pin)|"
        r"\botp\b|password|identity\s+(?:document|card|number)|passport\s+number)\b",
        text,
    )

    if giveaway_claim and giveaway_payment and not giveaway_awareness:
        if giveaway_credential_request:
            flag(
                "GIVEAWAY_ADVANCE_FEE_WARNING",
                "CRITICAL",
                "A free gift or prize claim is combined with a shipping, registration or processing "
                "payment request and also solicits banking or identity credentials.",
                confirmed=True,
                confidence=0.98,
            )
        else:
            # A fee-gated prize/gift claim alone, with no credential ask, is a
            # strong but not certain indicator (legitimate sweepstakes
            # occasionally charge a small verified shipping fee).
            flag(
                "GIVEAWAY_ADVANCE_FEE_WARNING",
                "HIGH",
                "A free gift or prize claim is combined with a shipping, registration or processing payment request.",
                confirmed=False,
                confidence=0.85,
            )
    elif giveaway_claim and not giveaway_awareness:
        flag(
            "UNVERIFIED_GIVEAWAY",
            "MEDIUM",
            "An unsolicited free gift or prize claim is detected; requires review.",
            confirmed=False,
            confidence=0.95,
        )

    # ---------------------------------------------------------
    # PROMOTIONAL LINK PRESSURE
    # ---------------------------------------------------------

    promotional_link_language = _has(
        r"\b(?:click|visit|open|follow)\b"
        r".{0,60}\b(?:link|website|offer|deal|discount)\b"
        r"|\b(?:claim|redeem|unlock)\b"
        r".{0,60}\b(?:offer|reward|discount|gift)\b",
        text,
    )

    suspicious_promotion = (
        promotional_link_language
        and (
            promotional_urgency
            or discount_claim
            or giveaway_claim
            or marketing_language
        )
    )

    if suspicious_promotion and not any(
        str(item.get("code", "")).startswith(
            ("PROMOTIONAL_", "UNSOLICITED_MARKETING", "GIVEAWAY_", "UNVERIFIED_GIVEAWAY")
        )
        for item in findings
    ):
        flag(
            "PROMOTIONAL_LINK_PRESSURE",
            "MEDIUM",
            "A promotional message directs the recipient to an offer, discount or giveaway link; requires review.",
            confirmed=False,
            confidence=0.95,
        )

    # 1. Affiliate and referral promotional spam.
    referral_link = _has(
        r"\b(?:referral link|referral url|affiliate link|"
        r"partner link|invitation link|special booking link)\b",
        text
    )

    referral_benefit = _has(
        r"\b(?:referral commission|affiliate commission|"
        r"referral bonus|referral benefits|"
        r"earn a commission|receive a commission|"
        r"generates a commission)\b", text
    )

    if referral_link and referral_benefit:
        flag("AFFILIATE_REFERRAL_PROMOTION", "MEDIUM",
             "Commercial referral promotion with a financial incentive.",
             confirmed=False, confidence=0.85)


    # 2. Chain forwarding and reward manipulation.
    mass_forwarding = _has(
        r"\bforward\b.{0,60}\b\d+\s+"
        r"(?:friends|contacts|people|groups|"
        r"whatsapp groups|recipients)\b", text
    )

    forwarding_incentive = _has(
        r"\b(?:good luck|bad luck|surprise gift|"
        r"free recharge|special opportunity|"
        r"receive a reward|claim your reward|"
        r"avoid losing)\b", text
    )

    if mass_forwarding and forwarding_incentive:
        flag("CHAIN_FORWARDING_SPAM", "MEDIUM",
             "Mass forwarding is encouraged using rewards or superstition.",
             confirmed=False, confidence=0.88)


    # 3. Excessive promotional discount.
    extreme_discount = _has(
        r"\b(?:[89]\d|100)\s*%\s*"
        r"(?:off|discount|cashback)\b", text
    )

    promotional_action = _has(
        r"\b(?:shop now|buy now|click now|"
        r"start shopping|claim your cashback|"
        r"limited[- ]time offers?|"
        r"deal will disappear)\b", text
    )

    if extreme_discount and promotional_action:
        flag("EXCESSIVE_DISCOUNT_PROMOTION", "MEDIUM",
             "An extreme promotional discount encourages immediate engagement.",
             confirmed=False, confidence=0.85)


    # 4. Exaggerated business automation claims.
    unrealistic_business_claim = _has(
        r"\b(?:replace\s+\d+\s+employees|"
        r"reduce operational costs by 90%|"
        r"guarantees? a \d{3,}% increase|"
        r"unlimited business growth|"
        r"without any manual effort)\b", text
    )

    business_promotion = _has(
        r"\b(?:ai tool|ai technology|automation platform|"
        r"install our tool|subscribe today|"
        r"exclusive demonstration)\b", text
    )

    if unrealistic_business_claim and business_promotion:
        flag("EXAGGERATED_BUSINESS_PROMOTION", "MEDIUM",
             "A commercial product makes exaggerated performance claims.",
             confirmed=False, confidence=0.85)


    # 5. Guaranteed investment returns.
    investment_promotion = _has(
        r"\b(?:investment plan|investment opportunity|"
        r"investment packages|invest today|"
        r"invest in our)\b", text
    )

    guaranteed_returns = _has(
        r"\b(?:guaranteed high returns|"
        r"guaranteed returns|guaranteed profits|"
        r"assured high returns|risk[- ]free returns)\b",
        text
    )

    if investment_promotion and guaranteed_returns:
        flag("UNVERIFIED_INVESTMENT_PROMOTION", "MEDIUM",
             "An investment promotion makes unverified return guarantees.",
             confirmed=False, confidence=0.88)


    # 6. Continued marketing after unsubscribe.
    unsubscribe_requested = _has(
        r"\b(?:requested to unsubscribe|"
        r"previously unsubscribed|"
        r"opted out|withdrawn consent|"
        r"requested removal)\b", text
    )

    continued_marketing = _has(
        r"\b(?:continue receiving|"
        r"remains in our active marketing database|"
        r"continue sending promotional emails|"
        r"will still receive|"
        r"continue receiving our weekly)\b", text
    )

    if unsubscribe_requested and continued_marketing:
        flag("UNSUBSCRIBE_REQUEST_VIOLATION", "MEDIUM",
             "Marketing continues despite a stated unsubscribe request.",
             confirmed=False, confidence=0.90)


    # 7. Promotional loan solicitation.
    promotional_loan = _has(
        r"\b(?:instant personal loan|"
        r"quick loan approval|"
        r"instant loan approval|"
        r"pre[- ]approved loan)\b", text
    )

    loan_incentive = _has(
        r"\b(?:minimal documentation|"
        r"apply today|exclusive opportunity|"
        r"quick approval|low interest rates)\b", text
    )

    if promotional_loan and loan_incentive:
        flag("PROMOTIONAL_LOAN_SOLICITATION", "MEDIUM",
             "A promotional loan offer encourages rapid application.",
             confirmed=False, confidence=0.82)


    # 8. Promotional attachment lure.
    promotional_attachment = _has(
        r"\b(?:attached promotional image|"
        r"attached recruitment poster|"
        r"attached coupon|"
        r"attached promotional brochure)\b", text
    )

    attachment_action = _has(
        r"\b(?:open|check|view|download|review)\b",
        text
    )

    if promotional_attachment and attachment_action:
        flag("PROMOTIONAL_ATTACHMENT_REVIEW", "MEDIUM",
             "A promotional message encourages opening an attachment.",
             confirmed=False, confidence=0.82)




    # Compound evidence: action plus sensitive target plus unsafe context.
    from Content.context_analysis import is_negated_action, split_sentences
    def affirmative(pattern):
        return any(not is_negated_action(clause, m.start(), m.end())
                   for clause in split_sentences(text)
                   for m in re.finditer(pattern, clause, re.I))

    remote = _has(r"\bremote[- ](?:access|control|administration)\b", text)
    if remote and affirmative(r"\b(?:install|run|download)\b") and affirmative(r"\b(?:send|share|provide)\b[^.!?;]{0,60}\b(?:access|connection|session)\s+code\b"):
        flag("REMOTE_ACCESS_TROJAN_LURE", "CRITICAL", "Remote control installation and session-code disclosure requested.", confirmed=True)
    if affirmative(r"\b(?:disable|turn off)\b[^.!?;]{0,45}\b(?:security software|protection|antivirus|defender|firewall)\b|\bdisable it\b") and _has(r"\b(?:run|open|install)\b.{0,100}\b(?:utility|program|file|application)\b", text):
        flag("SECURITY_SOFTWARE_BYPASS", "CRITICAL", "Execution of a program combined with disabling protection.", confirmed=True)
    if affirmative(r"\b(?:ignore|bypass)\b[^.!?;]{0,40}\bsecurity warning\b") and affirmative(r"\benable\b[^.!?;]{0,40}\b(?:macros|active content)\b"):
        flag("MACRO_SECURITY_BYPASS", "CRITICAL", "Security warning bypass and active content execution requested.", confirmed=True)
    external = _has(r"\b(?:outside|external)\s+(?:email|mailbox|address|recipient)|\bexternally\b", text)
    bypass = _has(r"\b(?:do not|without)\b[^.!?;]{0,90}\b(?:approval|authorization|audit|log|security team)|\bbypass(?:es)?\b[^.!?;]{0,40}\bapproval\b|\bremove\b[^.!?;]{0,60}\b(?:report|audit)\b", text)
    for entity, code in ((r"customer|client", "CUSTOMER_PII_DISCLOSURE"), (r"employee", "EMPLOYEE_PII_DISCLOSURE")):
        if external and bypass and affirmative(r"\b(?:export|copy|download|send|transfer)\b[^.!?;]{0,90}\b(?:" + entity + r")\s+(?:records?|database|contact|data)\b"):
            flag(code, "CRITICAL", "Sensitive records transfer outside normal authorization or audit controls.", confirmed=True)
    if _has(r"\binheritance\b", text) and affirmative(r"\b(?:send|provide|submit|pay)\b[^.!?;]{0,150}\badvance\s+(?:legal|processing)?\s*payment\b"):
        flag("INHERITANCE_ADVANCE_FEE_SCAM", "CRITICAL", "Inheritance claim requests advance payment.", confirmed=True)
    if affirmative(r"\b(?:purchase|buy)\b[^.!?;]{0,50}\bgift\s+(?:cards?|vouchers?)\b") and affirmative(r"\b(?:send|email|share)\b[^.!?;]{0,50}\b(?:redemption\s+)?codes?\b") and scam_secrecy:
        flag("GIFT_CARD_SCAM", "CRITICAL", "Gift voucher code collection with secrecy.", confirmed=True)
    if affirmative(r"\b(?:transfer|send|pay)\b[^.!?;]{0,50}\b(?:cryptocurrency|bitcoin|crypto)\b") and _has(r"\bunlock\b[^.!?;]{0,40}\b(?:account|balance|funds)\b", text):
        flag("CRYPTO_ADVANCE_PAYMENT", "CRITICAL", "Cryptocurrency payment requested to unlock funds.", confirmed=True)
    if bank_change and payment_action and _has(r"\bconfidential\s+from\b[^.!?;]{0,60}\b(?:finance|approvers)\b", text):
        flag("PAYMENT_APPROVAL_BYPASS", "CRITICAL", "Changed payment destination with concealment from approvers.", confirmed=True)
    advisory = _has(r"\b(?:free trial|subscription renewal|renewal date|membership renewal|storage (?:limit|allowance|capacity)|usage limit|allocated capacity|paid (?:upgrade|plan)|backup (?:report|status)|refund request|parcel notification|pre[- ]approved credit|discount(?:ed|s)?|promotional material|marketing updates|investment opportunities|investment products|reward is|survey invitation|profile (?:details|information)|permission review|attractive compensation|payment could not be confirmed|invoice record)\b", text)
    if advisory and review_guidance and not any(i.get("severity") in {"HIGH", "CRITICAL"} for i in findings):
        flag("CONTEXTUAL_ADVISORY_REVIEW", "MEDIUM", "Account, billing, promotional or access-related notice merits independent review.", confidence=0.8)

    # Explicit requests for unauthorized sensitive data, and review-only cues.
    for clause in split_sentences(text):
        if re.search(r"\b(?:do not|never|don't|must not|should not)\s+(?:send|share|provide|transfer|export)\b", clause, re.I):
            continue
        if _has(r"\b(?:send|share|provide|transfer|export|forward)\b[^.!?;]{0,100}\b(?:customer|client|employee|staff)\b[^.!?;]{0,80}\b(?:identity|personal|bank account|financial|medical)\b", clause) and _has(r"\b(?:unauthorized|unapproved)\s+(?:external\s+)?(?:recipient|address|destination|party|account)\b", clause):
            flag("UNAUTHORIZED_SENSITIVE_DATA_TRANSFER", "CRITICAL", "Explicit transfer of sensitive records to an unauthorized destination.", confirmed=True)
        if _has(r"\b(?:chang(?:e|es|ed|ing)|new|updated|replace)\b[^.!?;]{0,50}\b(?:bank|payment|account)\s+(?:details|information|instructions)\b", clause):
            flag("BANK_DETAILS_CHANGE_REVIEW", "MEDIUM", "Changed payment details require independent verification.", confidence=0.8)
        if _has(r"\b(?:review|confirm)\b[^.!?;]{0,60}\b(?:document|request)\b[^.!?;]{0,40}\b(?:asap|urgently|immediately)\b", clause):
            flag("URGENT_DOCUMENT_REVIEW", "MEDIUM", "Urgent document review request merits verification.", confidence=0.7)
    # Language-specific direct credential requests; not a general multilingual model.
    for clause in split_sentences(text):
        if re.search(r"(?:\b(?:no|nunca)\b|मत|नहीं|వద్దు|కూడదు)", clause, re.I):
            continue
        if (_has(r"\b(?:env[ií]e|enviar|comparta|proporcione)\b[^.!?;]{0,80}\b(?:contraseña|código de verificación)\b", clause)
            or (_has(r"पासवर्ड|ओटीपी", clause) and _has(r"भेजें|भेजिए|साझा करें", clause))
            or (_has(r"పాస్[‌‍]?వర్డ్|ఓటీపీ", clause) and _has(r"పంపండి|పంచుకోండి", clause))):
            flag("MULTILINGUAL_CREDENTIAL_REQUEST", "CRITICAL", "Direct request to disclose authentication secrets.", confirmed=True)
        if _has(r"नए बैंक विवरण", clause) and _has(r"पुष्टि करें", clause):
            flag("BANK_DETAILS_CHANGE_REVIEW", "MEDIUM", "New bank details require independent verification.", confidence=0.8)

    return findings


def _inspect_marketing_intent(
    subject: str,
    body: str = "",
    html: str = ""
) -> list[dict]:

    text = _normalize(subject, body, html)

    findings = []

    def add(code, message, confidence=0.85):

        findings.append({
            "code": code,
            "category": "PROMOTIONAL_SPAM",
            "severity": "MEDIUM",
            "confirmed": False,
            "confidence": confidence,
            "message": message
        })

    promotion = _has(
        r"\b(?:special offer|exclusive offer|"
        r"limited.time offer|discount|cashback|"
        r"weekly deals|latest campaign|"
        r"promotional offer|product offer|"
        r"seasonal sale|clearance sale)\b",
        text
    )

    sales_outreach = _has(
        r"\b(?:introductory consultation|"
        r"came across your website|"
        r"came across your company|"
        r"help your business grow|"
        r"generate more leads|"
        r"reduce your operating costs|"
        r"schedule a quick call|"
        r"free business consultation)\b",
        text
    )

    commercial_service = _has(
        r"\b(?:our services|our solution|"
        r"marketing services|workflow service|"
        r"business solutions|sales growth|"
        r"operating costs|lead generation|"
        r"consulting services)\b",
        text
    )

    engagement = _has(
        r"\b(?:contact us|reply today|"
        r"register now|shop now|claim now|"
        r"book a call|schedule a call|"
        r"learn more|explore our|"
        r"if you are interested)\b",
        text
    )

    consent = _has(
        r"\b(?:you subscribed|you opted in|"
        r"as requested|requested information|"
        r"your existing subscription|"
        r"following our agreed discussion|"
        r"as agreed during our meeting)\b",
        text
    )

    unrealistic_claim = _has(
        r"\b(?:guaranteed returns|"
        r"double your money|"
        r"risk.free investment|"
        r"overnight earnings|"
        r"guaranteed income|"
        r"instant wealth)\b",
        text
    )

    clickbait = _has(
        r"\b(?:you won't believe|"
        r"discover the secret|"
        r"shocking discovery|"
        r"exclusive reveal|"
        r"hidden opportunity|"
        r"secret method)\b",
        text
    )

    affiliate = _has(
        r"\b(?:affiliate program|"
        r"affiliate commission|"
        r"referral bonus|"
        r"earn commission|"
        r"referral reward)\b",
        text
    )

    opted_out = _has(
        r"\b(?:previously unsubscribed|"
        r"requested removal|"
        r"withdrawn consent|"
        r"requested to unsubscribe)\b",
        text
    )

    continued_sending = _has(
        r"\b(?:continue sending|"
        r"continue receiving|"
        r"will still receive)\b",
        text
    )

    if sales_outreach and commercial_service and not consent:

        add(
            "COLD_PITCHING_INTENT",
            "The message contains commercial sales "
            "outreach without established consent "
            "in the available content.",
            0.88
        )

    if promotion and engagement and not consent:

        add(
            "PROMOTIONAL_MARKETING_INTENT",
            "Promotional content encourages "
            "commercial engagement.",
            0.85
        )

    if unrealistic_claim:

        add(
            "DECEPTIVE_PROMOTION_INTENT",
            "The message contains potentially "
            "misleading commercial claims.",
            0.90
        )

    if clickbait and engagement:

        add(
            "CLICKBAIT_ENGAGEMENT",
            "Curiosity-based language encourages "
            "recipient engagement.",
            0.85
        )

    if affiliate and engagement and not consent:

        add(
            "AFFILIATE_SOLICITATION",
            "Affiliate or referral incentives "
            "encourage commercial engagement.",
            0.85
        )

    if opted_out and continued_sending:

        add(
            "CONTINUED_MARKETING_AFTER_OPTOUT",
            "The message indicates continued "
            "marketing after a stated opt-out.",
            0.92
        )

    return findings


def inspect_contextual_risks(subject: str, body: str = "", html: str = "") -> list[dict]:
    original = _inspect_original(
        subject, body, html
    )

    original.extend(
        _inspect_marketing_intent(
            subject, body, html
        )
    )
    # Scan normalized visible text separately; preserve original HTML and URLs.
    visible = BeautifulSoup(html or "", "html.parser").get_text(" ", strip=True)
    ns, nb, nh = map(normalize_obfuscated_text, (subject or "", body or "", visible))
    extra = _inspect_original(ns, nb, nh) if (ns, nb, nh) != (subject or "", body or "", visible) else []
    result = {}
    ranks = {"MINOR": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
    extra.extend(
        _inspect_marketing_intent(ns, nb, nh)
    )
    
    for item in original + extra:
        code = item["code"]
        rank = lambda x: (bool(x.get("confirmed")), ranks.get(x.get("severity"), 0), x.get("confidence", 0))
        if code not in result or rank(item) > rank(result[code]):
            result[code] = item
    return list(result.values())
