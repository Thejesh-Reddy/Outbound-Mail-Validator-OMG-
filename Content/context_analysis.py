import re


def normalize_text(text: str) -> str:
    text = (text or "").casefold()
    text = re.sub(r"\s+", " ", text)
    return text.strip()


def split_sentences(text: str) -> list[str]:
    return [
        sentence.strip()
        for sentence in re.split(
            r"(?<=[.!?;])\s+|\n+", text or ""
        )
        if sentence.strip()
    ]


def is_negated_action(
    sentence: str,
    start: int,
    end: int
) -> bool:

    before = sentence[:start].casefold()
    after = sentence[end:].casefold()

    # Explicit prohibition immediately before action.
    direct_negation = (
        r"\b(?:do not|must not|should not|"
        r"never|cannot|shall not)\s*$"
    )

    if re.search(direct_negation, before):
        return True

    # Explicit denial covering a coordinated list.
    denial_prefix = re.search(
        r"(?:^|[.!?;]\s*)\s*no\b",
        before
    )

    denial_suffix = re.match(
        r"^[^.!?;]{0,160}\b"
        r"(?:is|are|was|were)\s+"
        r"(?:requested|required|authorized|permitted)\b",
        after
    )

    # Do not extend negation across a contrasting clause.
    contrast = re.search(
        r"\b(?:but|however|instead|nevertheless)\b",
        before
    )

    if denial_prefix and denial_suffix and not contrast:
        return True

    return False

# Match a requested secret as the object of an action, not merely a nearby
# word. The verb and the sensitive noun may be separated by an arbitrary
# descriptive phrase ("a copy of your bank statement and ... password"), so
# allow a bounded run of any non-sentence-ending words between them instead of
# a fixed filler-word list, which real scam phrasing routinely falls outside.
_SECRET_REQUEST = re.compile(
    r"\b(?P<action>send|share|provide|submit|disclose|forward|upload|give|include|reply with|email|confirm|enter|type|input)\b"
    r"(?:(?!\b(?:send|share|provide|submit|disclose|forward|upload|give|include|reply|enter|type|input)\b)[^.!?;\n]){0,60}?"
    r"\b(?:passwords?|otps?|passcodes?|credentials?|login details|private keys?|(?:wallet )?recovery phrases?|backup (?:phrases?|codes?)|(?:account )?recovery codes?|pins?|card\s+(?:details|number)|"
    r"(?:one[- ]time|verification|authentication|recovery|mfa|2fa)\s+codes?)\b", re.I)
_CONTRAST = re.compile(r"\b(?:but|however|instead|nevertheless|yet)\b", re.I)
_DENIAL = re.compile(r"\b(?:never|avoid|do not|don['’]t|must not|should not|cannot|shall not|no need to|not required to|not need to|not necessary to)\b", re.I)

# Explicit "this is a caution/training notice" framing. Deliberately excludes
# generic urgency words (e.g. "security alert") that real phishing also uses
# as a scare tactic, so this alone cannot be abused to bypass detection.
_AWARENESS_FRAMING = re.compile(
    r"\b(?:be\s+(?:aware|cautious|careful|wary|vigilant)\s+of|beware\s+of|watch\s+out\s+for|"
    r"security\s+awareness|phishing\s+awareness|scam\s+awareness|fraud\s+awareness|"
    r"security\s+training|security\s+reminder|phishing\s+simulation|"
    r"report\s+suspicious\s+(?:emails?|mails?|requests?)|"
    r"do\s+not\s+(?:fall\s+for|click|reply|respond)\s+to|"
    r"never\s+(?:share|disclose|provide)\s+your\b|"
    r"example\s+of\s+an?\s*(?:phishing|scam|fraud)(?:\s+(?:email|mail))?)\b",
    re.I,
)

# The lure is being quoted/reported as a third-party example ("a mail asking
# for ...", "mails that contain ...") rather than addressed to the recipient
# directly, and is wrapped in quotation marks.
_REPORTED_LURE = re.compile(
    r"\b(?:asking\s+for|that\s+(?:contain|contains|say|says|read|reads)|saying|"
    r"such\s+as|an?\s+example\s+of)\b\s*[\"'\u2018\u2019\u201c\u201d]"
    r"|[\"'\u2018\u2019\u201c\u201d][^\"'\u2018\u2019\u201c\u201d]{0,200}[\"'\u2018\u2019\u201c\u201d]",
    re.I,
)

_LINK_PRESENT = re.compile(r"https?://|www\.[a-z0-9-]+\.[a-z]{2,}", re.I)


def is_phishing_example_context(text: str) -> bool:
    """Detect a security-awareness notice that quotes a phishing lure as a
    cautionary example, instead of directly soliciting the recipient.

    Requires converging signals (explicit caution/training wording, the lure
    phrased as reported speech inside quotes, and no actual embedded link) so
    a live phishing attempt cannot bypass detection by adding a single
    "beware" style word.
    """
    text = text or ""
    return bool(
        _AWARENESS_FRAMING.search(text)
        and _REPORTED_LURE.search(text)
        and not _LINK_PRESENT.search(text)
    )


def credential_requests(text: str) -> list[str]:
    requests = []
    for sentence in split_sentences(text):
        if is_phishing_example_context(sentence):
            # Remove quoted examples only; retain direct requests outside quotes.
            sentence = re.sub(r'["“][^"”]{0,200}["”]', " ", sentence)
        for clause in _CONTRAST.split(sentence):
            for match in _SECRET_REQUEST.finditer(clause):
                prefix = clause[:match.start()]
                denial = list(_DENIAL.finditer(prefix))
                if denial and not re.search(r"\b(?:then|instead)\b|,", prefix[denial[-1].end():], re.I):
                    continue
                action = match.group('action').lower()
                if action in {'enter','type','input'} and not re.search(
                    r"\b(?:unfamiliar|unverified|unofficial|unrelated|not affiliated|unlock|suspension|suspended|salary|payroll|old password|otp|verification code|account restriction|account closure|keep the account active|prevent closure|linked form|linked verification page|bank access is at risk|refund\s+portal|claim\s+portal)\b", clause, re.I):
                    continue
                requests.append(match.group(0))
    return requests
