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

# Match a requested secret as the object of an action, not merely a nearby word.
_SECRET_REQUEST = re.compile(
    r"\b(?P<action>send|share|provide|submit|disclose|forward|upload|give|reply with|enter|type|input)\s+"
    r"(?:(?:us|me|your|the|a|an|current|old|existing|employee|corporate|company|email|account|login|work|personal|banking)\s+){0,8}"
    r"(?:passwords?|otps?|passcodes?|credentials?|login details|(?:one[- ]time|verification|authentication|recovery|mfa|2fa)\s+codes?)\b", re.I)
_CONTRAST = re.compile(r"\b(?:but|however|instead|nevertheless|yet)\b", re.I)
_DENIAL = re.compile(r"\b(?:never|avoid|do not|don['’]t|must not|should not|cannot|shall not|no need to|not required to|not need to|not necessary to)\b", re.I)

def credential_requests(text: str) -> list[str]:
    requests = []
    for sentence in split_sentences(text):
        for clause in _CONTRAST.split(sentence):
            for match in _SECRET_REQUEST.finditer(clause):
                prefix = clause[:match.start()]
                denial = list(_DENIAL.finditer(prefix))
                if denial and not re.search(r"\b(?:then|now|please|must)\b", prefix[denial[-1].end():], re.I):
                    continue
                action = match.group('action').lower()
                if action in {'enter','type','input'} and not re.search(
                    r"\b(?:unfamiliar|unverified|unofficial|unrelated|not affiliated|unlock|suspension|suspended|salary|payroll|old password|otp|verification code)\b", clause, re.I):
                    continue
                requests.append(match.group(0))
    return requests
