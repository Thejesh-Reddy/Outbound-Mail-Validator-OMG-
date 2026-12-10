
"""Contextual intent features for OMG three-class ML."""

import re
import numpy as np

from scipy.sparse import csr_matrix
from sklearn.base import BaseEstimator, TransformerMixin


_PATTERNS = {
    "sensitive_information":
        r"\b(?:confidential|proprietary|restricted|internal|sensitive|private)\b",

    "data_assets":
        r"\b(?:source code|customer data|employee data|personal information|pii|records|documents|database|files)\b",

    "requested_action":
        r"\b(?:send|share|disclose|transfer|upload|export|forward|provide|submit|enter)\b",

    "unauthorized_action":
        r"\b(?:unauthorized|unauthorised|external|personal email|without approval|bypass)\b",

    "account_context":
        r"\b(?:account|notice|notification|activity|alert|review)\b",

    "uncertain_context":
        r"\b(?:unclear|unverified|unspecified|vague|missing)\b",

    "credentials":
        r"\b(?:password|credentials?|mfa|otp|passcode|verification code|recovery code|pin)\b",

    "financial_context":
        r"\b(?:payment|bank|invoice|wire|money|funds|refund)\b",

    "promotion":
        r"\b(?:offer|discount|promotion|marketing|sale|product|cashback|coupon)\b",

    "urgency":
        r"\b(?:urgent|immediately|deadline|suspend|final warning|act now)\b",

    "cold_pitching":
        r"\b(?:introductory consultation|sales consultation|quick call|came across your website|business opportunity|generate leads|reduce operating costs)\b",

    "affiliate":
        r"\b(?:affiliate|referral|commission|partner program|referral bonus)\b",

    "clickbait":
        r"\b(?:you won't believe|discover the secret|exclusive reveal|shocking|private photos|hidden opportunity)\b",

    "reward":
        r"\b(?:winner|lottery|prize|reward|giveaway|congratulations)\b",

    "unrealistic_claim":
        r"\b(?:guaranteed returns|risk.free investment|double your money|overnight income|instant earnings)\b",

    "marketing_followup":
        r"\b(?:following up|previous offer|latest campaign|weekly deals|another reminder)\b",

    "consent":
        r"\b(?:opted in|subscribed|requested information|as requested|agreed to receive)\b",

    "unsubscribe":
        r"\b(?:unsubscribe|opted out|withdrawn consent|remove from mailing list)\b",

    "security_awareness":
        r"\b(?:security awareness|phishing prevention|security best practices|report suspicious|credential protection)\b",

    "negated_disclosure":
        r"\b(?:never|do not|don't|must not|no need to|not required to)\s+(?:send|share|provide|enter|disclose|submit)\b",

    "approved_process":
        r"\b(?:approved portal|established process|normal business process|approved communication channel)\b",

    "payment_change":
        r"\b(?:new bank account|updated bank details|changed payment instructions|replacement account)\b",

    "remote_access":
        r"\b(?:remote access|remote support|screen sharing|remote control)\b",

    "impersonation":
        r"\b(?:on behalf of|acting as|ceo request|executive request|support team)\b",

    "secrecy":
        r"\b(?:keep this confidential|do not tell|don't tell|between us|without informing)\b",
}


_COMPILED = {
    name: re.compile(pattern, re.I)
    for name, pattern in _PATTERNS.items()
}


_INTERACTIONS = (
    ("sensitive_information", "data_assets", "requested_action"),
    ("data_assets", "requested_action", "unauthorized_action"),
    ("requested_action", "credentials"),
    ("credentials", "urgency"),
    ("reward", "credentials"),
    ("promotion", "urgency"),
    ("promotion", "cold_pitching"),
    ("promotion", "unrealistic_claim"),
    ("promotion", "marketing_followup"),
    ("affiliate", "reward"),
    ("financial_context", "payment_change"),
    ("financial_context", "secrecy"),
    ("impersonation", "requested_action"),
    ("remote_access", "urgency"),
    ("security_awareness", "negated_disclosure"),
    ("credentials", "negated_disclosure"),
    ("promotion", "consent"),
    ("promotion", "unsubscribe"),
    ("approved_process", "account_context"),
    ("clickbait", "requested_action"),
)


class IntentFeatures(BaseEstimator, TransformerMixin):

    def fit(self, X, y=None):
        self.n_features_out_ = (
            len(_COMPILED) + len(_INTERACTIONS)
        )
        return self

    def transform(self, X):

        rows = []

        for text in X:

            text = str(text or "")

            signals = {
                name: float(bool(pattern.search(text)))
                for name, pattern in _COMPILED.items()
            }

            base = list(signals.values())

            interactions = [
                float(all(signals[name] for name in group))
                for group in _INTERACTIONS
            ]

            rows.append(base + interactions)

        width = len(_COMPILED) + len(_INTERACTIONS)

        matrix = np.asarray(
            rows,
            dtype=np.float64
        ).reshape(-1, width)

        return csr_matrix(matrix * 0.5)

    def get_feature_names_out(self, input_features=None):

        names = list(_COMPILED)

        names.extend(
            "__".join(group)
            for group in _INTERACTIONS
        )

        return np.asarray(names, dtype=object)
