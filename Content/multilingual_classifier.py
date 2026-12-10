
import logging
import os
import math

from functools import lru_cache
from pathlib import Path

import joblib

from Content.preprocessing import email_to_text


logger = logging.getLogger(__name__)

ROOT = Path(__file__).resolve().parent

ENCODER_PATH = ROOT / "models" / "multilingual_encoder"

CLASSIFIER_PATH = (
    ROOT / "models" / "multilingual_classifier.joblib"
)

VALID_CLASSES = {
    "SAFE",
    "WARNING",
    "RESTRICTED"
}


@lru_cache(maxsize=1)
def load_multilingual_models():

    from sentence_transformers import SentenceTransformer

    encoder = SentenceTransformer(
        str(ENCODER_PATH),
        device="cpu",
        local_files_only=True
    )

    classifier = joblib.load(CLASSIFIER_PATH)

    classes = {
        str(label).upper()
        for label in classifier.classes_
    }

    if classes != VALID_CLASSES:
        raise ValueError(
            "Multilingual model must support "
            "SAFE, WARNING and RESTRICTED"
        )

    return encoder, classifier


def classify_multilingual(subject, body):

    try:

        encoder, classifier = (
            load_multilingual_models()
        )

        text = email_to_text(subject, body)

        if not text.strip():
            return {
                "available": True,
                "completed": False,
                "finding": None,
                "reason": "EMPTY_CONTENT"
            }

        vectors = encoder.encode(
            [text],
            normalize_embeddings=True,
            show_progress_bar=False
        )

        probabilities = {
            str(label).upper(): float(prob)
            for label, prob in zip(
                classifier.classes_,
                classifier.predict_proba(vectors)[0]
            )
        }

        if any(
            not math.isfinite(p)
            or not 0 <= p <= 1
            for p in probabilities.values()
        ):
            raise ValueError("Invalid probabilities")

        label = max(
            probabilities,
            key=probabilities.get
        )

        confidence = probabilities[label]

        threshold = float(
            os.getenv(
                "OMG_MULTILINGUAL_MIN_CONFIDENCE",
                "0.85"
            )
        )

        finding = None

        if (
            label in {"WARNING", "RESTRICTED"}
            and confidence >= threshold
        ):

            finding = {
                "code": "MULTILINGUAL_ML_REVIEW",
                "category": "ML_CLASSIFICATION",
                "severity": "MEDIUM",
                "confirmed": False,
                "confidence": confidence,
                "message": (
                    f"Multilingual semantic model "
                    f"predicts {label}. "
                    f"Confidence: {confidence:.2%}."
                )
            }

        return {
            "available": True,
            "completed": True,
            "label": label,
            "confidence": confidence,
            "probabilities": probabilities,
            "finding": finding
        }

    except Exception as exc:

        logger.exception(
            "Multilingual classification failed"
        )

        return {
            "available": False,
            "completed": False,
            "finding": None,
            "reason": type(exc).__name__
        }
