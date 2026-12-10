
import logging
import math

from Content.config import settings
from Content.model_loader import load_model
from Content.preprocessing import email_to_text


logger = logging.getLogger(__name__)

VALID_LABELS = {
    "SAFE",
    "WARNING",
    "RESTRICTED"
}


def classify_email(subject, body):

    try:
        model_path = settings.resolve_path(
            settings.MODEL_PATH
        )

        model = load_model(str(model_path))

        text = email_to_text(subject, body)

        if not text.strip():
            return {
                "available": True,
                "completed": False,
                "finding": None,
                "reason": "EMPTY_CONTENT"
            }

        prediction = model.predict_proba([text])[0]

        probabilities = {
            str(label).upper(): float(probability)
            for label, probability in zip(
                model.classes_,
                prediction
            )
        }

        if set(probabilities) != VALID_LABELS:
            raise ValueError(
                "Invalid model prediction classes"
            )

        if any(
            not math.isfinite(value)
            or value < 0.0
            or value > 1.0
            for value in probabilities.values()
        ):
            raise ValueError(
                "Invalid prediction probabilities"
            )

        label = max(
            probabilities,
            key=probabilities.get
        )

        confidence = probabilities[label]

        threshold = float(
            settings.ML_MIN_CONFIDENCE
        )

        if not 0.0 <= threshold <= 1.0:
            raise ValueError(
                "Invalid ML confidence threshold"
            )

        above_threshold = confidence >= threshold

        finding = None

        if (
            label in {"WARNING", "RESTRICTED"}
            and above_threshold
        ):
            finding = {
                "code": "ML_" + label + "_REVIEW",
                "category": "ML_CLASSIFICATION",
                "severity": "MEDIUM",
                "confirmed": False,
                "confidence": confidence,
                "message": (
                    f"ML predicts {label} with "
                    f"{confidence * 100:.2f}% confidence. "
                    "Content requires security review."
                )
            }

        return {
            "available": True,
            "completed": True,
            "label": label,
            "confidence": confidence,
            "probabilities": probabilities,
            "model_version": getattr(
                model,
                "omg_model_version",
                "unknown"
            ),
            "finding": finding,
            "above_threshold": above_threshold
        }

    except Exception as exc:

        logger.exception(
            "OMG ML classification failed"
        )

        return {
            "available": False,
            "completed": False,
            "finding": None,
            "reason": type(exc).__name__
        }
