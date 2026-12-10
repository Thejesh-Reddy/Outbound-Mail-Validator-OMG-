
from functools import lru_cache
from pathlib import Path

import joblib


REQUIRED_CLASSES = {
    "SAFE",
    "WARNING",
    "RESTRICTED"
}


class ModelUnavailableError(RuntimeError):
    pass


@lru_cache(maxsize=4)
def _load(path, version):

    model = joblib.load(path)

    if not hasattr(model, "predict_proba"):
        raise ModelUnavailableError(
            "Model does not support predict_proba"
        )

    if not hasattr(model, "classes_"):
        raise ModelUnavailableError(
            "Model is not trained"
        )

    actual_classes = {
        str(label).upper()
        for label in model.classes_
    }

    if actual_classes != REQUIRED_CLASSES:
        raise ModelUnavailableError(
            "Incompatible model classes. "
            f"Expected: {sorted(REQUIRED_CLASSES)}. "
            f"Found: {sorted(actual_classes)}"
        )

    return model


def load_model(model_path):

    path = Path(model_path).resolve()

    try:
        stat = path.stat()

        version = (
            stat.st_mtime_ns,
            stat.st_size,
            stat.st_ino
        )

        return _load(str(path), version)

    except Exception as exc:
        raise ModelUnavailableError(
            f"Cannot load trusted model: {path}. "
            f"Reason: {exc}"
        ) from exc


def clear_model_cache():
    _load.cache_clear()
