"""Loads the trained text model once and exposes a probability. Safe to run without a model.

Only load model files you trained yourself: joblib/pickle files can run code when loaded.
"""
import logging
import os
from pathlib import Path
from typing import Optional

import joblib

log = logging.getLogger("pishguard.ml")
DEFAULT_PATH = Path(__file__).resolve().parents[2] / "ml" / "artifacts" / "model.joblib"

_model = None
_tried = False


def load_model():
    """Load once; returns None (and logs a warning) if the file is missing or unreadable."""
    global _model, _tried
    if _tried:
        return _model
    _tried = True
    path = Path(os.environ.get("PISHGUARD_MODEL_PATH", DEFAULT_PATH))
    try:
        _model = joblib.load(path)
        log.info("Loaded ML model from %s", path)
    except Exception as exc:  # missing file, version mismatch, corrupt file...
        log.warning("ML model not loaded (%s). Continuing with rules only.", exc)
        _model = None
    return _model


def predict_phishing_probability(text: str) -> Optional[float]:
    """Probability (0-1) that the text resembles spam/phishing/fraud, or None if unavailable."""
    model = load_model()
    if model is None:
        return None
    try:
        return float(model.predict_proba([text])[0][1])
    except Exception as exc:
        log.warning("ML prediction failed: %s", exc)
        return None
