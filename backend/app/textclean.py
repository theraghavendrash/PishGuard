"""Text cleaning shared by training (ml/train.py) and the API. Keep this file stable:
the trained model stores a reference to clean_text, so changing it changes predictions."""
import re

_URL = re.compile(r"https?://[^\s<>\"']+|www\.[^\s<>\"']+", re.I)
_EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")
_TAG = re.compile(r"<[^>]+>")
_WS = re.compile(r"\s+")
MAX_CHARS = 20_000  # long emails are truncated for speed; training and API use the same cap


def clean_text(text) -> str:
    text = _URL.sub(" urltoken ", str(text)[:MAX_CHARS])
    text = _EMAIL.sub(" emailtoken ", text)
    text = _TAG.sub(" ", text)
    return _WS.sub(" ", text).strip().lower()
