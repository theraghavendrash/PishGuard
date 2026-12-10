"""Safe .eml parsing for PishGuard.

Security rules: HTML is never rendered or executed, attachments are never opened or saved
(only their file names are read), and input size is capped.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from email import policy
from email.parser import BytesParser
from html.parser import HTMLParser
from typing import Dict, List, Tuple

MAX_EML_BYTES = 10 * 1024 * 1024
MAX_PART_CHARS = 1_000_000
HEADERS_TO_KEEP = ("from", "to", "subject", "date", "reply-to", "return-path",
                   "message-id", "received-spf", "authentication-results")


@dataclass
class ParsedEmail:
    headers: Dict[str, str]
    body: str
    links: List[Tuple[str, str]] = field(default_factory=list)  # (shown text, destination)
    attachments: List[str] = field(default_factory=list)  # file names only


class _HtmlToText(HTMLParser):
    """Turns HTML into visible text and collects <a href> links. Never fetches anything."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: List[str] = []
        self.links: List[Tuple[str, str]] = []
        self._href = None
        self._label: List[str] = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self._skip += 1
        elif tag == "a":
            self._href = dict(attrs).get("href")
            self._label = []
        elif tag in ("br", "p", "div", "tr", "li", "h1", "h2", "h3"):
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self._skip:
            self._skip -= 1
        elif tag == "a" and self._href is not None:
            shown = " ".join("".join(self._label).split())
            self.links.append((shown or self._href, self._href.strip()))
            self._href = None

    def handle_data(self, data):
        if self._skip:
            return
        self.parts.append(data)
        if self._href is not None:
            self._label.append(data)


def _s(value) -> str:
    try:
        return str(value)
    except Exception:
        return ""


def _part_text(part) -> str:
    try:
        text = part.get_content()
    except Exception:  # unknown charset, broken encoding...
        payload = part.get_payload(decode=True) or b""
        text = payload.decode("utf-8", errors="replace")
    return _s(text)[:MAX_PART_CHARS]


def parse_eml(raw: bytes) -> ParsedEmail:
    if len(raw) > MAX_EML_BYTES:
        raise ValueError("The file is larger than 10 MB.")
    head = raw[:8192].lower()
    if not any(h in head for h in (b"from:", b"subject:", b"received:", b"mime-version:")):
        raise ValueError("This does not look like an .eml email file.")
    try:
        msg = BytesParser(policy=policy.default).parsebytes(raw)
    except Exception as exc:
        raise ValueError("Could not read this email file.") from exc

    headers: Dict[str, str] = {}
    for name in HEADERS_TO_KEEP:
        try:
            values = msg.get_all(name) or []
        except Exception:
            values = []
        joined = " ".join(_s(v) for v in values).strip()
        if joined:
            headers[name] = joined

    plain: List[str] = []
    html: List[str] = []
    attachments: List[str] = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        ctype = part.get_content_type()
        filename = part.get_filename()
        if filename or part.get_content_disposition() == "attachment":
            attachments.append(_s(filename) or f"(unnamed {ctype} file)")
            continue
        if ctype == "text/plain":
            plain.append(_part_text(part))
        elif ctype == "text/html":
            html.append(_part_text(part))

    links: List[Tuple[str, str]] = []
    html_text = ""
    if html:
        converter = _HtmlToText()
        try:
            converter.feed("\n".join(html))
            converter.close()
        except Exception:
            pass
        html_text = "".join(converter.parts)
        links = [(shown, dest) for shown, dest in converter.links
                 if dest.lower().startswith(("http://", "https://", "www."))]

    body = "\n".join(plain).strip() or html_text
    body = re.sub(r"\n\s*\n\s*\n+", "\n\n", body).strip()
    return ParsedEmail(headers=headers, body=body, links=links, attachments=attachments)
