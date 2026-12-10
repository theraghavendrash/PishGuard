"""Rule-based phishing analysis for PishGuard (v1, no ML yet).

Every rule produces a Finding with an explanation and evidence, plus risk points.
The points are summed (capped at 100) into the riskScore.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from email.utils import parseaddr
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

from .ml_model import predict_phishing_probability
from .schemas import AnalysisReport, Finding, SenderAnalysis, UrlFinding

Scored = Tuple[int, Finding]  # (risk points, finding)

SEVERITY_ORDER = {"safe": 0, "suspicious": 1, "dangerous": 2}

# ----------------------------------------------------------------------------
# Reference data (heuristics, deliberately small and easy to extend)
# ----------------------------------------------------------------------------
BRANDS: Dict[str, set] = {
    "paypal": {"paypal.com", "paypal.me"},
    "amazon": {"amazon.com", "amazon.in", "amazon.co.uk", "amazonaws.com"},
    "microsoft": {"microsoft.com", "live.com", "outlook.com", "office.com",
                  "office365.com", "microsoftonline.com", "sharepoint.com"},
    "google": {"google.com", "gmail.com", "youtube.com", "googleapis.com",
               "googleusercontent.com", "gstatic.com"},
    "apple": {"apple.com", "icloud.com"},
    "netflix": {"netflix.com"},
    "facebook": {"facebook.com", "fb.com", "meta.com"},
    "instagram": {"instagram.com"},
    "linkedin": {"linkedin.com"},
    "flipkart": {"flipkart.com"},
    "paytm": {"paytm.com"},
    "hdfc": {"hdfcbank.com", "hdfc.com"},
    "icici": {"icicibank.com"},
}
FREEMAIL = {"gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "aol.com",
            "proton.me", "protonmail.com", "icloud.com", "mail.com", "rediffmail.com"}
RESERVED_DOMAINS = {"example.com", "example.net", "example.org"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
              "rebrand.ly", "cutt.ly", "shorturl.at", "tiny.cc", "rb.gy"}
RISKY_TLDS = (".zip", ".mov", ".top", ".xyz", ".click", ".gq", ".tk", ".ml", ".cf",
              ".ga", ".work", ".support", ".rest", ".icu")
TWO_PART_TLDS = {"co.in", "co.uk", "com.au", "org.in", "gov.in", "ac.in", "com.br", "co.jp"}
LEET = str.maketrans("0135", "oles")  # paypa1 -> paypal

URGENCY_PATTERNS = [
    r"account (?:will be|has been|is) (?:suspended|locked|disabled|closed|terminated|deactivated)",
    r"\b(?:immediately|right away|asap|urgent(?:ly)?|act now|final notice|last warning)\b",
    r"\bwithin \d+ (?:hours?|minutes?|days?)\b",
    r"\b(?:suspended|expires?|closed|deleted) today\b",
    r"\b(?:avoid|prevent) (?:losing|suspension|closure|deletion)[^.\n]*",
    r"\b(?:lose|losing) access\b",
    r"\bpermanently (?:deleted|closed|blocked|disabled)\b",
    r"\baction required\b",
    r"\b(?:unusual|suspicious) (?:sign-?in|activity|login)\b",
]
CREDENTIAL_REQUEST = (
    r"\b(?:verify|confirm|update|validate|re-?enter|provide|send) (?:your |the )?"
    r"(?:password|account|identity|login|credentials|payment|billing|card|bank|otp|pin)\b"
)
CREDENTIAL_MENTION = (
    r"\b(?:password|passcode|otp|one[- ]time (?:code|password)|cvv|ssn|"
    r"social security|card number|account number|credentials)\b"
)
LURE_PATTERNS = [
    r"\byou(?:'ve| have) won\b", r"\blottery\b", r"\bprize\b", r"\bgift card\b",
    r"\bclaim your (?:reward|refund|prize)\b", r"\binheritance\b",
    r"\bwire transfer\b", r"\b(?:bitcoin|crypto(?:currency)?)\b",
]
GENERIC_GREETING = (
    r"^\s*(?:dear|hello|hi)\s+(?:valued\s+)?(?:customer|user|member|client|"
    r"account holder|sir/madam|sir or madam|friend)\b"
)
CLICK_PROMPT = r"\bclick\s+(?:this|the|here|on|below)\b[^.\n]{0,25}|\bclick here\b"
EXEC_EXT = {"exe", "scr", "bat", "cmd", "js", "vbs", "ps1", "msi", "jar", "lnk", "hta"}
RISKY_FILE = re.compile(
    r"\b[\w\-]+(?:\.[\w\-]+)*\.(exe|scr|bat|cmd|js|vbs|ps1|msi|jar|iso|lnk|hta|"
    r"docm|xlsm|pptm|zip|rar|7z)\b", re.I)

HEADER_RE = re.compile(
    r"^(from|to|subject|date|reply-to|return-path|message-id|received-spf|"
    r"authentication-results|x-[\w-]+):\s*", re.I)
ANCHOR_RE = re.compile(
    r"""<a\s[^>]*?href\s*=\s*["']([^"']+)["'][^>]*>(.*?)</a>""", re.I | re.S)
URL_RE = re.compile(r"""(?:https?://|www\.)[^\s<>"'\])]+""", re.I)
IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


# ----------------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------------
def make(id_: str, category: str, severity: str, title: str,
         explanation: str, evidence: Optional[str] = None) -> Finding:
    return Finding(id=id_, category=category, severity=severity, title=title,
                   explanation=explanation, evidence=evidence)


def sev_from_points(points: int) -> str:
    return "dangerous" if points >= 20 else "suspicious" if points >= 8 else "safe"


def worst(severities: List[str]) -> str:
    return max(severities, key=lambda s: SEVERITY_ORDER[s]) if severities else "safe"


def split_email(text: str) -> Tuple[Dict[str, str], str]:
    """Split leading headers from the body. A blank line is NOT required, because the
    frontend sends 'From: ..\\nSubject: ..\\n<body>'."""
    lines = text.replace("\r\n", "\n").strip().split("\n")
    headers: Dict[str, str] = {}
    key: Optional[str] = None
    i = 0
    while i < len(lines):
        line = lines[i]
        m = HEADER_RE.match(line)
        if m:
            key = m.group(1).lower()
            value = line[m.end():].strip()
            headers[key] = f"{headers[key]} {value}".strip() if key in headers else value
        elif key and line[:1] in (" ", "\t"):
            headers[key] += " " + line.strip()
        else:
            break
        i += 1
    return headers, "\n".join(lines[i:]).strip()


def registered_domain(host: str) -> str:
    parts = host.lower().strip(".").split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in TWO_PART_TLDS:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else host.lower()


def brand_in_domain(host: str) -> Optional[str]:
    """Return the brand a domain seems to imitate (e.g. paypa1-login.com), else None."""
    host = host.lower()
    reg = registered_domain(host)
    tokens = re.split(r"[.\-]", host.translate(LEET))
    for brand, official in BRANDS.items():
        if reg in official:
            continue
        if any(t == brand or (len(brand) >= 6 and brand in t) for t in tokens):
            return brand
    return None


def host_of(url: str) -> str:
    try:
        return (urlparse(url if "://" in url else "http://" + url).hostname or "").lower()
    except ValueError:
        return ""


def find_matches(patterns, text: str) -> List[str]:
    seen, out = set(), []
    for pat in patterns if isinstance(patterns, list) else [patterns]:
        for m in re.finditer(pat, text, re.I):
            snippet = " ".join(m.group(0).split())[:70]
            if snippet.lower() not in seen:
                seen.add(snippet.lower())
                out.append(snippet)
    return out


# ----------------------------------------------------------------------------
# Analysis stages
# ----------------------------------------------------------------------------
def analyze_sender(headers: Dict[str, str]) -> Tuple[Optional[SenderAnalysis], List[Scored]]:
    raw_from = headers.get("from", "")
    if not raw_from:
        return None, []
    name, addr = parseaddr(raw_from)
    addr = addr.strip().lower()
    local, _, domain = addr.rpartition("@")
    scored: List[Scored] = []

    def add(points: int, severity: str, title: str, explanation: str):
        scored.append((points, make(f"sender-{len(scored) + 1}", "sender", severity,
                                    title, explanation, raw_from)))

    flagged_brand = None
    if "@" not in addr or not domain:
        add(10, "suspicious", "Sender is not a valid email address",
            "The From field does not contain a proper address, which is common in spoofed messages.")
    else:
        if registered_domain(domain) in RESERVED_DOMAINS or domain.endswith(
                (".test", ".invalid", ".example", ".localhost")):
            add(6, "suspicious", "Sender uses a reserved placeholder domain",
                f"{domain} is reserved for documentation and testing. Real organisations do not "
                "send mail from it, so this is either test data or a forged address.")
        flagged_brand = brand_in_domain(domain)
        if flagged_brand:
            add(25, "dangerous", f"Sender domain imitates {flagged_brand.title()}",
                f"{domain} contains the brand name '{flagged_brand}' but is not one of its "
                "known domains. Look-alike domains are a standard phishing technique.")
        for brand, official in BRANDS.items():
            if brand != flagged_brand and re.search(rf"\b{brand}\b", name.lower()) \
                    and registered_domain(domain) not in official:
                add(25, "dangerous", f"Display name claims to be {brand.title()}",
                    f"The name says '{name}' but the address is at {domain}, which does not belong "
                    "to that company. Anyone can type any display name.")
                break
        if domain in FREEMAIL and re.search(
                r"(security|support|billing|admin|service|helpdesk|account|verify)", local):
            add(12, "suspicious", "Official-sounding address on a free email service",
                f"Companies use their own domains. '{local}' at {domain} is something anyone can register.")
        if domain.endswith(RISKY_TLDS):
            add(8, "suspicious", "Sender domain uses a high-abuse ending",
                f"The ending of {domain} is frequently abused in phishing campaigns.")

    reply_to = parseaddr(headers.get("reply-to", ""))[1].lower()
    if reply_to and domain and registered_domain(reply_to.rpartition("@")[2]) != registered_domain(domain):
        add(15, "suspicious", "Replies would go to a different domain",
            f"The Reply-To address ({reply_to}) is not on the sender's domain. Attackers use this "
            "to receive your answer while the From line looks legitimate.")
    return_path = parseaddr(headers.get("return-path", ""))[1].lower()
    if return_path and domain and registered_domain(return_path.rpartition("@")[2]) != registered_domain(domain):
        add(6, "suspicious", "Return-Path domain differs from the sender",
            "Bulk-mail services legitimately do this, so it is a weak signal on its own.")

    auth = headers.get("authentication-results", "").lower()
    results = dict(re.findall(r"\b(spf|dkim|dmarc)\s*=\s*(\w+)", auth))
    spf_header = re.match(r"\s*(\w+)", headers.get("received-spf", ""))
    if spf_header and "spf" not in results:
        results["spf"] = spf_header.group(1).lower()
    for proto, res in results.items():
        if res in ("fail", "permerror"):
            add(20, "dangerous", f"{proto.upper()} check failed",
                f"The receiving server reported {proto}={res}: the message is not authenticated "
                "as coming from the domain it claims.")
        elif res in ("softfail", "temperror"):
            add(10, "suspicious", f"{proto.upper()} check returned {res}",
                "The domain's authentication policy did not clearly approve this message.")

    notes = [f.title for _, f in scored]
    note = "; ".join(notes) if notes else (
        "No obvious red flags in the address itself. Sender addresses can be forged, so this does "
        "not prove who really sent the message.")
    if results and all(r == "pass" for r in results.values()):
        note += " Authentication headers passed, which shows the sending server was authorised, not that the content is trustworthy."
    sender = SenderAnalysis(**{
        "from": raw_from,
        "replyTo": headers.get("reply-to") or None,
        "returnPath": headers.get("return-path") or None,
        "severity": worst([f.severity for _, f in scored]),
        "note": note,
    })
    return sender, scored


def extract_links(text: str) -> List[Tuple[str, str]]:
    links = []
    for m in ANCHOR_RE.finditer(text):
        shown = re.sub(r"<[^>]+>", "", m.group(2)).strip()
        links.append((shown or m.group(1), m.group(1)))
    for m in URL_RE.finditer(ANCHOR_RE.sub(" ", text)):
        url = m.group(0).rstrip(".,;:!?")
        links.append((url, url))
    seen, out = set(), []
    for link in links:
        if link[1] not in seen:
            seen.add(link[1])
            out.append(link)
    return out[:15]


def analyze_url(shown: str, dest: str) -> Tuple[UrlFinding, int]:
    issues: List[str] = []
    points = 0

    def flag(p: int, msg: str):
        nonlocal points
        points += p
        issues.append(msg)

    host = host_of(dest)
    full = dest if "://" in dest else "http://" + dest
    if not host:
        flag(10, "the web address could not be read")
    else:
        try:
            netloc = urlparse(full).netloc
        except ValueError:
            netloc = ""
        if IP_RE.match(host):
            flag(20, "uses a raw IP address instead of a domain name")
        if host in SHORTENERS:
            flag(12, "is a shortened link that hides the real destination")
        if "xn--" in host:
            flag(15, "uses punycode, which can disguise look-alike characters")
        if "@" in netloc:
            flag(20, "contains '@', so the real host is not what appears first")
        if full.lower().startswith("http://"):
            flag(5, "is not encrypted (http, not https)")
        brand = brand_in_domain(host)
        if brand:
            flag(25, f"imitates {brand.title()} but is not its real domain")
        if host.endswith(RISKY_TLDS):
            flag(8, "uses an ending frequently abused in phishing")
        if host.count(".") >= 4:
            flag(6, "has an unusually long chain of subdomains")
        if host.count("-") >= 3:
            flag(6, "has many hyphens, common in throwaway domains")
        looks_like_url = re.match(r"^(https?://|www\.)|^[\w-]+(\.[\w-]+)+(/|$)", shown.strip(), re.I)
        shown_host = host_of(shown) if looks_like_url else ""
        if shown_host and registered_domain(shown_host) != registered_domain(host):
            flag(25, f"the text shows {shown_host} but the link goes to {host}")
    note = ("This link " + "; it ".join(issues) + ".") if issues else (
        "No obvious red flags in the address itself. This does not prove the site is safe.")
    return UrlFinding(displayedText=shown, destination=dest, domain=host,
                      severity=sev_from_points(points), note=note), points


def analyze_urls(links) -> Tuple[List[UrlFinding], List[Scored]]:
    urls, scored, total = [], [], 0
    for i, (shown, dest) in enumerate(links, 1):
        url, pts = analyze_url(shown, dest)
        urls.append(url)
        total += pts
        if pts >= 8:
            scored.append((0, make(f"url-{i}", "url", url.severity,
                                   f"Risky link: {url.domain or dest[:40]}", url.note, dest)))
    if scored:  # attach the (capped) URL points to the first URL finding
        scored[0] = (min(35, total), scored[0][1])
    return urls, scored


def analyze_content(text: str, body: str, has_links: bool) -> List[Scored]:
    scored: List[Scored] = []

    urgency = find_matches(URGENCY_PATTERNS, text)
    if urgency:
        scored.append((min(24, 8 * len(urgency)), make(
            "urgency", "language", "dangerous" if len(urgency) >= 3 else "suspicious",
            "Urgency and threat language",
            "Phishing messages pressure you to act before you think, using threats such as account "
            "suspension or loss of access. Legitimate services rarely demand immediate action this way.",
            " · ".join(urgency[:4]))))

    request = find_matches(CREDENTIAL_REQUEST, text)
    mention = find_matches(CREDENTIAL_MENTION, text)
    if request:
        scored.append((25, make(
            "credential-request", "content", "dangerous", "Asks you to verify or provide credentials",
            "Genuine companies do not ask you to confirm passwords, PINs or one-time codes through "
            "an email link or reply.", " · ".join(request[:3]))))
    elif mention:
        scored.append((8, make(
            "credential-mention", "content", "suspicious", "Mentions sensitive credentials",
            "The message refers to passwords or codes. This can be harmless (for example a security "
            "notice) but is worth checking.", " · ".join(mention[:3]))))

    if any(f.id == "urgency" for _, f in scored) and request:
        scored.append((10, make(
            "combo", "content", "dangerous", "Pressure combined with a credential request",
            "Urgency plus a request for login details is the classic phishing pattern.")))

    lures = find_matches(LURE_PATTERNS, text)
    if lures:
        scored.append((12, make(
            "lure", "content", "suspicious", "Reward, prize or money lure",
            "Unexpected prizes, refunds or payment requests are common bait.", " · ".join(lures[:3]))))

    greeting = re.search(GENERIC_GREETING, body, re.I | re.M)
    if greeting:
        scored.append((6, make(
            "generic-greeting", "content", "suspicious", "Generic greeting",
            "Mass phishing often avoids your real name. Real providers usually use it.",
            greeting.group(0).strip())))

    click = re.search(CLICK_PROMPT, text, re.I)
    if click and not has_links:
        scored.append((8, make(
            "hidden-link", "content", "suspicious", "Asks you to click a link you cannot inspect",
            "The message tells you to click, but no destination is visible in the text you provided. "
            "In real emails the link text often hides the true address. Hover over it (without clicking) "
            "to check, or paste the raw message or .eml for a fuller analysis.",
            " ".join(click.group(0).split()))))

    return scored


DOUBLE_EXT = re.compile(
    r"\.(?:pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt)\.(?:exe|scr|js|bat|cmd|vbs|lnk|hta|jar|ps1)$", re.I)
RISKY_NAME = re.compile(
    r"\.(?:exe|scr|bat|cmd|js|vbs|ps1|msi|jar|iso|lnk|hta|docm|xlsm|pptm|zip|rar|7z|html?|svg)$", re.I)


def analyze_attachments(text: str, attachments: List[str]) -> List[Scored]:
    """Real attachment names (from an .eml) are checked by name only. Nothing is ever opened."""
    if attachments:
        double = [n for n in attachments if DOUBLE_EXT.search(n)]
        execs = [n for n in attachments if n.rsplit(".", 1)[-1].lower() in EXEC_EXT]
        risky = [n for n in attachments if RISKY_NAME.search(n)]
        if double or execs:
            names = double or execs
            return [(25, make(
                "attachment", "attachment", "dangerous",
                "Disguised file type" if double else "Executable attachment",
                "A file that looks like a document but ends in an executable extension is a classic "
                "malware trick. Executables and scripts should never arrive as email attachments."
                if double else
                "Executables and scripts are a common way to deliver malware by email.",
                ", ".join(names[:4])))]
        if risky:
            return [(12, make(
                "attachment", "attachment", "suspicious", "Attachment of a risky file type",
                "Archives, macro-enabled documents and HTML files are frequently used to deliver malware "
                "or fake login pages. PishGuard only reads the file names; it never opens attachments.",
                ", ".join(risky[:4])))]
        return []
    if re.search(r"attach|enclosed|download|open the file|invoice", text, re.I):
        files = sorted({m.group(0) for m in RISKY_FILE.finditer(text)})
        if files:
            dangerous = any(f.rsplit(".", 1)[-1].lower() in EXEC_EXT for f in files)
            return [(25 if dangerous else 12, make(
                "attachment", "attachment", "dangerous" if dangerous else "suspicious",
                "Mentions a potentially risky file type",
                "Executables, scripts, macro documents and archives are common malware carriers. "
                "PishGuard never opens attachments; it only reads file names.",
                ", ".join(files[:4])))]
    return []


def analyze_ml(probability: Optional[float]) -> List[Scored]:
    """Adds the text model's opinion. It can only ADD risk; it never lowers the rule score."""
    if probability is None:
        return []
    pct = round(probability * 100)
    note = ("The model reads only the wording (not the sender's infrastructure) and was trained mostly "
            "on older spam, phishing and fraud emails, so it is one signal among several.")
    if probability >= 0.5:
        return [(round(25 * (probability - 0.5) / 0.5), make(
            "ml-text", "content", "dangerous" if probability >= 0.9 else "suspicious",
            "Machine-learning model flags the wording",
            "A text classifier trained on tens of thousands of labelled emails rates this wording as "
            "similar to spam, phishing or fraud. " + note, f"Model confidence: {pct}%"))]
    return [(0, make(
        "ml-text", "content", "safe", "Machine-learning model finds the wording ordinary",
        "A text classifier trained on tens of thousands of labelled emails rates this wording as closer "
        "to legitimate mail. This does not rule out phishing. " + note,
        f"Model estimate of spam/phishing likelihood: {pct}%"))]


def build_recommendations(verdict: str, findings: List[Finding]) -> List[str]:
    ids = {f.id for f in findings}
    cats = {f.category for f in findings}
    recs: List[str] = []
    if verdict != "safe":
        recs.append("Do not click links, open attachments or reply until you have verified the sender.")
        recs.append("Contact the organisation through its official website or app, typing the address "
                    "yourself rather than using anything in this email.")
    if "url" in cats or "hidden-link" in ids:
        recs.append("Hover over links (without clicking) to see the real destination before trusting them.")
    if "credential-request" in ids or "credential-mention" in ids:
        recs.append("If you already entered a password, change it now and turn on two-factor authentication.")
    if "attachment" in cats:
        recs.append("Do not open the attachment. If it is genuinely expected, confirm with the sender by another channel.")
    if verdict != "safe":
        recs.append("Report the message as phishing to your email provider or IT/security team, then delete it.")
    else:
        recs.append("Stay cautious: no strong indicators were found, but this is not a guarantee. "
                    "Verify unexpected requests through a trusted channel.")
    return recs


SUMMARIES = {
    "dangerous": "Multiple strong phishing indicators were found. Treat this message as dangerous: "
                 "do not click links, open attachments or reply.",
    "suspicious": "Some phishing indicators were found. Verify the sender through a trusted channel "
                  "before acting on this message.",
    "safe": "PishGuard's rule checks found no strong phishing indicators. This is not a guarantee: "
            "rule-based checks can miss new or carefully written attacks.",
}


def merge_links(*groups) -> List[Tuple[str, str]]:
    seen, out = set(), []
    for group in groups:
        for shown, dest in group:
            if dest not in seen:
                seen.add(dest)
                out.append((shown, dest))
    return out[:20]


def analyze_parsed(headers: Dict[str, str], body: str,
                   html_links: Optional[List[Tuple[str, str]]] = None,
                   attachments: Optional[List[str]] = None) -> AnalysisReport:
    attachments = attachments or []
    text = f"{headers.get('subject', '')}\n{body}"
    links = merge_links(html_links or [], extract_links(body))

    sender, scored = analyze_sender(headers)
    urls, url_scored = analyze_urls(links)
    scored += url_scored
    scored += analyze_content(text, body, has_links=bool(links))
    scored += analyze_attachments(text, attachments)
    scored += analyze_ml(predict_phishing_probability(text))

    scored.sort(key=lambda s: -s[0])
    score = min(100, sum(p for p, _ in scored))
    verdict = "dangerous" if score >= 70 else "suspicious" if score >= 40 else "safe"
    findings = [f for _, f in scored]

    return AnalysisReport(
        verdict=verdict,
        riskScore=score,
        summary=SUMMARIES[verdict],
        sender=sender,
        urls=urls,
        findings=findings,
        recommendations=build_recommendations(verdict, findings),
        analyzedAt=datetime.now(timezone.utc).isoformat(),
    )


def analyze_email_text(email_text: str) -> AnalysisReport:
    headers, body = split_email(email_text)
    return analyze_parsed(headers, body)
