"""Pull phone numbers, paybills, tills and websites out of free text."""
import re
from urllib.parse import urlparse

PHONE_RE = re.compile(
    r"(?<![\w.])(?:\+?254|0)[\s-]?([17]\d{2})[\s-]?(\d{3})[\s-]?(\d{3})(?!\d)"
)
PAYBILL_RE = re.compile(
    r"\b(?:pay\s*bill|business\s*(?:no\.?|number))\s*(?:no\.?|number|:|#)?\s*[:#]?\s*(\d{5,7})(?!\d)",
    re.I,
)
TILL_RE = re.compile(
    r"\b(?:till|buy\s*goods)\s*(?:no\.?|number|:|#)?\s*[:#]?\s*(\d{5,7})(?!\d)", re.I
)
USSD_RE = re.compile(r"\*\d{2,4}(?:\*\w+)*#")
URL_RE = re.compile(
    r"(?i)(?<![@\w.-])((?:https?://|www\.)[^\s<>\"']+"
    r"|[a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)*\.(?:com|co\.ke|ke|net|org|info|xyz|top|click"
    r"|online|site|link|app|me|ly|gl|to|cc|io)(?:/[^\s<>\"']*)?)"
)

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "cutt.ly", "is.gd", "rb.gy",
    "shorturl.at", "ow.ly", "tiny.cc", "goo.gl", "s.id", "bitly.com",
}
GROUP_HOSTS = {"chat.whatsapp.com", "t.me", "telegram.me", "telegram.dog"}
# Hosts shared by millions of people. We never store or flag these as "a scam site".
PLATFORM_HOSTS = SHORTENERS | GROUP_HOSTS | {
    "facebook.com", "fb.com", "instagram.com", "google.com", "youtube.com",
    "x.com", "twitter.com", "tiktok.com", "wa.me", "whatsapp.com",
    "gmail.com", "yahoo.com", "outlook.com",
}


def is_platform(host):
    return any(host == h or host.endswith("." + h) for h in PLATFORM_HOSTS)


def normalize_phone(raw):
    """'0722 000 000' or '+254722000000' -> '254722000000'. None if not a phone."""
    m = PHONE_RE.fullmatch((raw or "").strip())
    return "254" + "".join(m.groups()) if m else None


def _unique(items):
    seen, out = set(), []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _hosts(text):
    hosts = []
    for m in URL_RE.finditer(text):
        raw = m.group(1).rstrip(".,;:!?)\"'")
        url = raw if "://" in raw else "http://" + raw
        try:
            host = urlparse(url).hostname
        except ValueError:
            continue
        if host:
            host = host.lower()
            hosts.append(host[4:] if host.startswith("www.") else host)
    return _unique(hosts)


def extract(text, sender=""):
    both = f"{text}\n{sender}"
    return {
        "phones": _unique("254" + "".join(m.groups()) for m in PHONE_RE.finditer(both)),
        "paybills": _unique(PAYBILL_RE.findall(both)),
        "tills": _unique(TILL_RE.findall(both)),
        "domains": _hosts(both),
        "ussd": USSD_RE.findall(text),
        "sender_is_phone": bool(sender) and normalize_phone(sender) is not None,
    }
