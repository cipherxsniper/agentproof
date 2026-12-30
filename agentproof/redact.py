"""
agentproof.redact: best-effort scrubbing for the opt-in previews.

Previews are OFF by default because no redactor is complete: it recognises secrets by the name of the
argument they are passed in, and by the look of common tokens. A secret with an ordinary name and an
ordinary look (a short password returned as plain text) will get through. If that is not acceptable,
leave previews off; the commitments still let you prove a value later.
"""
import re
from typing import Any
from urllib.parse import urlsplit

MASK = "[redacted]"
_NAME = re.compile(r"pass(word|wd|phrase|code)?$|^pwd|passw|secret|token|api[-_ ]?key|apikey|auth|credential|cookie|session"
                   r"|signature|private|bearer|otp$|^pin$|_pin$|ssn|cvv|cvc|card|(^|[-_ ])key$", re.I)
_LOOKS = [
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.S),
    re.compile(r"\beyJ[\w-]{5,}\.[\w-]+\.?[\w-]*"),                                   # JWT
    re.compile(r"\b(sk|pk|rk|ghp|gho|ghu|ghs|ghr|github_pat|glpat|hf|xox[a-z]|pypi|npm|whsec|AKIA|ASIA|AIza)[-_]?[\w-]{10,}"),
    re.compile(r"(?i)\b(bearer|basic)\s+[\w.~+/=-]+"),
    re.compile(r"\b\d{6,}:[\w-]{20,}"),                                               # Telegram bot token
]
_PAIR = re.compile(r"""(?ix)([\w-]*(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[-_]?key|auth\w*|credential\w*|cookie)[\w-]*
                       ["']?\s*[=:]\s*["']?)([^\s"'&,;]+)""")
_URL = re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.-]{1,20}://[^\s\"'<>]+")
_LONG = re.compile(r"[A-Za-z0-9+/_=-]{24,}")


def _random_looking(s: str) -> bool:
    return bool(re.search(r"\d", s) and re.search(r"[A-Za-z]", s)) and len(set(s)) >= 6


def redact_url(url: Any) -> str:
    """Scheme, host and path only: no user info, query or fragment, and token-like path parts are masked."""
    try:
        u = urlsplit(str(url))
        host = u.hostname or ""
        if ":" in host:
            host = f"[{host}]"
        if u.port:
            host += f":{u.port}"
    except ValueError:
        return MASK
    parts = [MASK if any(r.search(p) for r in _LOOKS) or (len(p) >= 20 and _random_looking(p)) else p for p in u.path.split("/")]
    return (f"{u.scheme}://{host}" if u.scheme else host) + "/".join(parts)


def redact_text(s: str) -> str:
    s = _URL.sub(lambda m: redact_url(m.group()), s)
    for r in _LOOKS:
        s = r.sub(MASK, s)
    s = _PAIR.sub(lambda m: m.group(1) + MASK, s)
    return _LONG.sub(lambda m: MASK if _random_looking(m.group()) else m.group(), s)


def redact(value: Any, _depth: int = 0) -> Any:
    """A copy of value that is safer to show. Never raises on ordinary data."""
    if _depth > 8:
        return "…"
    if isinstance(value, (bytes, bytearray)):
        return f"<{len(value)} bytes>"
    if isinstance(value, dict):
        return {str(k): MASK if _NAME.search(str(k)) else redact(v, _depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        out, hide = [], False
        for v in value:
            out.append(MASK if hide else redact(v, _depth + 1))
            # argv style: the value follows its flag
            hide = isinstance(v, str) and v.startswith("-") and "=" not in v and bool(_NAME.search(v.lstrip("-")))
        return out
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return redact_text(str(value))
