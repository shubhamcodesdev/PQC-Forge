"""Secret redaction helpers.

Redaction is defense in depth, not a guarantee. Callers must still avoid
collecting secret material in the first place.
"""

from __future__ import annotations

import re

REDACTED = "[REDACTED]"

_PRIVATE_KEY_BLOCK = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----.*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----",
    re.DOTALL,
)
_SSH_PRIVATE_KEY = re.compile(
    r"-----BEGIN OPENSSH PRIVATE KEY-----.*?-----END OPENSSH PRIVATE KEY-----",
    re.DOTALL,
)
_PRIVATE_KEY_LINE = re.compile(r"^.*-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----.*$", re.MULTILINE)
_PRIVATE_KEY_END_LINE = re.compile(r"^.*-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----.*$", re.MULTILINE)
_PGP_PRIVATE_KEY = re.compile(
    r"-----BEGIN PGP PRIVATE KEY BLOCK-----.*?-----END PGP PRIVATE KEY BLOCK-----",
    re.DOTALL,
)
_ASSIGNMENT = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|"
    r"private[_-]?key|client[_-]?secret|authorization|bearer)\b"
    r"(\s*[:=]\s*)(['\"]?)([^\s'\"#;,]{4,})\3"
)
_BEARER = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/\-]{8,}=*")
_JWT = re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b")
_AWS_KEY = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")
_GITHUB_TOKEN = re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")
_SLACK_TOKEN = re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")
_HEX_SECRET = re.compile(r"(?i)\b(?:0x)?[0-9a-f]{64,}\b")
_URL_CREDENTIALS = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)([^/\s:@]+):([^/\s@]+)@")
_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")


def redact_text(text: str) -> str:
    """Return ``text`` with common secret formats replaced by a marker.

    The function is deliberately conservative: it targets unambiguous secret
    formats and common assignment patterns. It does not attempt to redact
    arbitrary high-entropy tokens because doing so would destroy legitimate
    cryptographic evidence such as public keys and ciphertexts.
    """
    if not text:
        return text
    result = _PRIVATE_KEY_BLOCK.sub(REDACTED, text)
    result = _SSH_PRIVATE_KEY.sub(REDACTED, result)
    result = _PGP_PRIVATE_KEY.sub(REDACTED, result)
    result = _PRIVATE_KEY_LINE.sub(REDACTED, result)
    result = _PRIVATE_KEY_END_LINE.sub(REDACTED, result)
    result = _URL_CREDENTIALS.sub(lambda m: f"{m.group(1)}{REDACTED}@", result)
    result = _ASSIGNMENT.sub(
        lambda m: f"{m.group(1)}{m.group(2)}{m.group(3)}{REDACTED}{m.group(3)}", result
    )
    result = _BEARER.sub(f"Bearer {REDACTED}", result)
    result = _JWT.sub(REDACTED, result)
    result = _AWS_KEY.sub(REDACTED, result)
    result = _GITHUB_TOKEN.sub(REDACTED, result)
    result = _SLACK_TOKEN.sub(REDACTED, result)
    return _HEX_SECRET.sub(REDACTED, result)


def redact_evidence(excerpt: str, *, max_chars: int = 240) -> str:
    """Redact and truncate a single-line evidence excerpt.

    C0/C1 control characters are removed so that a scanned file cannot inject
    terminal escape sequences into a rendered report.
    """
    cleaned = _CONTROL_CHARS.sub("", excerpt)
    collapsed = " ".join(cleaned.split())
    redacted = redact_text(collapsed)
    if len(redacted) > max_chars:
        return redacted[: max_chars - 1] + "\u2026"
    return redacted


def contains_private_key_marker(text: str) -> bool:
    """Return true when text appears to contain a private key block."""
    return bool(
        _PRIVATE_KEY_BLOCK.search(text)
        or _SSH_PRIVATE_KEY.search(text)
        or _PGP_PRIVATE_KEY.search(text)
        or _PRIVATE_KEY_LINE.search(text)
    )
