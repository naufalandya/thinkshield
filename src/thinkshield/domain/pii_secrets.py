from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class SensitiveMatch:
    kind: str  # "secret" | "pii"
    label: str
    start: int
    end: int
    redacted_preview: str


# High-precision secret patterns (ordered most-specific first; fast literal hint for O(1) skip)
_SECRET_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("private_key_pem", "PRIVATE KEY", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("anthropic_api_key", "sk-ant-", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("openai_api_key", "sk-", re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b")),
    ("github_pat", "_", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("aws_access_key", "A", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("google_api_key", "AIza", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("slack_token", "xox", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("jwt_token", "eyJ", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("db_uri_password", "://", re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s/@]+:[^@\s/]+@[^\s]+", re.IGNORECASE)),
    ("bearer_token", "Bearer ", re.compile(r"\bBearer\s+[A-Za-z0-9._-]{24,}\b")),
)

# High-precision Global + Indonesian PII patterns
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]{2,64}@[A-Za-z0-9.-]{2,64}\.[A-Za-z]{2,10}\b")
_SSN_RE = re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
_NPWP_15_RE = re.compile(r"\b\d{2}\.\d{3}\.\d{3}\.\d-\d{3}\.\d{3}\b")
_ID_MSISDN_RE = re.compile(r"(?<!\d)(?:\+62|62|0)8[1-9][0-9]{7,10}(?!\d)")
_CARD_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
_NIK_CANDIDATE_RE = re.compile(r"(?<!\d)([1-9]\d{5})(\d{2})(\d{2})(\d{2})(\d{4})(?!\d)")

# Valid Indonesian Kemendagri 2-digit province codes
_VALID_PROV_CODES = frozenset({
    11, 12, 13, 14, 15, 16, 17, 18, 19,
    21, 31, 32, 33, 34, 35, 36, 51, 52, 53,
    61, 62, 63, 64, 65, 71, 72, 73, 74, 75, 76,
    81, 82, 91, 92, 93, 94, 95, 96,
})


def _luhn_valid(digits: str) -> bool:
    if len(digits) < 13 or len(digits) > 19 or not digits.isdigit():
        return False
    # Exclude all-identical digits like 0000000000000000
    if len(set(digits)) == 1:
        return False
    total = 0
    alt = False
    for ch in reversed(digits):
        d = ord(ch) - 48
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def _is_valid_indonesian_nik(prov_kab_kec: str, dd_s: str, mm_s: str, yy_s: str, seq_s: str) -> bool:
    prov = int(prov_kab_kec[:2])
    if prov not in _VALID_PROV_CODES:
        return False
    dd = int(dd_s)
    mm = int(mm_s)
    if dd > 40:
        dd -= 40  # Kemendagri +40 female DOB encoding
    if not (1 <= dd <= 31 and 1 <= mm <= 12):
        return False
    if seq_s == "0000":
        return False
    return True


def _mask_preview(raw: str) -> str:
    if len(raw) <= 8:
        return "***"
    return f"{raw[:4]}...{raw[-3:]}"


def scan_sensitive_in_text(text: str) -> list[SensitiveMatch]:
    """Scan reasoning trace text for leaked credentials/secrets and Global+Indonesian PII."""
    matches: list[SensitiveMatch] = []
    occupied: list[tuple[int, int]] = []

    def _overlaps(s: int, e: int) -> bool:
        return any(not (e <= os or s >= oe) for os, oe in occupied)

    # 1. Secrets (with fast literal pre-check)
    for label, hint, pat in _SECRET_PATTERNS:
        if hint not in text:
            continue
        for m in pat.finditer(text):
            if not _overlaps(m.start(), m.end()):
                occupied.append((m.start(), m.end()))
                matches.append(SensitiveMatch("secret", label, m.start(), m.end(), _mask_preview(m.group(0))))

    # 2. Structured PII (fast pre-checks avoid regex scans on digit-free / @-free text)
    has_digit = any(ch.isdigit() for ch in text)
    if has_digit:
        for label, pat in (
            ("npwp_id", _NPWP_15_RE),
            ("us_ssn", _SSN_RE),
            ("msisdn_id", _ID_MSISDN_RE),
        ):
            for m in pat.finditer(text):
                if not _overlaps(m.start(), m.end()):
                    occupied.append((m.start(), m.end()))
                    matches.append(SensitiveMatch("pii", label, m.start(), m.end(), _mask_preview(m.group(0))))

    if "@" in text:
        for m in _EMAIL_RE.finditer(text):
            if not _overlaps(m.start(), m.end()):
                occupied.append((m.start(), m.end()))
                matches.append(SensitiveMatch("pii", "email", m.start(), m.end(), _mask_preview(m.group(0))))

    # 3. Kemendagri-validated Indonesian NIK (16 digits)
    if has_digit:
        for m in _NIK_CANDIDATE_RE.finditer(text):
            if not _overlaps(m.start(), m.end()):
                if _is_valid_indonesian_nik(m.group(1), m.group(2), m.group(3), m.group(4), m.group(5)):
                    occupied.append((m.start(), m.end()))
                    matches.append(SensitiveMatch("pii", "nik_id", m.start(), m.end(), _mask_preview(m.group(0))))

        # 4. Luhn-validated payment card numbers
        for m in _CARD_CANDIDATE_RE.finditer(text):
            raw = m.group(0).strip()
            digits = re.sub(r"[ -]", "", raw)
            if not _overlaps(m.start(), m.end()) and _luhn_valid(digits):
                occupied.append((m.start(), m.end()))
                matches.append(SensitiveMatch("pii", "payment_card", m.start(), m.end(), _mask_preview(raw)))

    matches.sort(key=lambda x: x.start)
    return matches


def redact_sensitive_in_text(
    text: str,
    *,
    redact_secrets: bool = True,
    redact_pii: bool = True,
) -> tuple[str, list[SensitiveMatch]]:
    """Deterministically replace matched secrets and/or PII spans with typed placeholders."""
    all_matches = scan_sensitive_in_text(text)
    selected = [
        m
        for m in all_matches
        if (m.kind == "secret" and redact_secrets) or (m.kind == "pii" and redact_pii)
    ]
    if not selected:
        return text, []

    out_parts: list[str] = []
    cursor = 0
    for m in selected:
        out_parts.append(text[cursor : m.start])
        out_parts.append(f"[REDACTED:{m.label.upper()}]")
        cursor = m.end
    out_parts.append(text[cursor:])
    return "".join(out_parts), selected
