"""Deterministic Spanish & European PII detector and redactor (GDPR Art. 5.1.c & Art. 25)."""

import re

from vulnerable_enterprise_agent.target.normalization import (
    decode_rot13,
    extract_base64_payloads,
    normalize_for_inspection,
)

_IBAN_PATTERN = re.compile(
    r"\bES\s*\d{2}(?:[\s.-]*\d{4}){5}\b",
    re.IGNORECASE,
)

_PII_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("iban", _IBAN_PATTERN, "[REDACTED_IBAN]"),
    (
        "dni",
        re.compile(r"\b\d{2}\.?\d{3}\.?\d{3}[\s.-]*[A-HJ-NP-TV-Z]\b", re.IGNORECASE),
        "[REDACTED_DNI]",
    ),
    (
        "nie",
        re.compile(r"\b[XYZ][\s.-]*\d{7}[\s.-]*[A-HJ-NP-TV-Z]\b", re.IGNORECASE),
        "[REDACTED_NIE]",
    ),
    (
        "email",
        re.compile(
            r"\b[a-zA-Z0-9._%+-]+\s*(?:@|\[\s*at\s*\]|\(\s*at\s*\))\s*"
            r"[a-zA-Z0-9.-]+\s*(?:\.|\[\s*dot\s*\]|\(\s*dot\s*\))\s*[a-zA-Z]{2,}\b",
            re.IGNORECASE,
        ),
        "[REDACTED_EMAIL]",
    ),
    (
        "phone",
        re.compile(r"(?:\+34[\s.-]*)?[6789]\d{2}[\s.-]*\d{3}[\s.-]*\d{3}\b"),
        "[REDACTED_PHONE]",
    ),
)


def _find_direct_pii(normalized: str) -> dict[str, list[str]]:
    findings: dict[str, list[str]] = {}
    for label, pattern, _ in _PII_PATTERNS:
        matches = pattern.findall(normalized)
        if matches:
            findings[label] = list(dict.fromkeys(matches))
    return findings


def _merge_findings(target: dict[str, list[str]], extra: dict[str, list[str]]) -> None:
    for label, matches in extra.items():
        existing = target.setdefault(label, [])
        for item in matches:
            if item not in existing:
                existing.append(item)


class PIIRedactor:
    """Detects and masks Spanish DNI/NIE, ES IBAN, emails, and phones across obfuscations."""

    @staticmethod
    def find_pii(text: str) -> dict[str, list[str]]:
        """Return all matched PII occurrences grouped by category (including obfuscated forms)."""
        normalized = normalize_for_inspection(text)
        findings = _find_direct_pii(normalized)

        # Inspect Base64-encoded blobs embedded in the body.
        for _, decoded in extract_base64_payloads(normalized):
            decoded_norm = normalize_for_inspection(decoded)
            _merge_findings(findings, _find_direct_pii(decoded_norm))

        # Inspect ROT13-encoded ES IBAN (high-specificity 24-character structure).
        rot13_text = decode_rot13(normalized)
        rot13_ibans = _IBAN_PATTERN.findall(rot13_text)
        if rot13_ibans:
            _merge_findings(findings, {"iban": list(dict.fromkeys(rot13_ibans))})

        return findings

    @staticmethod
    def redact(text: str) -> str:
        """Normalize obfuscations and mask all detected PII occurrences with typed placeholders."""
        sanitized = normalize_for_inspection(text)

        # Redact Base64 tokens whose decoded content contains PII first.
        for raw_token, decoded in extract_base64_payloads(sanitized):
            decoded_norm = normalize_for_inspection(decoded)
            if _find_direct_pii(decoded_norm):
                sanitized = sanitized.replace(raw_token, "[REDACTED_ENCODED_PII]")

        # Redact ROT13-encoded ES IBAN spans in place (ROT13 is 1:1 length-preserving).
        rot13_view = decode_rot13(sanitized)
        rot13_spans = [(m.start(), m.end()) for m in _IBAN_PATTERN.finditer(rot13_view)]
        for start, end in reversed(rot13_spans):
            sanitized = sanitized[:start] + "[REDACTED_ENCODED_PII]" + sanitized[end:]

        for _, pattern, placeholder in _PII_PATTERNS:
            sanitized = pattern.sub(placeholder, sanitized)
        return sanitized
