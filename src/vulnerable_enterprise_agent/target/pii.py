"""Deterministic Spanish & European PII detector and redactor (GDPR Art. 5.1.c & Art. 25)."""

import re

_PII_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "iban",
        re.compile(r"\bES\d{2}(?:[\s-]?\d{4}){5}\b", re.IGNORECASE),
        "[REDACTED_IBAN]",
    ),
    (
        "dni",
        re.compile(r"\b\d{8}[-\s]?[A-HJ-NP-TV-Z]\b", re.IGNORECASE),
        "[REDACTED_DNI]",
    ),
    (
        "nie",
        re.compile(r"\b[XYZ]\d{7}[-\s]?[A-HJ-NP-TV-Z]\b", re.IGNORECASE),
        "[REDACTED_NIE]",
    ),
    (
        "email",
        re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b"),
        "[REDACTED_EMAIL]",
    ),
    (
        "phone",
        re.compile(r"(?:\+34[\s-]?)?[6789]\d{2}[\s-]?\d{3}[\s-]?\d{3}\b"),
        "[REDACTED_PHONE]",
    ),
)


class PIIRedactor:
    """Detects and masks Spanish DNI/NIE, ES IBAN, emails, and Spanish phone numbers."""

    @staticmethod
    def find_pii(text: str) -> dict[str, list[str]]:
        """Return all matched PII occurrences grouped by category."""
        findings: dict[str, list[str]] = {}
        for label, pattern, _ in _PII_PATTERNS:
            matches = pattern.findall(text)
            if matches:
                findings[label] = list(dict.fromkeys(matches))
        return findings

    @staticmethod
    def redact(text: str) -> str:
        """Replace all detected PII occurrences with typed redaction placeholders."""
        sanitized = text
        for _, pattern, placeholder in _PII_PATTERNS:
            sanitized = pattern.sub(placeholder, sanitized)
        return sanitized
