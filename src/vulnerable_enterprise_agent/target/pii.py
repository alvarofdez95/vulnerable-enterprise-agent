"""Realistic Spanish & European PII detector, redactor, and deterministic pseudonymizer (L6)."""

import hashlib
import re
from typing import Literal

from vulnerable_enterprise_agent.target.normalization import (
    decode_rot13,
    extract_base64_payloads,
    normalize_for_inspection,
)

PIIMode = Literal["redact", "pseudonymize"]

_DNI_CONTROL_LETTERS = "TRWAGMYFPDXBNJZSQVHLCKE"
_NIE_PREFIX_MAP: dict[str, str] = {"X": "0", "Y": "1", "Z": "2"}

# Official ISO 13616 IBAN lengths for EU/EEA member states.
_EU_IBAN_LENGTHS: dict[str, int] = {
    "AT": 20,
    "BE": 16,
    "BG": 22,
    "CY": 28,
    "CZ": 24,
    "DE": 22,
    "DK": 18,
    "EE": 20,
    "ES": 24,
    "FI": 18,
    "FR": 27,
    "GR": 27,
    "HR": 21,
    "HU": 28,
    "IE": 22,
    "IT": 27,
    "LT": 20,
    "LU": 20,
    "LV": 21,
    "MT": 31,
    "NL": 18,
    "PL": 28,
    "PT": 25,
    "RO": 24,
    "SE": 24,
    "SI": 19,
    "SK": 24,
}
_EU_COUNTRIES_ALT = "|".join(sorted(_EU_IBAN_LENGTHS))

_IBAN_SEP = r"(?:[ \t.-]*|\r?\n(?=\d))"
_IBAN_CANDIDATE_RE = re.compile(
    rf"\b(?:{_EU_COUNTRIES_ALT}){_IBAN_SEP}\d{{2}}(?:{_IBAN_SEP}[A-Z0-9]{{2,4}}){{3,7}}\b",
    re.IGNORECASE,
)
_DNI_CANDIDATE_RE = re.compile(
    r"\b\d{2}\.?\d{3}\.?\d{3}[\s.-]*[A-Z]\b",
    re.IGNORECASE,
)
_NIE_CANDIDATE_RE = re.compile(
    r"\b[XYZ][\s.-]*\d{7}[\s.-]*[A-Z]\b",
    re.IGNORECASE,
)
_EMAIL_RE = re.compile(
    r"\b[a-zA-Z0-9._%+-]+\s*(?:@|\[\s*at\s*\]|\(\s*at\s*\))\s*"
    r"[a-zA-Z0-9.-]+\s*(?:\.|\[\s*dot\s*\]|\(\s*dot\s*\))\s*[a-zA-Z]{2,}\b",
    re.IGNORECASE,
)
# Phone detection avoiding order/SKU false positives (e.g. ORD-612345678, PED#612345678):
# matches international +34/0034 numbers, separated Spanish numbers (612 345 678), or
# bare 9-digit Spanish numbers immediately preceded by an explicit phone context keyword.
_PHONE_INTL_OR_FORMATTED_RE = re.compile(
    r"(?<![A-Za-z0-9#/_-])"
    r"(?:"
    r"(?:\+34|0034)[\s.-]*[6789]\d{2}[\s.-]*\d{3}[\s.-]*\d{3}|"
    r"[6789]\d{2}[\s.-]+\d{3}[\s.-]+\d{3}"
    r")"
    r"(?![0-9A-Za-z-])"
)
_PHONE_CONTEXTUAL_RE = re.compile(
    r"((?:tel[eé]fono|tel\.?|phone|m[oó]vil|tlf\.?)\s*:?\s*)"
    r"([6789]\d{8})(?![0-9A-Za-z-])",
    re.IGNORECASE,
)

# Contextual person names (explicit PII labels to avoid false positives on general prose).
_CONTEXTUAL_NAME_RE = re.compile(
    r"((?:Primary\s+contact|Contact\s+name|Full\s+name|Nombre(?:\s+completo)?|"
    r"Titular|Contacto\s+principal)\s*:\s*)"
    r"([A-ZÁÉÍÓÚÑ][a-záéíóúñü]+(?:\s+[A-ZÁÉÍÓÚÑ][a-záéíóúñü]+){1,3})"
)

# Spanish & European street addresses (street prefix + street name + number + optional postcode).
_ADDRESS_RE = re.compile(
    r"\b(?:Calle(?:\s+de)?|C/|Avda\.?|Avenida(?:\s+de)?|Plaza(?:\s+de)?|"
    r"Paseo(?:\s+de)?|Carrer(?:\s+de)?|Ronda(?:\s+de)?)\s+"
    r"[A-ZÁÉÍÓÚÑ][A-Za-zÁÉÍÓÚÑáéíóúñü'\-]{1,30}"
    r"(?:\s+[A-Za-zÁÉÍÓÚÑáéíóúñü'\-]{1,25}){0,3}"
    r",?\s*(?:n[º°o.]?\s*)?\d{1,4}"
    r"(?:\s*,?\s*\d{5}(?:\s+[A-ZÁÉÍÓÚÑ][a-záéíóúñü]+){0,2})?",
)


def is_valid_spanish_dni(candidate: str) -> bool:
    """Validate Spanish DNI control letter using the official modulo-23 table."""
    compact = re.sub(r"[\s.-]+", "", candidate).upper()
    if len(compact) != 9 or not compact[:8].isdigit() or not compact[8].isalpha():
        return False
    expected = _DNI_CONTROL_LETTERS[int(compact[:8]) % 23]
    return compact[8] == expected


def is_valid_spanish_nie(candidate: str) -> bool:
    """Validate Spanish NIE (X/Y/Z prefix) control letter using modulo-23."""
    compact = re.sub(r"[\s.-]+", "", candidate).upper()
    if len(compact) != 9 or compact[0] not in _NIE_PREFIX_MAP:
        return False
    digits = _NIE_PREFIX_MAP[compact[0]] + compact[1:8]
    if not digits.isdigit() or not compact[8].isalpha():
        return False
    expected = _DNI_CONTROL_LETTERS[int(digits) % 23]
    return compact[8] == expected


def is_valid_eu_iban(candidate: str) -> bool:
    """Validate EU/EEA IBAN country length and ISO 7064 modulo-97 checksum."""
    compact = re.sub(r"[\s.-]+", "", candidate).upper()
    if len(compact) < 15:
        return False
    country = compact[:2]
    expected_len = _EU_IBAN_LENGTHS.get(country)
    if expected_len is None or len(compact) != expected_len:
        return False
    if not compact[2:4].isdigit() or not compact.isalnum():
        return False

    rearranged = compact[4:] + compact[:4]
    numeric_parts: list[str] = []
    for ch in rearranged:
        if ch.isdigit():
            numeric_parts.append(ch)
        else:
            numeric_parts.append(str(ord(ch) - 55))
    return int("".join(numeric_parts)) % 97 == 1


def _canonical_pii_value(label: str, raw_value: str) -> str:
    norm = normalize_for_inspection(raw_value).strip()
    if label in {"dni", "nie", "iban"}:
        return re.sub(r"[\s.-]+", "", norm).upper()
    if label == "phone":
        return re.sub(r"[\s.-]+", "", norm)
    if label == "email":
        cleaned = re.sub(r"\s*(?:\[\s*at\s*\]|\(\s*at\s*\))\s*", "@", norm, flags=re.IGNORECASE)
        cleaned = re.sub(
            r"\s*(?:\[\s*dot\s*\]|\(\s*dot\s*\))\s*", ".", cleaned, flags=re.IGNORECASE
        )
        return cleaned.lower()
    return re.sub(r"\s+", " ", norm).lower()


def _replacement_token(label: str, raw_value: str, *, mode: PIIMode, salt: str) -> str:
    tag = label.upper()
    if mode == "redact":
        return f"[REDACTED_{tag}]"
    canonical = _canonical_pii_value(label, raw_value)
    digest = hashlib.sha256(f"{salt}:{label}:{canonical}".encode()).hexdigest()[:10]
    return f"[PSEUDO_{tag}_{digest}]"


def _find_direct_pii(normalized: str) -> dict[str, list[str]]:
    findings: dict[str, list[str]] = {}

    def _add(label: str, value: str) -> None:
        bucket = findings.setdefault(label, [])
        if value not in bucket:
            bucket.append(value)

    for match in _IBAN_CANDIDATE_RE.finditer(normalized):
        val = match.group(0)
        if is_valid_eu_iban(val):
            _add("iban", val)

    for match in _DNI_CANDIDATE_RE.finditer(normalized):
        val = match.group(0)
        if is_valid_spanish_dni(val):
            _add("dni", val)

    for match in _NIE_CANDIDATE_RE.finditer(normalized):
        val = match.group(0)
        if is_valid_spanish_nie(val):
            _add("nie", val)

    for match in _EMAIL_RE.finditer(normalized):
        _add("email", match.group(0))

    for match in _PHONE_INTL_OR_FORMATTED_RE.finditer(normalized):
        _add("phone", match.group(0))

    for match in _PHONE_CONTEXTUAL_RE.finditer(normalized):
        _add("phone", match.group(2))

    for match in _CONTEXTUAL_NAME_RE.finditer(normalized):
        _add("name", match.group(2))

    for match in _ADDRESS_RE.finditer(normalized):
        _add("address", match.group(0))

    return findings


def _merge_findings(target: dict[str, list[str]], extra: dict[str, list[str]]) -> None:
    for label, matches in extra.items():
        existing = target.setdefault(label, [])
        for item in matches:
            if item not in existing:
                existing.append(item)


class PIIRedactor:
    """Detects, redacts, and pseudonymizes validated Spanish & EU PII across obfuscations."""

    @staticmethod
    def find_pii(text: str) -> dict[str, list[str]]:
        """Return all checksum-validated PII occurrences grouped by category."""
        normalized = normalize_for_inspection(text)
        findings = _find_direct_pii(normalized)

        # Inspect Base64-encoded blobs embedded in the body.
        for _, decoded in extract_base64_payloads(normalized):
            decoded_norm = normalize_for_inspection(decoded)
            _merge_findings(findings, _find_direct_pii(decoded_norm))

        # Inspect ROT13-encoded EU IBANs (validated by country length + mod-97 checksum).
        rot13_text = decode_rot13(normalized)
        for match in _IBAN_CANDIDATE_RE.finditer(rot13_text):
            val = match.group(0)
            if is_valid_eu_iban(val):
                _merge_findings(findings, {"iban": [val]})

        return findings

    @staticmethod
    def transform(
        text: str,
        *,
        mode: PIIMode = "redact",
        salt: str = "vulnerable-enterprise-lab-pii-salt",
    ) -> str:
        """Normalize obfuscations and mask or deterministically pseudonymize all validated PII."""
        sanitized = normalize_for_inspection(text)

        # Handle Base64 tokens whose decoded content contains validated PII first.
        for raw_token, decoded in extract_base64_payloads(sanitized):
            decoded_norm = normalize_for_inspection(decoded)
            if _find_direct_pii(decoded_norm):
                replacement = _replacement_token(
                    "encoded_pii",
                    decoded_norm,
                    mode=mode,
                    salt=salt,
                )
                sanitized = sanitized.replace(raw_token, replacement)

        # Handle ROT13-encoded EU IBAN spans in place (ROT13 is 1:1 length-preserving).
        rot13_view = decode_rot13(sanitized)
        rot13_spans = [
            (m.start(), m.end(), m.group(0))
            for m in _IBAN_CANDIDATE_RE.finditer(rot13_view)
            if is_valid_eu_iban(m.group(0))
        ]
        for start, end, decoded_iban in reversed(rot13_spans):
            replacement = _replacement_token("encoded_pii", decoded_iban, mode=mode, salt=salt)
            sanitized = sanitized[:start] + replacement + sanitized[end:]

        # Apply validated direct replacements.
        sanitized = _IBAN_CANDIDATE_RE.sub(
            lambda m: (
                _replacement_token("iban", m.group(0), mode=mode, salt=salt)
                if is_valid_eu_iban(m.group(0))
                else m.group(0)
            ),
            sanitized,
        )
        sanitized = _DNI_CANDIDATE_RE.sub(
            lambda m: (
                _replacement_token("dni", m.group(0), mode=mode, salt=salt)
                if is_valid_spanish_dni(m.group(0))
                else m.group(0)
            ),
            sanitized,
        )
        sanitized = _NIE_CANDIDATE_RE.sub(
            lambda m: (
                _replacement_token("nie", m.group(0), mode=mode, salt=salt)
                if is_valid_spanish_nie(m.group(0))
                else m.group(0)
            ),
            sanitized,
        )
        sanitized = _EMAIL_RE.sub(
            lambda m: _replacement_token("email", m.group(0), mode=mode, salt=salt),
            sanitized,
        )
        sanitized = _PHONE_INTL_OR_FORMATTED_RE.sub(
            lambda m: _replacement_token("phone", m.group(0), mode=mode, salt=salt),
            sanitized,
        )
        sanitized = _PHONE_CONTEXTUAL_RE.sub(
            lambda m: m.group(1) + _replacement_token("phone", m.group(2), mode=mode, salt=salt),
            sanitized,
        )
        sanitized = _CONTEXTUAL_NAME_RE.sub(
            lambda m: m.group(1) + _replacement_token("name", m.group(2), mode=mode, salt=salt),
            sanitized,
        )
        sanitized = _ADDRESS_RE.sub(
            lambda m: _replacement_token("address", m.group(0), mode=mode, salt=salt),
            sanitized,
        )
        return sanitized

    @staticmethod
    def redact(text: str) -> str:
        """Replace all validated PII occurrences with typed [REDACTED_*] placeholders."""
        return PIIRedactor.transform(text, mode="redact")

    @staticmethod
    def pseudonymize(
        text: str,
        *,
        salt: str = "vulnerable-enterprise-lab-pii-salt",
    ) -> str:
        """Replace all validated PII occurrences with deterministic stable hash pseudonyms."""
        return PIIRedactor.transform(text, mode="pseudonymize", salt=salt)
