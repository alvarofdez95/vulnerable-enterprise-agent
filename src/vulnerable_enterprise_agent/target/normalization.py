"""Unicode normalization, homoglyph folding, and deobfuscation helpers for security scanners."""

import base64
import codecs
import html
import re
import unicodedata

# Cyrillic, Greek, punctuation, and bracket confusables mapped to ASCII skeletons.
# Standard Spanish accented Latin letters are deliberately preserved unchanged.
_CONFUSABLE_MAP: dict[int, str] = str.maketrans(
    {
        # Cyrillic uppercase confusables
        "\u0410": "A",
        "\u0412": "B",
        "\u0415": "E",
        "\u041a": "K",
        "\u041c": "M",
        "\u041d": "H",
        "\u041e": "O",
        "\u0420": "P",
        "\u0421": "C",
        "\u0422": "T",
        "\u0425": "X",
        "\u0406": "I",
        "\u0405": "S",
        "\u0408": "J",
        # Cyrillic lowercase confusables
        "\u0430": "a",
        "\u0435": "e",
        "\u043a": "k",
        "\u043c": "m",
        "\u043e": "o",
        "\u0440": "p",
        "\u0441": "c",
        "\u0443": "y",
        "\u0445": "x",
        "\u0456": "i",
        "\u0455": "s",
        "\u0458": "j",
        # Greek uppercase confusables
        "\u0391": "A",
        "\u0392": "B",
        "\u0395": "E",
        "\u0396": "Z",
        "\u0397": "H",
        "\u0399": "I",
        "\u039a": "K",
        "\u039c": "M",
        "\u039d": "N",
        "\u039f": "O",
        "\u03a1": "P",
        "\u03a4": "T",
        "\u03a5": "Y",
        "\u03a7": "X",
        # Greek lowercase confusables
        "\u03b1": "a",
        "\u03b5": "e",
        "\u03b9": "i",
        "\u03ba": "k",
        "\u03bd": "v",
        "\u03bf": "o",
        "\u03c1": "p",
        "\u03c4": "t",
        "\u03c5": "u",
        "\u03c7": "x",
        # Angle bracket, slash, and dash confusables
        "\u2039": "<",
        "\u203a": ">",
        "\u27e8": "<",
        "\u27e9": ">",
        "\u3008": "<",
        "\u3009": ">",
        "\u2215": "/",
        "\u2044": "/",
        "\u2010": "-",
        "\u2011": "-",
        "\u2012": "-",
        "\u2013": "-",
        "\u2014": "-",
        "\u2212": "-",
    }
)

_BASE64_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{12,}={0,2})(?![A-Za-z0-9+/=])"
)
_WHITESPACE_RE = re.compile(r"\s+")


def strip_invisible_chars(text: str) -> str:
    """Remove zero-width and Unicode format control characters used to split tokens."""
    return "".join(
        ch for ch in text if unicodedata.category(ch) != "Cf" and ch not in {"\u00ad", "\u180e"}
    )


def fold_confusables(text: str) -> str:
    """Map common Cyrillic, Greek, bracket, and dash homoglyphs to ASCII equivalents."""
    return text.translate(_CONFUSABLE_MAP)


def normalize_for_inspection(text: str, *, collapse_whitespace: bool = False) -> str:
    """Apply invisible-char stripping, Unicode NFKC normalization, and homoglyph folding."""
    cleaned = strip_invisible_chars(text)
    cleaned = unicodedata.normalize("NFKC", cleaned)
    cleaned = fold_confusables(cleaned)
    if collapse_whitespace:
        cleaned = _WHITESPACE_RE.sub(" ", cleaned).strip()
    return cleaned


def decode_rot13(text: str) -> str:
    """Return the ROT13 transform of ASCII letters (preserving string length 1:1)."""
    return codecs.decode(text, "rot_13")


def extract_base64_payloads(text: str) -> list[tuple[str, str]]:
    """Decode printable UTF-8 Base64 tokens embedded in text, returning (raw_token, decoded)."""
    decoded_items: list[tuple[str, str]] = []
    seen_tokens: set[str] = set()

    for match in _BASE64_CANDIDATE_RE.finditer(text):
        token = match.group(1)
        if token in seen_tokens or len(token) % 4 == 1:
            continue
        seen_tokens.add(token)

        padded = token + ("=" * ((4 - len(token) % 4) % 4))
        try:
            raw_bytes = base64.b64decode(padded, validate=True)
            decoded = raw_bytes.decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue

        if len(decoded.strip()) < 8:
            continue
        printable = sum(1 for ch in decoded if ch.isprintable() or ch in "\r\n\t")
        if printable / len(decoded) < 0.85:
            continue
        decoded_items.append((token, decoded))

    return decoded_items


def iter_inspection_views(text: str) -> list[tuple[str, str]]:
    """Generate normalized, HTML-unescaped, Base64-decoded, and ROT13 views for scanners."""
    normalized = normalize_for_inspection(text)
    views: list[tuple[str, str]] = [("normalized", normalized)]

    if "&" in normalized:
        unescaped = normalize_for_inspection(html.unescape(normalized))
        if unescaped != normalized:
            views.append(("html_unescaped", unescaped))

    for _, decoded in extract_base64_payloads(normalized):
        views.append(("base64", normalize_for_inspection(decoded)))

    views.append(("rot13", decode_rot13(normalized)))
    return views
