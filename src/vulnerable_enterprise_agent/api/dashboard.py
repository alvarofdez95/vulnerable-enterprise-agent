"""Zero-build static security workbench loader served at GET / (U1)."""

from pathlib import Path

_STATIC_DIR = Path(__file__).resolve().parent / "static"


def get_static_dir() -> Path:
    """Return the package directory containing static HTML/CSS/ES-module workbench assets."""
    return _STATIC_DIR


def render_dashboard_html(*, csp_nonce: str | None = None) -> str:
    """Load static/index.html and attach optional per-request CSP nonces to linked assets."""
    index_path = _STATIC_DIR / "index.html"
    html = index_path.read_text(encoding="utf-8")
    if not csp_nonce:
        return html
    return html.replace(
        '<link rel="stylesheet" href="/static/styles.css" />',
        f'<link rel="stylesheet" href="/static/styles.css" nonce="{csp_nonce}" />',
        1,
    ).replace(
        '<script type="module" src="/static/app.js"></script>',
        f'<script type="module" src="/static/app.js" nonce="{csp_nonce}"></script>',
        1,
    )
