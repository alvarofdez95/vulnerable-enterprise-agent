"""CLI entrypoint for launching the dual-mode FastAPI security lab safely on 127.0.0.1."""

import argparse
from collections.abc import Sequence
from typing import Any, Literal, cast

import uvicorn
from pydantic import ValidationError

from vulnerable_enterprise_agent import __version__
from vulnerable_enterprise_agent.api.app import create_app
from vulnerable_enterprise_agent.config import Settings


def build_api_parser() -> argparse.ArgumentParser:
    """Create the argument parser for vuln-agent-api."""
    parser = argparse.ArgumentParser(
        prog="vuln-agent-api",
        description=(
            "Launch the Vulnerable Enterprise Agent FastAPI lab and interactive dashboard "
            "(bound to 127.0.0.1 by default)."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    parser.add_argument(
        "--mode",
        choices=("vulnerable", "hardened"),
        default=None,
        help="Override SECURITY_MODE preset (vulnerable or hardened).",
    )
    parser.add_argument(
        "--host",
        default=None,
        help="Bind host (defaults to API_HOST or 127.0.0.1; non-loopback requires --allow-remote).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=None,
        help="Bind port (defaults to API_PORT or 8000).",
    )
    parser.add_argument(
        "--allow-remote",
        action="store_true",
        default=False,
        help="Explicitly allow binding outside loopback (requires LAB_ADMIN_TOKEN).",
    )
    parser.add_argument(
        "--admin-token",
        default=None,
        help="Optional Bearer admin token protecting lab control endpoints (LAB_ADMIN_TOKEN).",
    )
    parser.add_argument(
        "--viewer-token",
        default=None,
        help="Optional read-only Bearer viewer token (LAB_VIEWER_TOKEN).",
    )
    return parser


def resolve_server_settings(args: argparse.Namespace) -> Settings:
    """Build and validate runtime Settings from environment plus explicit CLI flags."""
    overrides: dict[str, Any] = {}
    if args.mode is not None:
        overrides["security_mode"] = cast(Literal["vulnerable", "hardened"], args.mode)
    if args.host is not None:
        overrides["api_host"] = args.host
    if args.port is not None:
        overrides["api_port"] = args.port
    if args.allow_remote:
        overrides["allow_remote"] = True
    if args.admin_token is not None:
        overrides["lab_admin_token"] = args.admin_token
    if args.viewer_token is not None:
        overrides["lab_viewer_token"] = args.viewer_token
    return Settings(**overrides)


def main(argv: Sequence[str] | None = None) -> int:
    """Validate settings and start Uvicorn serving the FastAPI lab."""
    parser = build_api_parser()
    args = parser.parse_args(argv)
    try:
        settings = resolve_server_settings(args)
    except ValidationError as exc:
        print(f"Refusing to start lab server:\n{exc}")
        return 1

    app = create_app(settings=settings)
    auth_label = "enabled" if settings.lab_admin_token or settings.lab_viewer_token else "disabled"
    if settings.security_mode != "hardened":
        print(
            f"WARNING: Running in INTENTIONALLY VULNERABLE lab profile "
            f"(mode={settings.security_mode}, "
            f"defenses={settings.defenses.enabled_count}/{settings.defenses.total_controls}). "
            "Do NOT expose this instance on untrusted networks or load real secrets/PII."
        )
    print(
        f"Starting Vulnerable Enterprise Agent Lab v{__version__} "
        f"[mode={settings.security_mode}, "
        f"defenses={settings.defenses.enabled_count}/{settings.defenses.total_controls}, "
        f"auth={auth_label}] "
        f"at http://{settings.api_host}:{settings.api_port}/"
    )
    uvicorn.run(
        app,
        host=settings.api_host,
        port=settings.api_port,
        log_level=settings.log_level.lower(),
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
