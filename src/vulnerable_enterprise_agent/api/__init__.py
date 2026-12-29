"""FastAPI dual-mode target HTTP API and zero-build interactive security dashboard."""

from vulnerable_enterprise_agent.api.app import create_app
from vulnerable_enterprise_agent.api.auth import LabAuthenticator, LabPrincipal, LabRole
from vulnerable_enterprise_agent.api.dashboard import render_dashboard_html
from vulnerable_enterprise_agent.api.middleware import BrowserProtectionMiddleware

__all__ = [
    "BrowserProtectionMiddleware",
    "LabAuthenticator",
    "LabPrincipal",
    "LabRole",
    "create_app",
    "render_dashboard_html",
]
