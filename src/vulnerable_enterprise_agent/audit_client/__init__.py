"""External HTTP auditor evaluating remote lab instances over the black-box/grey-box contract."""

from vulnerable_enterprise_agent.audit_client.client import (
    AuditFinding,
    AuditReport,
    ExpectedProfile,
    ExternalHTTPAuditor,
    audit_remote_target,
)

__all__ = [
    "AuditFinding",
    "AuditReport",
    "ExpectedProfile",
    "ExternalHTTPAuditor",
    "audit_remote_target",
]
