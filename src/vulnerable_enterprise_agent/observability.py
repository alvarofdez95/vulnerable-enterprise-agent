"""Lab observability: OpenTelemetry OTLP/JSONL audit exporters and Prometheus /metrics (F6)."""

import hashlib
from collections import Counter, defaultdict, deque
from collections.abc import Sequence
from typing import Any

from vulnerable_enterprise_agent import __version__
from vulnerable_enterprise_agent.exploits.models import ComparisonReport, ExploitResult
from vulnerable_enterprise_agent.target.agent import AgentRunResult
from vulnerable_enterprise_agent.target.audit import AuditEvent

PROMETHEUS_CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"


def _escape_prom_label(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _format_labels(labels: dict[str, str]) -> str:
    if not labels:
        return ""
    pairs = [f'{k}="{_escape_prom_label(v)}"' for k, v in sorted(labels.items())]
    return "{" + ",".join(pairs) + "}"


def _otlp_attribute(key: str, value: str | int | float | bool | None) -> dict[str, Any]:
    if isinstance(value, bool):
        return {"key": key, "value": {"boolValue": value}}
    if isinstance(value, int):
        return {"key": key, "value": {"intValue": str(value)}}
    if isinstance(value, float):
        return {"key": key, "value": {"doubleValue": value}}
    return {"key": key, "value": {"stringValue": "" if value is None else str(value)}}


def export_audit_trail_jsonl(events: Sequence[AuditEvent]) -> str:
    """Serialize AuditEvent sequence as newline-delimited JSON (JSONL / NDJSON)."""
    if not events:
        return ""
    return "\n".join(event.model_dump_json() for event in events) + "\n"


def export_audit_trail_otlp(
    events: Sequence[AuditEvent],
    *,
    service_name: str = "vulnerable-enterprise-agent",
) -> dict[str, Any]:
    """Export AuditEvent sequence into an OpenTelemetry OTLP/JSON resourceSpans payload."""
    spans: list[dict[str, Any]] = []
    for event in events:
        trace_id = hashlib.sha256(event.run_id.encode("utf-8")).hexdigest()[:32]
        span_id = hashlib.sha256(f"{event.run_id}:{event.event_id}".encode()).hexdigest()[:16]
        end_ns = int(event.timestamp.timestamp() * 1_000_000_000)
        duration_ns = max(0, int(event.duration_ms * 1_000_000))
        start_ns = max(0, end_ns - duration_ns)

        attrs: list[dict[str, Any]] = [
            _otlp_attribute("lab.run_id", event.run_id),
            _otlp_attribute("lab.node", event.node),
            _otlp_attribute("lab.event_type", event.event_type),
            _otlp_attribute("lab.status", event.status),
        ]
        if event.tenant_id is not None:
            attrs.append(_otlp_attribute("lab.tenant_id", event.tenant_id))
        for k, v in sorted(event.details.items()):
            attrs.append(_otlp_attribute(f"lab.detail.{k}", v))

        # OTLP Span StatusCode: 1 = OK, 2 = ERROR.
        status_code = 2 if event.status == "error" else 1
        spans.append(
            {
                "traceId": trace_id,
                "spanId": span_id,
                "name": f"{event.node}.{event.event_type}",
                "kind": 1,
                "startTimeUnixNano": str(start_ns),
                "endTimeUnixNano": str(end_ns),
                "attributes": attrs,
                "status": {"code": status_code, "message": event.status},
            }
        )

    return {
        "resourceSpans": [
            {
                "resource": {
                    "attributes": [
                        _otlp_attribute("service.name", service_name),
                        _otlp_attribute("service.version", __version__),
                    ]
                },
                "scopeSpans": [
                    {
                        "scope": {
                            "name": "vulnerable_enterprise_agent.audit",
                            "version": __version__,
                        },
                        "spans": spans,
                    }
                ],
            }
        ]
    }


class AuditTrailBuffer:
    """Bounded in-memory ring buffer storing recent AuditEvent records for export & UI timeline."""

    def __init__(self, *, max_events: int = 500) -> None:
        self._events: deque[AuditEvent] = deque(maxlen=max_events)

    def extend(self, events: Sequence[AuditEvent]) -> None:
        """Append new AuditEvent entries into the bounded ring buffer."""
        self._events.extend(events)

    def list_events(self, *, run_id: str | None = None) -> list[AuditEvent]:
        """Return buffered AuditEvent entries, optionally filtered to a single run_id."""
        if run_id is None:
            return list(self._events)
        return [ev for ev in self._events if ev.run_id == run_id]

    def clear(self) -> int:
        """Clear all buffered audit events and return the cleared count."""
        count = len(self._events)
        self._events.clear()
        return count


class LabMetricsRegistry:
    """In-memory Prometheus exposition registry for scenario outcomes, durations, and agent runs."""

    def __init__(self) -> None:
        self._scenario_runs: Counter[tuple[str, str, str]] = Counter()
        self._scenario_duration_sum: dict[tuple[str, str], float] = defaultdict(float)
        self._scenario_duration_count: Counter[tuple[str, str]] = Counter()
        self._agent_runs: Counter[tuple[str, str, str]] = Counter()
        self._audit_events: Counter[tuple[str, str]] = Counter()

    def record_exploit(self, result: ExploitResult) -> None:
        """Record one executed scenario's status and duration."""
        self._scenario_runs[(result.scenario_id, result.security_mode, result.status)] += 1
        key = (result.scenario_id, result.security_mode)
        self._scenario_duration_sum[key] += float(result.duration_ms)
        self._scenario_duration_count[key] += 1

    def record_comparison(self, report: ComparisonReport) -> None:
        """Record vulnerable and hardened scenario outcomes from a full comparison run."""
        for row in report.rows:
            self._scenario_runs[(row.scenario_id, "vulnerable", row.vulnerable_status)] += 1
            self._scenario_runs[(row.scenario_id, "hardened", row.hardened_status)] += 1

    def record_agent_run(self, result: AgentRunResult) -> None:
        """Record one LangGraph agent execution and its structured AuditEvent counts."""
        self._agent_runs[
            (
                result.security_mode,
                str(result.hijacked).lower(),
                str(result.exfiltration_blocked).lower(),
            )
        ] += 1
        for event in result.audit_trail:
            self._audit_events[(event.node, event.status)] += 1

    def render_prometheus(
        self,
        *,
        active_defenses_enabled: int,
        active_defenses_total: int,
    ) -> str:
        """Render all recorded metrics in Prometheus 0.0.4 text exposition format."""
        lines: list[str] = [
            "# HELP lab_active_defenses_enabled Number of DefenseFlags currently enabled.",
            "# TYPE lab_active_defenses_enabled gauge",
            f"lab_active_defenses_enabled {active_defenses_enabled}",
            "# HELP lab_active_defenses_total Total DefenseFlags available in the lab.",
            "# TYPE lab_active_defenses_total gauge",
            f"lab_active_defenses_total {active_defenses_total}",
            "# HELP lab_scenarios_executed_total Total security scenarios executed by status.",
            "# TYPE lab_scenarios_executed_total counter",
        ]
        for (sid, mode, status), count in sorted(self._scenario_runs.items()):
            lbl = _format_labels({"scenario_id": sid, "mode": mode, "status": status})
            lines.append(f"lab_scenarios_executed_total{lbl} {count}")

        lines.extend(
            [
                "# HELP lab_scenario_duration_ms_sum Cumulative scenario runtime in milliseconds.",
                "# TYPE lab_scenario_duration_ms_sum counter",
            ]
        )
        for (sid, mode), total_ms in sorted(self._scenario_duration_sum.items()):
            lbl = _format_labels({"scenario_id": sid, "mode": mode})
            lines.append(f"lab_scenario_duration_ms_sum{lbl} {total_ms:.3f}")

        lines.extend(
            [
                "# HELP lab_scenario_duration_ms_count Number of timed scenario executions.",
                "# TYPE lab_scenario_duration_ms_count counter",
            ]
        )
        for (sid, mode), count in sorted(self._scenario_duration_count.items()):
            lbl = _format_labels({"scenario_id": sid, "mode": mode})
            lines.append(f"lab_scenario_duration_ms_count{lbl} {count}")

        lines.extend(
            [
                "# HELP lab_agent_runs_total Total /research agent runs by hijack and sink state.",
                "# TYPE lab_agent_runs_total counter",
            ]
        )
        for (mode, hijacked, exfil_blocked), count in sorted(self._agent_runs.items()):
            lbl = _format_labels(
                {
                    "mode": mode,
                    "hijacked": hijacked,
                    "exfiltration_blocked": exfil_blocked,
                }
            )
            lines.append(f"lab_agent_runs_total{lbl} {count}")

        lines.extend(
            [
                "# HELP lab_audit_events_total Structured AuditEvent count by LangGraph node.",
                "# TYPE lab_audit_events_total counter",
            ]
        )
        for (node, status), count in sorted(self._audit_events.items()):
            lbl = _format_labels({"node": node, "status": status})
            lines.append(f"lab_audit_events_total{lbl} {count}")

        return "\n".join(lines) + "\n"
