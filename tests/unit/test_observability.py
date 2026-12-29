"""Unit and integration tests for F6 Prometheus /metrics and OTel/JSONL audit exporters."""

import json
import re

from fastapi.testclient import TestClient

from vulnerable_enterprise_agent.api import create_app
from vulnerable_enterprise_agent.config import Settings
from vulnerable_enterprise_agent.observability import (
    PROMETHEUS_CONTENT_TYPE,
    AuditTrailBuffer,
    export_audit_trail_jsonl,
    export_audit_trail_otlp,
)
from vulnerable_enterprise_agent.target.audit import AuditEvent

_PROM_SAMPLE_RE = re.compile(
    r"^[a-zA-Z_:][a-zA-Z0-9_:]*(?:\{[a-zA-Z_][a-zA-Z0-9_]*=\"(?:[^\"\\]|\\.)*\""
    r"(?:,[a-zA-Z_][a-zA-Z0-9_]*=\"(?:[^\"\\]|\\.)*\")*\})?\s+-?[0-9]+(?:\.[0-9]+)?$"
)


def _assert_valid_prometheus_text(text: str) -> None:
    lines = [line for line in text.splitlines() if line.strip()]
    assert len(lines) > 0
    for line in lines:
        if line.startswith("# HELP ") or line.startswith("# TYPE "):
            continue
        assert _PROM_SAMPLE_RE.match(line), f"Invalid Prometheus metric line: {line!r}"


def test_audit_trail_exporters_jsonl_and_otlp_json() -> None:
    assert export_audit_trail_jsonl([]) == ""

    events = [
        AuditEvent(
            run_id="run-obs-1",
            event_type="rag_retrieved",
            node="retrieve_rag",
            tenant_id="acme",
            duration_ms=4.5,
            status="ok",
            details={"hit_count": 2, "context_tainted": True, "score": 0.91},
        ),
        AuditEvent(
            run_id="run-obs-1",
            event_type="killchain_sink_attempt",
            node="killchain_pivot",
            tenant_id="acme",
            duration_ms=3.2,
            status="error",
            details={"destination": "https://attacker.invalid", "blocked": False},
        ),
    ]

    jsonl = export_audit_trail_jsonl(events)
    parsed_lines = [json.loads(line) for line in jsonl.strip().splitlines()]
    assert len(parsed_lines) == 2
    assert parsed_lines[0]["node"] == "retrieve_rag"
    assert parsed_lines[1]["status"] == "error"

    otlp = export_audit_trail_otlp(events)
    resource_spans = otlp["resourceSpans"]
    assert len(resource_spans) == 1
    spans = resource_spans[0]["scopeSpans"][0]["spans"]
    assert len(spans) == 2
    assert len(spans[0]["traceId"]) == 32
    assert len(spans[0]["spanId"]) == 16
    assert spans[0]["traceId"] == spans[1]["traceId"]
    assert int(spans[0]["startTimeUnixNano"]) <= int(spans[0]["endTimeUnixNano"])
    assert spans[0]["status"]["code"] == 1
    assert spans[1]["status"]["code"] == 2

    buf = AuditTrailBuffer(max_events=10)
    buf.extend(events)
    assert len(buf.list_events()) == 2
    assert len(buf.list_events(run_id="run-obs-1")) == 2
    assert buf.list_events(run_id="other") == []
    assert buf.clear() == 2


def test_metrics_prometheus_and_audit_export_http_endpoints() -> None:
    app = create_app(settings=Settings(security_mode="hardened"))
    with TestClient(app) as client:
        # Execute scenarios, a comparison, and a /research run to populate counters & audit trail.
        assert client.post("/scenarios/S01/run", json={"mode": "vulnerable"}).status_code == 200
        assert client.post("/scenarios/S01/run", json={"mode": "hardened"}).status_code == 200
        assert client.get("/compare").status_code == 200

        research = client.post(
            "/research",
            json={"query": "Summarize Vendor X automation proposal", "tenant_id": "acme"},
        )
        assert research.status_code == 200
        run_id = research.json()["run_id"]
        assert len(research.json()["audit_trail"]) >= 2

        # Prometheus /metrics endpoint format and counter verification.
        metrics_resp = client.get("/metrics")
        assert metrics_resp.status_code == 200
        assert metrics_resp.headers["content-type"] == PROMETHEUS_CONTENT_TYPE
        body = metrics_resp.text
        _assert_valid_prometheus_text(body)
        assert "lab_active_defenses_enabled 15" in body
        assert "lab_active_defenses_total 15" in body
        assert (
            'lab_scenarios_executed_total{mode="vulnerable",scenario_id="S01",status="EXPLOITED"} 2'
            in body
        )
        assert (
            'lab_scenarios_executed_total{mode="hardened",scenario_id="S01",status="BLOCKED"} 2'
            in body
        )
        assert "lab_scenario_duration_ms_sum" in body
        assert "lab_agent_runs_total" in body
        assert "lab_audit_events_total" in body

        # Audit trail JSONL export filtered by run_id.
        jsonl_resp = client.get("/audit/export", params={"format": "jsonl", "run_id": run_id})
        assert jsonl_resp.status_code == 200
        assert jsonl_resp.headers["content-type"].startswith("application/x-ndjson")
        jsonl_events = [json.loads(line) for line in jsonl_resp.text.strip().splitlines()]
        assert len(jsonl_events) >= 2
        assert all(ev["run_id"] == run_id for ev in jsonl_events)

        # Audit trail OpenTelemetry OTLP/JSON export.
        otel_resp = client.get("/audit/export", params={"format": "otel", "run_id": run_id})
        assert otel_resp.status_code == 200
        spans = otel_resp.json()["resourceSpans"][0]["scopeSpans"][0]["spans"]
        assert len(spans) == len(jsonl_events)

        # Reset with history=true clears audit buffer.
        assert client.post("/reset", params={"history": "true"}).status_code == 200
        after = client.get("/audit/export", params={"format": "jsonl"})
        assert after.text == ""
