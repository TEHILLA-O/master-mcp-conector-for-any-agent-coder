"""Stdio entry point, local token rules, and multi-host MCP config."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from tests.conftest import TOKEN, settings
from tests.fixtures.scenarios import SCENARIO_E

from engineering_guardian.app import _parse_args, _transport, main, run_stdio
from engineering_guardian.config import ConfigurationError, load_settings
from engineering_guardian.mcp.server import build_mcp_server
from engineering_guardian.models.enums import ApplicationType
from engineering_guardian.observability.metrics import Metrics
from engineering_guardian.orchestration.service import GuardianService
from engineering_guardian.skills.generator import host_mcp_config

ROOT = Path(__file__).resolve().parents[2]


def test_stdio_settings_do_not_require_a_bearer_token() -> None:
    loaded = load_settings({}, require_token=False)
    assert loaded.auth_token
    with pytest.raises(ConfigurationError):
        load_settings({})


def test_http_settings_still_require_a_bearer_token() -> None:
    loaded = load_settings({"GUARDIAN_AUTH_TOKEN": TOKEN})
    assert loaded.auth_token == TOKEN


def test_cli_accepts_stdio_flag_and_positional_name() -> None:
    assert _transport(_parse_args(["--transport", "stdio"]).transport) == "stdio"
    parsed = _parse_args(["stdio"])
    assert _transport(parsed.transport or parsed.transport_name) == "stdio"
    assert _transport(_parse_args(["--transport", "http"]).transport) == "http"


def test_stdio_server_builds_without_http_auth() -> None:
    server = build_mcp_server(settings(), Metrics(), authenticate=False)
    assert server is not None


def test_main_stdio_does_not_require_a_token(monkeypatch: pytest.MonkeyPatch) -> None:
    called: dict[str, bool] = {}

    def fake_stdio(settings: object | None = None) -> None:
        called["stdio"] = True

    monkeypatch.setattr("engineering_guardian.app.run_stdio", fake_stdio)
    monkeypatch.delenv("GUARDIAN_AUTH_TOKEN", raising=False)
    main(["--transport", "stdio"])
    assert called["stdio"] is True


def test_run_stdio_logs_to_stderr_and_starts_stdio_transport(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: dict[str, object] = {}

    class FakeServer:
        def run(self, transport: str) -> None:
            seen["transport"] = transport

    monkeypatch.setattr(
        "engineering_guardian.app.build_mcp_server",
        lambda settings, metrics, authenticate=True: FakeServer(),
    )
    monkeypatch.setattr(
        "engineering_guardian.app.configure_logging",
        lambda level, redactor, stream=None: seen.update({"stream": stream}),
    )
    run_stdio(settings())
    assert seen["transport"] == "stdio"
    assert seen["stream"] is sys.stderr


@pytest.mark.parametrize("host", ["cursor", "claude", "claude-code", "codex", "windsurf"])
def test_host_mcp_config_uses_stdio(host: str) -> None:
    config = host_mcp_config(host)
    blob = json.dumps(config)
    assert "stdio" in blob
    assert "GUARDIAN_AUTH_TOKEN" not in blob
    if host == "codex":
        assert "mcp_servers" in config
    else:
        assert "mcpServers" in config


@pytest.mark.parametrize(
    ("host", "prefix"),
    [
        ("cursor", ".cursor/skills/"),
        ("claude-code", ".claude/skills/"),
        ("codex", ".codex/skills/"),
        ("windsurf", ".windsurf/skills/"),
    ],
)
def test_skill_generation_supports_each_host(host: str, prefix: str) -> None:
    proposal = GuardianService().generate_skill(SCENARIO_E.model_copy(update={"host": host}))
    assert proposal.create is True
    assert proposal.install_path.startswith(prefix)


def test_application_type_accepts_chat_agent_rag_voice_realtime_and_static() -> None:
    for value in ("chat", "agent", "rag", "voice", "realtime", "static"):
        assert ApplicationType(value).value == value


def test_stdio_process_starts_without_a_bearer_token() -> None:
    env = os.environ.copy()
    env.pop("GUARDIAN_AUTH_TOKEN", None)
    env["PYTHONUNBUFFERED"] = "1"
    proc = subprocess.Popen(
        [sys.executable, "-m", "engineering_guardian", "--transport", "stdio"],
        cwd=ROOT,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )
    assert proc.stdin is not None
    assert proc.stdout is not None
    try:
        request = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "stdio-test", "version": "0"},
            },
        }
        proc.stdin.write(json.dumps(request) + "\n")
        proc.stdin.flush()
        line = proc.stdout.readline()
        assert line, proc.stderr.read() if proc.stderr is not None else "stdio produced no output"
        payload = json.loads(line)
        assert payload["id"] == 1
        assert "result" in payload
        proc.stdin.write(
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n"
        )
        proc.stdin.flush()
        proc.stdin.write(
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}) + "\n"
        )
        proc.stdin.flush()
        listed = json.loads(proc.stdout.readline())
        names = {tool["name"] for tool in listed["result"]["tools"]}
        assert "guardian_start_task" in names
        assert len(names) == 25
    finally:
        proc.kill()
        proc.wait(timeout=5)
