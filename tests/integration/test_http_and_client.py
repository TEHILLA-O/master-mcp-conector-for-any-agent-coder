"""Streamable HTTP authentication and a real MCP client."""

import socket
from collections.abc import Iterator

import pytest
import uvicorn
from starlette.testclient import TestClient
from tests.conftest import TOKEN, profile, settings

from engineering_guardian.app import create_app
from engineering_guardian.mcp.server import build_mcp_server
from engineering_guardian.models.contracts import StandardsQuery, TaskContext
from engineering_guardian.observability.metrics import Metrics


@pytest.fixture
def client() -> Iterator[TestClient]:
    app = create_app(settings(max_body_bytes=1024, rate_limit_requests=1000))
    with TestClient(app) as test_client:
        yield test_client


def test_health_is_public_and_has_no_secrets(client: TestClient) -> None:
    response = client.get("/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["service"] == "engineering-guardian"
    assert TOKEN not in response.text
    assert "auth_token" not in body


def test_mcp_requires_a_bearer_token(client: TestClient) -> None:
    missing = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
    assert missing.status_code == 401
    assert missing.headers["www-authenticate"].lower().startswith("bearer")
    wrong = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
        headers={"Authorization": "Bearer not-the-configured-token-value-at-all"},
    )
    assert wrong.status_code == 401


def test_invalid_origin_is_rejected(client: TestClient) -> None:
    response = client.post(
        "/mcp",
        content=b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
        headers={
            "Authorization": f"Bearer {TOKEN}",
            "Origin": "https://evil.example",
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        },
    )
    assert response.status_code == 403
    assert "Origin" in response.text


def test_oversized_and_malformed_bodies_are_rejected(client: TestClient) -> None:
    oversized = client.post(
        "/mcp",
        content=b'{"pad":"' + (b"a" * 2000) + b'"}',
        headers={
            "Authorization": f"Bearer {TOKEN}",
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        },
    )
    assert oversized.status_code == 413
    malformed = client.post(
        "/mcp",
        content=b"not-json",
        headers={
            "Authorization": f"Bearer {TOKEN}",
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        },
    )
    assert malformed.status_code == 400


def test_rate_limit_rejects_the_third_request() -> None:
    app = create_app(settings(rate_limit_requests=2, rate_limit_window_seconds=60))
    with TestClient(app) as client:
        headers = {"Authorization": f"Bearer {TOKEN}"}
        assert client.get("/health").status_code == 200
        first = client.post(
            "/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "ping"}, headers=headers
        )
        second = client.post(
            "/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "ping"}, headers=headers
        )
        third = client.post(
            "/mcp", json={"jsonrpc": "2.0", "id": 3, "method": "ping"}, headers=headers
        )
    assert first.status_code != 429
    assert second.status_code != 429
    assert third.status_code == 429


@pytest.mark.asyncio
async def test_in_memory_client_lists_and_calls_tools() -> None:
    from mcp import Client

    server = build_mcp_server(settings(), Metrics())
    task = TaskContext(
        description="Add a request model to the FastAPI route.",
        project=profile(),
        risk_level="MEDIUM",
    )
    async with Client(server) as client:
        listed = await client.list_tools()
        names = sorted(tool.name for tool in listed.tools)
        assert names == [
            "guardian_check_architecture",
            "guardian_compare_benchmark",
            "guardian_compare_regression",
            "guardian_complete_task",
            "guardian_disclose_payload",
            "guardian_evaluate_evidence",
            "guardian_generate_ci",
            "guardian_generate_skill",
            "guardian_get_standards",
            "guardian_ingest_tool_output",
            "guardian_plan_implementation",
            "guardian_plan_verification",
            "guardian_propose_policy_change",
            "guardian_review_changes",
            "guardian_review_compatibility",
            "guardian_review_design",
            "guardian_review_performance",
            "guardian_review_policies",
            "guardian_review_reliability",
            "guardian_review_security",
            "guardian_review_ui",
            "guardian_route_skills",
            "guardian_start_task",
            "guardian_suggest_models",
            "guardian_suggest_skills",
        ]
        schemas = {tool.name: tool.input_schema for tool in listed.tools}
        assert "task" in schemas["guardian_start_task"]["properties"]
        result = await client.call_tool(
            "guardian_start_task", {"task": task.model_dump(mode="json")}
        )
        assert result.is_error is False
        assert result.structured_content is not None
        assert result.structured_content["task_category"] == "feature"
        invalid = await client.call_tool("guardian_start_task", {"task": {"description": ""}})
        assert invalid.is_error is True
        assert "request" in schemas["guardian_route_skills"]["properties"]
        routed = await client.call_tool(
            "guardian_route_skills",
            {
                "request": {
                    "task": "Polish the landing page so it stops looking AI generated",
                    "stack": "react typescript",
                    "file_paths": ["src/pages/Landing.tsx"],
                    "stage": "implement",
                    "limit": 3,
                }
            },
        )
        assert routed.is_error is False
        assert routed.structured_content is not None
        body = routed.structured_content
        assert body["matched"] is True
        assert 1 <= len(body["matches"]) <= 3
        assert body["limit"] == 3
        first = body["matches"][0]
        assert {"id", "name", "kind", "score", "reasons", "summary", "when_to_use", "load"} <= set(
            first
        )
        assert first["load"]["tool"]
        assert "content" not in first
        empty = await client.call_tool("guardian_route_skills", {"request": {"task": ""}})
        assert empty.is_error is False
        assert empty.structured_content is not None
        assert empty.structured_content["matches"] == []
        assert empty.structured_content["matched"] is False
        assert empty.structured_content["fallback"]


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@pytest.mark.asyncio
async def test_official_streamable_http_client_calls_a_tool() -> None:
    import httpx2
    from mcp import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    port = _free_port()
    app = create_app(
        settings(
            port=port,
            public_base_url=f"http://127.0.0.1:{port}",
            issuer_url=f"http://127.0.0.1:{port}",
        )
    )
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", access_log=False)
    server = uvicorn.Server(config)
    import asyncio

    task = asyncio.create_task(server.serve())
    try:
        for _ in range(50):
            if server.started:
                break
            await asyncio.sleep(0.05)
        assert server.started
        async with (
            httpx2.AsyncClient(
                headers={"Authorization": f"Bearer {TOKEN}"},
                timeout=httpx2.Timeout(10),
            ) as http_client,
            streamable_http_client(
                f"http://127.0.0.1:{port}/mcp",
                http_client=http_client,
            ) as (read_stream, write_stream),
            ClientSession(read_stream, write_stream) as session,
        ):
            await session.initialize()
            listed = await session.list_tools()
            assert any(tool.name == "guardian_get_standards" for tool in listed.tools)
            result = await session.call_tool(
                "guardian_get_standards",
                {"query": StandardsQuery(languages=["python"]).model_dump(mode="json")},
            )
        assert result.is_error is False
        assert result.structured_content is not None
        assert (
            result.structured_content["matched_count"] < result.structured_content["catalog_count"]
        )
    finally:
        server.should_exit = True
        await task
