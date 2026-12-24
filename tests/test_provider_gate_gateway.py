"""The program gate at the gateway, for workers that know nothing about it.

The helper connection, gateway, authority and database are real; the model engine
is synthetic. A request is sent as an older worker sends it: over the inference
API, with a valid capability, and without any ledger call.
"""
import asyncio
import time

import httpx
import pytest
from sqlalchemy import select

from model_support import BODY, authority_env, connected, consume, database, infer, v2_bundle  # noqa: F401
from sovite.db import BindingState, RequestLedger
from sovite.gateway.client import GatewayError
from sovite.gateway.server import create_inference_app
from test_provider_effects import set_gate
from test_repository_currentness_gateway import attach

MODES = ["census", "active", "inhibited"]
TOKEN = "synthetic-workload-token-0000000000"


async def send(env):
    """One request from the worker's side of the inference API."""
    app = create_inference_app(env.gateway, {"worker": TOKEN})
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway") as client:
        return await client.post(f"/inference/{env.model['id']}/chat", content=BODY, headers={
            "Authorization": "Bearer " + TOKEN, "X-Sovite-Job": env.job.id, "X-Sovite-Fence": env.job.execution_fence,
            "X-Sovite-Capability": env.job.execution_capability, "X-Sovite-Deadline": str(int(time.time()) + 25)})


def requests(env):
    with env.platform.db.sessions() as session:
        return [(row.status, row.outcome) for row in session.scalars(
            select(RequestLedger).order_by(RequestLedger.created_at))]


def held(env):
    """The worker's own renewal, which a native run keeps after a gate change."""
    return env.worker.leases.renew(env.job.id, fence=env.job.execution_fence)


@pytest.mark.parametrize("gate", ["absent", "disabled"])
@pytest.mark.parametrize("native", [True, False])
def test_requests_are_unchanged_without_a_governing_gate(authority_env, gate, native):
    if native:
        attach(authority_env)
    if gate == "disabled":
        set_gate(authority_env.platform.db, "disabled")

    async def scenario():
        async with connected(authority_env) as env:
            response = await send(env)
            assert response.status_code == 200 and b"[DONE]" in response.content
            assert len(env.engine.calls) == 1 and requests(env) == [("finished", "completed")]
            assert held(env)
    asyncio.run(scenario())


@pytest.mark.parametrize("mode", MODES)
def test_an_older_native_worker_gets_no_provider_request_once_governed(authority_env, mode):
    attach(authority_env)

    async def scenario():
        async with connected(authority_env) as env:
            assert (await send(env)).status_code == 200
            set_gate(env.platform.db, mode)
            assert held(env), "the run itself may finish"
            refused = await send(env)
            assert (refused.status_code, refused.json()) == (403, {"code": "inference_request_denied"})
            assert len(env.engine.calls) == 1 and requests(env) == [("finished", "completed")]
            set_gate(env.platform.db, "disabled")
            assert (await send(env)).status_code == 200 and len(env.engine.calls) == 2
    asyncio.run(scenario())


def test_a_tool_agent_request_is_refused_as_well(authority_env):
    async def scenario():
        async with connected(authority_env) as env:
            set_gate(env.platform.db, "active")
            assert (await send(env)).status_code == 403 and env.engine.calls == []
    asyncio.run(scenario())


def on_call(env, monkeypatch, selected, change):
    """Run ``change`` once, just before the first authority call that matches."""
    original, done = env.gateway.call, []

    async def call(action, **fields):
        if not done and selected(action, fields):
            done.append(action)
            await change(fields)
        return await original(action, **fields)

    monkeypatch.setattr(env.gateway, "call", call)
    return done, original


def test_gate_change_before_the_prompt_stops_an_admitted_request(authority_env, monkeypatch):
    attach(authority_env)

    async def scenario():
        async with connected(authority_env) as env:
            async def change(_fields):
                set_gate(env.platform.db, "active")

            done, _ = on_call(env, monkeypatch, lambda action, fields: fields.get("preparation") is not None, change)
            with pytest.raises(GatewayError) as caught:
                await consume(await infer(env))
            assert done and caught.value.code == "inference_request_denied"
            assert env.engine.calls == [] and [row[0] for row in requests(env)] == ["finished"]
            with env.platform.db.sessions() as session:
                state = session.get(BindingState, env.model["id"])
                assert state is None or not state.inhibited
    asyncio.run(scenario())


def test_a_request_already_sent_may_finish_after_a_gate_change(authority_env, monkeypatch):
    attach(authority_env)

    async def scenario():
        async with connected(authority_env) as env:
            async def change(fields):
                set_gate(env.platform.db, "active")
                renewed = {name: fields[name] for name in ("request_id", "capability", "workload", "permit")}
                await original("renew", **renewed)

            done, original = on_call(env, monkeypatch, lambda action, fields: action == "finish", change)
            assert b"[DONE]" in await consume(await infer(env))
            assert done == ["finish"] and requests(env) == [("finished", "completed")]
            assert (await send(env)).status_code == 403 and len(env.engine.calls) == 1
    asyncio.run(scenario())
