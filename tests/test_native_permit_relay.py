"""Fixed local permit transport and separated recipient credentials."""

import asyncio
import hashlib
import json
import ssl

import httpx
import pytest
import uvicorn

from sovite.native_permit import (
    CHECK_PATH,
    PERMIT_SOCKET,
    PERMIT_SOCKET_ENV,
    PERMIT_TOKEN,
)
from sovite.native_permit_client import LocalPermitClient, PermitClient, PermitDenied
from sovite.native_permit_relay import create_app, listener

TOKEN = "fixture-owner-permit-token-0000000000000001"
HARNESS_TOKEN = "fixture-harness-token-0000000000000002"
HARNESS = {
    "kind": "agent-http",
    "api_key_env": "SOVITE_HARNESS_TOKEN",
    "endpoint": "https://native.invalid/run-fenced",
}
PROOF = "a" * 64
DIGEST = "b" * 64
NONCE = "c" * 32


def payload():
    return {
        "task_id": "fixture",
        "body_digest": DIGEST,
        "proof": PROOF,
        "nonce": NONCE,
        "recipient_token_sha256": hashlib.sha256(HARNESS_TOKEN.encode()).hexdigest(),
    }


def test_local_recipient_refuses_mixed_or_nonfixed_transport(monkeypatch):
    for key in (
        PERMIT_TOKEN,
        "SOVITE_NATIVE_PERMIT_ORIGIN",
        "SOVITE_NATIVE_PERMIT_CA",
        PERMIT_SOCKET_ENV,
    ):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv(PERMIT_SOCKET_ENV, PERMIT_SOCKET)
    client = PermitClient.configured(HARNESS, HARNESS_TOKEN)
    assert isinstance(client, LocalPermitClient) and client.path == PERMIT_SOCKET
    assert not hasattr(client, "_token")
    for key in (PERMIT_TOKEN, "SOVITE_NATIVE_PERMIT_ORIGIN", "SOVITE_NATIVE_PERMIT_CA"):
        monkeypatch.setenv(key, "incorrect")
        with pytest.raises(ValueError, match="without owner credentials"):
            PermitClient.configured(HARNESS, HARNESS_TOKEN)
        monkeypatch.delenv(key)
    with pytest.raises(ValueError, match="fixed fenced"):
        PermitClient.configured(
            {**HARNESS, "endpoint": "https://native.invalid/run"}, HARNESS_TOKEN
        )
    monkeypatch.setenv(PERMIT_SOCKET_ENV, "/tmp/unreviewed.sock")
    with pytest.raises(ValueError, match="fixed separate permit socket"):
        PermitClient.configured(HARNESS, HARNESS_TOKEN)


def owner_client(calls, *, allowed=lambda: True):
    async def owner(request):
        body = json.loads(request.content)
        calls.append(body)
        assert request.url == "https://owner.invalid" + CHECK_PATH
        assert request.headers["authorization"] == "Bearer " + TOKEN
        assert set(body) == {"task_id", "proof", "body_digest", "nonce"}
        assert (
            body["task_id"] == "fixture"
            and body["proof"] == PROOF
            and body["body_digest"] == DIGEST
        )
        assert body["nonce"] != NONCE
        if not allowed():
            return httpx.Response(403, json={"code": "permit_denied"})
        return httpx.Response(200, json={"nonce": body["nonce"], "ttl_ms": 1000})

    return PermitClient(
        "https://owner.invalid",
        TOKEN,
        ssl.create_default_context(),
        transport=httpx.MockTransport(owner),
    )


@pytest.mark.parametrize(
    "change",
    [
        {"recipient_token_sha256": hashlib.sha256(TOKEN.encode()).hexdigest()},
        {"recipient_token_sha256": "bad"},
        {"nonce": "bad"},
        {"proof": "bad"},
        {"body_digest": None},
        {"extra": "unauthorized"},
    ],
)
def test_relay_refuses_wrong_or_reused_credentials_before_owner(change):
    async def run():
        calls = []
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=create_app(owner_client(calls))),
            base_url="http://native-permit",
        ) as client:
            response = await client.post(CHECK_PATH, json=payload() | change)
            assert response.status_code == 403 and response.json() == {
                "code": "permit_denied"
            }
            assert not calls

    asyncio.run(run())


def test_relay_exact_route_and_nonce_are_checkpointed_at_owner():
    async def run():
        calls = []
        app = create_app(owner_client(calls))
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://native-permit"
        ) as client:
            assert (
                await client.post(CHECK_PATH + "/", json=payload())
            ).status_code == 404
            assert (
                await client.post(CHECK_PATH + "?extra=1", json=payload())
            ).status_code == 403
            assert (await client.get(CHECK_PATH)).status_code == 405
            assert (
                await client.post(
                    CHECK_PATH,
                    json=payload(),
                    headers={"Authorization": "Bearer foreign"},
                )
            ).status_code == 403
            assert not calls
            duplicate = '{"nonce":"' + NONCE + '",' + json.dumps(payload())[1:]
            for malformed in (duplicate, "x" * 641):
                assert (
                    await client.post(
                        CHECK_PATH,
                        content=malformed,
                        headers={"Content-Type": "application/json"},
                    )
                ).status_code == 403
            assert not calls
            response = await client.post(CHECK_PATH, json=payload())
            assert response.json() == {"nonce": NONCE, "ttl_ms": 1000}
            assert response.headers["cache-control"] == "no-store"
            assert len(calls) == 1 and calls[0]["nonce"] != NONCE

    asyncio.run(run())


def test_actual_unix_socket_relay_rechecks_revocation(tmp_path):
    async def run():
        path = tmp_path / "permit.sock"
        allowed = True
        calls = []
        app = create_app(owner_client(calls, allowed=lambda: allowed))
        config = uvicorn.Config(
            app, access_log=False, proxy_headers=False, lifespan="off"
        )
        server = uvicorn.Server(config)
        with listener(path) as sock:
            serve = asyncio.create_task(server.serve(sockets=[sock]))
            try:
                for _ in range(100):
                    if server.started:
                        break
                    await asyncio.sleep(0.01)
                assert server.started
                assert path.stat().st_mode & 0o777 == 0o600
                client = LocalPermitClient(str(path), HARNESS_TOKEN)
                assert (
                    client.ready()
                    and await client.check("fixture", DIGEST, PROOF) == 1000
                )
                with pytest.raises(PermitDenied):
                    await LocalPermitClient(str(path), TOKEN).check(
                        "fixture", DIGEST, PROOF
                    )
                assert len(calls) == 1
                allowed = False
                with pytest.raises(PermitDenied):
                    await client.check("fixture", DIGEST, PROOF)
                assert len(calls) == 2
            finally:
                server.should_exit = True
                await serve
        assert not path.exists() and not client.ready()
        with pytest.raises(PermitDenied):
            await client.check("fixture", DIGEST, PROOF)

    asyncio.run(run())


def test_relay_does_not_replace_non_socket(tmp_path):
    path = tmp_path / "permit.sock"
    path.write_text("synthetic sentinel")
    with pytest.raises(ValueError, match="occupied"), listener(path):
        pytest.fail("must not serve")
    assert path.read_text() == "synthetic sentinel"


def test_active_relay_socket_cannot_be_replaced(tmp_path):
    path = tmp_path / "permit.sock"
    with listener(path):
        inode = path.stat().st_ino
        with pytest.raises(ValueError, match="already active"), listener(path):
            pytest.fail("must not replace live listener")
        assert path.stat().st_ino == inode
