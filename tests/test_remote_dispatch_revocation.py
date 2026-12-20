"""Owner refusal must stop the HTTP request before transport entry."""
import asyncio
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx

from sovite.adapters import AdapterRunner, NativeDispatchWitness, RuntimeFailure
from sovite.execution_client import ExecutionClientError, ExecutionOutcomeUnknown
from sovite.remote_journal import ExecutionJournal
from sovite.worker import RemoteWorker


class Owner:
    def __init__(self):
        self.final = []
        self.renewals = 0

    def pull(self, instance, operation):
        return {"state": "reserved", "job": {
            "generation": "sha256:" + "1" * 64, "job_id": "job1", "fence": "a" * 32,
            "lease_until": time.time() + 60, "task": "test",
            "recipe": {"endpoint": "https://harness.invalid/run", "agent_id": "probe",
                       "idempotent": False, "timeout_seconds": 60},
        }}

    def start(self, ctx):
        return {"state": "started", "job_id": ctx.job_id, "generation": ctx.generation,
                "fence": ctx.fence, "deadline": time.time() + 90, "lease_until": time.time() + 60}

    def renew(self, ctx):
        self.renewals += 1
        return {"state": "renewed", "lease_until": time.time() + 60}

    def complete(self, ctx, **data):
        self.final.append(data["outcome"])
        return {"state": data["outcome"], "job_id": ctx.job_id,
                "generation": ctx.generation, "fence": ctx.fence}

    def handback(self, ctx):
        raise AssertionError("an unresolved authorization cannot be handed back")


class DispatchTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.journal = ExecutionJournal(directory / "remote.json")
        self.addCleanup(self.journal.close)
        self.owner = Owner()
        self.requests = []

        async def handler(request):
            self.requests.append(request.url.path)
            return httpx.Response(200, json={"answer": "fixture"})

        self.runner = AdapterRunner(transport=httpx.MockTransport(handler))
        self.worker = RemoteWorker(self.owner, "remote", self.runner,
                                   journal=self.journal, poll_seconds=.1)

    async def denied(self, phase="pending_renew"):
        await self.worker.run_once()
        self.assertEqual(self.requests, [])
        self.assertEqual(self.owner.final, [])
        self.assertTrue(self.worker.stop.is_set())
        self.assertIsNone(self.runner.authorization_check)
        self.assertEqual(self.journal.load()["phase"], phase)

    async def test_positive_control_reaches_transport_once(self):
        self.assertTrue(await self.worker.run_once())
        self.assertEqual(self.requests, ["/run"])
        self.assertEqual(self.owner.final, ["completed"])
        self.assertIsNone(self.journal.load())

    async def test_owner_refuses_right_before_post(self):
        with patch.object(self.owner, "renew", side_effect=ExecutionClientError("inhibited")):
            await self.denied()

    async def test_reconciled_renewal_but_superseded_now(self):
        def unknown(ctx):
            raise ExecutionOutcomeUnknown(ctx.instance_id, ctx.operation_id)

        def lookup(instance, operation):
            return {"operation_id": operation, "state": "found", "operation_kind": "renew",
                    "job_id": "job1", "fence": "a" * 32, "result_state": "renewed"}

        self.owner.lookup = lookup
        self.owner.status = lambda ctx: {"state": "superseded", "lease_until": None}
        self.owner.renew = unknown
        await self.denied()

    async def test_expired_on_return_from_blocking_renew(self):
        self.owner.renew = lambda ctx: {"state": "renewed", "lease_until": time.time() - 1}
        await self.denied("started")

    async def test_stop_during_renewal(self):
        def stop(ctx):
            self.worker.stop.set()
            return {"state": "renewed", "lease_until": time.time() + 60}
        self.owner.renew = stop
        await self.denied("started")

    async def test_explicit_false_is_denied_before_marking_dispatch(self):
        witness = NativeDispatchWitness("job1")
        self.runner.authorization_check = lambda: False
        with self.assertRaisesRegex(RuntimeFailure, "authorization_revoked"):
            await self.runner.request_json("POST", "https://harness.invalid/run", native_dispatch=witness)
        self.assertFalse(witness.dispatched)
        self.assertEqual(self.requests, [])

    async def test_lookup_exception_does_not_detach_an_active_adapter(self):
        done = asyncio.Event()

        async def running(*args, **kwargs):
            try:
                await asyncio.Event().wait()
            finally:
                done.set()

        def unknown(ctx):
            raise ExecutionOutcomeUnknown(ctx.instance_id, ctx.operation_id)

        self.runner.run = running
        self.owner.status = lambda ctx: {"state": "current", "lease_until": time.time() + 60}
        self.owner.renew = unknown
        self.owner.lookup = lambda *args: {}
        with self.assertRaisesRegex(RuntimeError, "exact key"):
            await self.worker.run_once()
        self.assertTrue(done.is_set())
        self.assertTrue(self.worker.stop.is_set())
        self.assertEqual(self.journal.load()["phase"], "pending_renew")
        self.assertIsNone(self.runner.authorization_check)

    async def test_native_spawn_guard(self):
        self.runner.authorization_check = lambda: False
        with patch("asyncio.create_subprocess_exec") as spawn:
            with self.assertRaisesRegex(RuntimeFailure, "authorization_revoked"):
                await self.runner.native_process(["fixture"], cwd=".", env={}, prompt="test")
            spawn.assert_not_called()

    async def test_gateway_refusal_precedes_http_client(self):
        from sovite.model_gateway_client import ModelGatewayInference

        gateway = ModelGatewayInference(origin="https://gateway.invalid", token="fixture",
            verify=True, binding_id="binding", model_id="fixture", generation="sha256:" + "1" * 64,
            job_id="job1", fence="a" * 32, deadline=time.time() + 30,
            capability="fixture", workload="probe", binding_timeout=10)
        with patch("httpx.AsyncClient") as client:
            with self.assertRaisesRegex(RuntimeFailure, "authorization_revoked"):
                await gateway.chat({"adapter": "openai-compatible", "id": "binding", "model": "fixture"},
                                   {"model": "fixture", "stream": False}, lambda: False)
            client.assert_not_called()

    async def test_existing_raise_on_denial_callback_can_return_none(self):
        self.runner.authorization_check = lambda: None
        await self.runner.request_json("POST", "https://harness.invalid/run")
        self.assertEqual(self.requests, ["/run"])
