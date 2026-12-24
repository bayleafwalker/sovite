"""Exercise the ASGI receiver, real SQLite ledger and native shutdown path."""
import asyncio
import json
import os
import re
import signal
import ssl
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

import httpx
import yaml

from sovite import harness_api, policy
from sovite.adapters import AdapterRunner, RuntimeFailure, harness_verify
from sovite.native_permit import (CHECK_PATH, PERMIT_TOKEN, PROOF_HEADER, RUN_PATH,
                                  attempt_proof, body_digest)
from sovite.native_permit_client import Attempt, PermitClient, PermitDenied


ROOT = Path(__file__).resolve().parents[1]
FENCE = "b" * 32
BEARER = "synthetic-harness-bearer-000000000000"
TOKEN = "synthetic-permit-token-00000000000000"
ORIGIN = "https://owner.invalid"


def check_client(handler):
    return PermitClient(ORIGIN, TOKEN, True, transport=httpx.MockTransport(handler))


class HarnessTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        bundle, _ = policy.load_bundle(ROOT / "config/platform.ollama.yaml")
        self.harness = next(h for h in bundle["harnesses"] if h["id"] == "native-codex")
        self.harness["endpoint"] += "-fenced"
        self.path = self.root / "bundle.yaml"
        self.path.write_text(yaml.safe_dump(bundle))
        self.recipe = policy.resolve_recipe(bundle, "native-code-review")
        self.enterContext(patch.dict(os.environ, {
            "SOVITE_HARNESS_TOKEN": BEARER, "SOVITE_BUNDLE_PATH": str(self.path),
            "SOVITE_HARNESS_STATE_PATH": str(self.root / "ledger"),
            "SOVITE_NATIVE_PERMIT_ORIGIN": ORIGIN, PERMIT_TOKEN: TOKEN,
            "SOVITE_NATIVE_PERMIT_CA": ssl.get_default_verify_paths().cafile or "/etc/ssl/certs/ca-certificates.crt",
        }, clear=True))
        self.calls, self.runs = [], []
        self.allowed = True
        self.ttl = 3000

    def request(self, key="task", fence=FENCE):
        body = {"task_id": key, "agent_id": "code-review", "configuration_revision": self.recipe["generation"],
                "input": {"task": "private text β"}}
        return body, {"Authorization": "Bearer " + BEARER, "Idempotency-Key": key,
                      PROOF_HEADER: attempt_proof(fence, body)}

    def owner(self, request):
        check = json.loads(request.content)
        self.calls.append(check)
        body, headers = self.request(check["task_id"])
        if (not self.allowed or check["body_digest"] != body_digest(body)
                or check["proof"] != headers[PROOF_HEADER]):
            return httpx.Response(403)
        return httpx.Response(200, json={"nonce": check["nonce"], "ttl_ms": self.ttl})

    def client(self, run=None, check=None):
        async def execute(runner, recipe, task, task_id, *, isolated):
            self.runs.append(task_id)
            self.assertTrue(isolated and runner.authorization_check())
            if run:
                await run(runner, task_id)
            return {"answer": "private result"}

        self.enterContext(patch.object(AdapterRunner, "run_native", execute))
        verifier = check_client(check or self.owner)
        with patch.object(PermitClient, "configured", return_value=verifier):
            app = harness_api.create_app()
        return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://harness.invalid")

    async def dispatch(self, client, key="task"):
        body, headers = self.request(key)
        return await client.post(RUN_PATH, json=body, headers=headers)

    def state(self):
        with sqlite3.connect(self.root / "ledger/tasks.sqlite3") as db:
            return db.execute("SELECT id,state,result FROM tasks ORDER BY id").fetchall()

    async def test_recipient_trust_is_one_pinned_ca_and_client_ignores_proxy_env(self):
        source = Path(ssl.get_default_verify_paths().cafile or "/etc/ssl/certs/ca-certificates.crt").read_text()
        ca = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", source, re.S).group(0)
        trust = self.root / "trust"
        trust.mkdir()
        (trust / "recipient-harness.pem").write_text(ca + "\n")
        with patch.dict(os.environ, {"SOVITE_HARNESS_TRUST_DIR": str(trust)}):
            context = harness_verify({"tls_trust": "recipient-harness"})
        self.assertEqual(len(context.get_ca_certs()), 1)
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        client = AdapterRunner().client(verify=context)
        try:
            self.assertFalse(client.trust_env)
        finally:
            await client.aclose()

    async def test_pinned_cancel_uses_same_context_and_rejects_mismatched_origin(self):
        from copy import deepcopy
        recipe = deepcopy(self.recipe)
        harness = recipe["harness"]
        harness.update(endpoint="https://native-harness:8443/run-fenced",
                       cancel_endpoint="https://native-harness:8443/cancel", tls_trust="recipient-harness")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        observed, contexts = [], []

        async def handler(request):
            observed.append((str(request.url), request.headers.get("Authorization")))
            if request.url.path == RUN_PATH:
                raise asyncio.CancelledError()
            return httpx.Response(200, json={})

        class Runner(AdapterRunner):
            def client(self, *, timeout=60, verify=True):
                contexts.append(verify)
                return super().client(timeout=timeout, verify=verify)

        runner = Runner(httpx.MockTransport(handler))
        with patch("sovite.adapters.harness_verify", return_value=context):
            with self.assertRaisesRegex(RuntimeFailure, "external_execution_uncertain"):
                await runner.agent_http(recipe, "task", "id", fence=FENCE)
            self.assertEqual(contexts, [context, context])
            self.assertEqual(observed, [(harness["endpoint"], "Bearer " + BEARER),
                                        (harness["cancel_endpoint"], "Bearer " + BEARER)])
            for endpoint in ("http://native-harness:8443/cancel", "https://native-harness:443/cancel",
                             "https://other.invalid:8443/cancel", "https://native-harness:8443/other"):
                harness["cancel_endpoint"] = endpoint
                with self.assertRaisesRegex(RuntimeFailure, "upstream_protocol_error"):
                    await runner.agent_http(recipe, "task", "invalid", fence=FENCE)
            self.assertEqual(len(observed), 2)

    def test_bundle_rejects_cross_origin_pinned_cancel(self):
        bundle = yaml.safe_load(self.path.read_text())
        harness = next(h for h in bundle["harnesses"] if h["id"] == "native-codex")
        harness.update(endpoint="https://native-harness:8443/run-fenced", tls_trust="recipient-harness",
                       cancel_endpoint="https://native-harness:8443/cancel")
        policy.validate_bundle(bundle)
        for endpoint in ("http://native-harness:8443/cancel", "https://native-harness:444/cancel",
                         "https://localhost:8443/cancel", "https://native-harness:8443/alternate"):
            harness["cancel_endpoint"] = endpoint
            with self.assertRaisesRegex(policy.PolicyError, "same enrolled cancellation origin"):
                policy.validate_bundle(bundle)

    def test_explicit_config_fails_before_ledger(self):
        for field, value in [(PERMIT_TOKEN, ""), (PERMIT_TOKEN, BEARER),
                             ("SOVITE_NATIVE_PERMIT_ORIGIN", "http://owner.invalid"),
                             ("SOVITE_NATIVE_PERMIT_ORIGIN", "https://owner.invalid/other"),
                             ("SOVITE_NATIVE_PERMIT_CA", "")]:
            with patch.dict(os.environ, {field: value}), self.assertRaises(ValueError):
                harness_api.create_app()
        self.assertFalse((self.root / "ledger").exists())
        self.assertIsNotNone(harness_api.create_app())
        with self.assertRaises(ValueError):
            PermitClient.configured({**self.harness, "endpoint": "https://native-harness/run"}, BEARER)
        bundle = yaml.safe_load(self.path.read_text())
        bundle["models"][1]["api_key_env"] = PERMIT_TOKEN
        with self.assertRaises(policy.PolicyError):
            policy.validate_bundle(bundle)

    def test_chart_qualification_recipient_refuses_protected_input_and_workspace(self):
        bundle = yaml.safe_load(self.path.read_text())
        grant = next(row for row in bundle["grants"] if row["agent"] == "code-review")
        with patch.dict(os.environ, {"SOVITE_NATIVE_QUALIFICATION_ONLY": "1"}):
            with self.assertRaisesRegex(ValueError, "development-mode C0"):
                harness_api.create_app()
            self.assertFalse((self.root / "ledger").exists())
            grant.update(input_class="C0", output_class="C0")
            self.path.write_text(yaml.safe_dump(bundle))
            with patch.dict(os.environ, {"SOVITE_NATIVE_WORKSPACE": "/workspace/input"}):
                with self.assertRaisesRegex(ValueError, "without a workspace"):
                    harness_api.create_app()
            self.assertIsNotNone(harness_api.create_app())

    async def test_no_downgrade_and_no_ledger_poisoning(self):
        async with self.client() as client:
            body, headers = self.request()
            self.assertEqual((await client.post("/run", json=body, headers=headers)).status_code, 404)
            for proof in ("", "b" * 64):
                bad = {**headers, PROOF_HEADER: proof}
                self.assertEqual((await client.post(RUN_PATH, json=body, headers=bad)).status_code, 403)
            body["input"]["task"] = "changed"
            self.assertEqual((await client.post(RUN_PATH, json=body, headers=headers)).status_code, 403)
            self.allowed = False
            self.assertEqual((await self.dispatch(client)).status_code, 403)
            self.assertEqual(self.state(), [])
            self.assertEqual(self.runs, [])

    async def test_replay_requires_same_attempt_and_current_authority_after_restart(self):
        async with self.client() as client:
            self.assertEqual((await self.dispatch(client)).status_code, 200)
            self.assertEqual(len(self.calls), 3)
        async with self.client() as client:
            self.assertEqual((await self.dispatch(client)).status_code, 200)
            self.allowed = False
            denied = await self.dispatch(client)
            self.assertEqual(denied.status_code, 403)
            self.assertNotIn("private result", denied.text)
        def new_owner(request):
            return httpx.Response(200, json={"nonce": json.loads(request.content)["nonce"], "ttl_ms": 1000})
        async with self.client(check=new_owner) as client:
            body, headers = self.request(fence="a" * 32)
            denied = await client.post(RUN_PATH, json=body, headers=headers)
            self.assertEqual(denied.status_code, 409)
            self.assertNotIn("private result", denied.text)
        self.assertEqual(self.runs, ["task"])
        self.assertEqual(len({entry["nonce"] for entry in self.calls}), len(self.calls))

    async def test_queued_admission_is_rechecked_after_acquiring_the_slot(self):
        running, release = asyncio.Event(), asyncio.Event()
        async def wait(runner, task_id):
            running.set()
            await release.wait()
        async with asyncio.timeout(4), self.client(wait) as client:
            first = asyncio.create_task(self.dispatch(client, "first"))
            await running.wait()
            second = asyncio.create_task(self.dispatch(client, "second"))
            while len(self.state()) < 2:
                await asyncio.sleep(0.005)
            self.allowed = False
            release.set()
            self.assertEqual((await first).status_code, 502)
            self.assertEqual((await second).status_code, 403)
        self.assertEqual(self.runs, ["first"])
        self.assertEqual(self.state(), [("first", "uncertain", None), ("second", "failed", None)])

    async def test_partition_cancels_and_reaps_process_group(self):
        self.ttl = 400
        pid = self.root / "pid"
        blocked = asyncio.Event()
        async def check(request):
            if len(self.calls) >= 2:
                blocked.set()
                await asyncio.Event().wait()
            return self.owner(request)

        async def process(runner, task_id):
            script = "import os,time; open('pid','w').write(str(os.getpid())); time.sleep(20)"
            await runner.native_process([sys.executable, "-c", script], cwd=self.root, env={}, prompt="")

        async with asyncio.timeout(6), self.client(process, check) as client:
            response = await self.dispatch(client)
            self.assertTrue(blocked.is_set())
            self.assertEqual(response.json(), {"code": "execution_uncertain"})
            self.assertEqual(self.state(), [("task", "uncertain", None)])
            with self.assertRaises(ProcessLookupError):
                os.killpg(int(pid.read_text()), 0)
            self.assertEqual((await self.dispatch(client)).status_code, 403)
            self.assertEqual(self.runs, ["task"])

    @unittest.skipUnless(sys.platform == "linux", "inspects the native Linux process group")
    async def test_completed_leader_cannot_leave_live_children_behind(self):
        async def process(runner, task_id):
            script = ("import subprocess,sys; p=subprocess.Popen([sys.executable,'-c',"
                      "'import time; time.sleep(20)'], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); print(p.pid)")
            raw = await runner.native_process([sys.executable, "-c", script], cwd=self.root, env={}, prompt="")
            self.descendant = int(raw)
            self.allowed = False

        async with self.client(process) as client:
            response = await self.dispatch(client)
            self.assertEqual(response.json(), {"code": "execution_uncertain"})
        status = Path(f"/proc/{self.descendant}/stat")
        for _ in range(50):
            try:
                if status.read_text().split()[2] in {"X", "Z"}:
                    return
            except FileNotFoundError:
                return
            await asyncio.sleep(.01)
        os.kill(self.descendant, signal.SIGKILL)
        self.fail("native descendant still running after its leader exited")

    async def test_second_cancel_waits_for_child_cleanup_and_resets_runner(self):
        started, stopping, release, stopped = (asyncio.Event() for _ in range(4))
        async def native(*args, **kwargs):
            started.set()
            try:
                await asyncio.Event().wait()
            finally:
                stopping.set()
                await release.wait()
                stopped.set()
        runner = AdapterRunner()
        runner.run_native = native
        body, headers = self.request()
        attempt = Attempt(check_client(self.owner), body, headers[PROOF_HEADER])
        async with asyncio.timeout(3):
            task = asyncio.create_task(attempt.execute(runner, self.recipe, "test"))
            await started.wait()
            task.cancel()
            await stopping.wait()
            task.cancel()
            await asyncio.sleep(0)
            release.set()
            with self.assertRaises(asyncio.CancelledError):
                await task
        self.assertTrue(stopped.is_set())
        self.assertIsNone(runner.authorization_check)

    async def test_worker_projection_sends_only_bound_proof_on_fenced_route(self):
        observed = []
        def endpoint(request):
            observed.append(request)
            return httpx.Response(200, json={"answer": "available"})
        runner = AdapterRunner(httpx.MockTransport(endpoint))
        recipe = {**self.recipe, "model": {}, "harness": {
            k: self.harness[k] for k in ("kind", "endpoint", "api_key_env")}}
        body, headers = self.request()
        with self.assertRaisesRegex(RuntimeFailure, "authorization_revoked"):
            await runner.run(recipe, body["input"]["task"], "task")
        await runner.run(recipe, body["input"]["task"], "task", fence=FENCE)
        recipe["harness"]["endpoint"] = "https://native-harness/run"
        await runner.run(recipe, body["input"]["task"], "task", fence=FENCE)
        self.assertEqual(len(observed), 2)
        self.assertEqual(json.loads(observed[0].content), body)
        self.assertEqual(observed[0].headers[PROOF_HEADER], headers[PROOF_HEADER])
        self.assertNotIn(PROOF_HEADER, observed[1].headers)
        for value in (FENCE, TOKEN):
            self.assertNotIn(value, str(list(observed[0].headers.items())) + observed[0].content.decode())

    async def test_check_denies_redirect_malformed_stale_and_late_permits(self):
        body, headers = self.request()
        for bad in ("redirect", "duplicate", "oversize", "nonce", "late", 0, True, 3001):
            async def answer(request):
                data = json.loads(request.content)
                nonce = data["nonce"]
                if bad == "redirect":
                    return httpx.Response(307, headers={"location": "https://unrelated.invalid"})
                if bad == "duplicate":
                    return httpx.Response(200, content='{"nonce":"'+nonce+'","ttl_ms":1,"ttl_ms":3000}')
                if bad == "oversize":
                    return httpx.Response(200, content=" " * 257)
                if bad == "late":
                    await asyncio.sleep(0.01)
                return httpx.Response(200, json={"nonce": "stale" if bad == "nonce" else nonce,
                                                 "ttl_ms": 1 if isinstance(bad, str) else bad})
            with self.subTest(case=bad), self.assertRaises(PermitDenied):
                await Attempt(check_client(answer), body, headers[PROOF_HEADER]).refresh()
