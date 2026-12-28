"""Contract tests for the standalone 1.1 Control API and mTLS CONNECT path."""
import hashlib
from io import BytesIO
import json
import subprocess
import unittest
from unittest.mock import Mock, patch

from sovite.runtime_pilot import substrate


RUN = "a" * 32
IMAGE = "example.invalid/probe@sha256:" + "d" * 64
REF = {"atespace": "sovite-pilot", "name": "sp-" + RUN}
TEMPLATE = {"atespace": "sovite-pilot", "name": "sovite-probe-v1"}
SELECTOR = {"matchLabels": {"sovite.dev/pool": "sovite-pilot"}}
UID = "f45a3492-6f5c-41d8-b442-53eba72d74ab"
TEMPLATE_UID = "784b272e-c0f1-4934-8699-528e12e990af"


class SubstrateTests(unittest.TestCase):
    def setUp(self):
        self.b = substrate.SubstrateBackend(RUN, guard=lambda: None, guest_image=IMAGE)
        self.template = {
            "metadata": {**TEMPLATE, "uid": TEMPLATE_UID, "version": "2"},
            "containers": [{
                "name": "probe", "image": IMAGE,
                "securityContext": {"runAsUser": 65532, "runAsGroup": 65532,
                                    "capabilities": {"drop": ["ALL"]}},
                "wakeupProbe": {"httpGet": {"path": "/healthz", "port": 8080},
                                "timeoutSeconds": 30},
            }],
            "resources": {"limits": {"cpuMillicores": "500", "memoryBytes": "536870912"}},
            "snapshotConfig": {"preferredFidelity": "SNAPSHOT_FIDELITY_MEMORY",
                               "goldenSnapshotConfig": {"mode": "GOLDEN_SNAPSHOT_MODE_DISABLED"}},
            "workerSelector": SELECTOR,
        }
        self.calls = []
        self.actor = None
        self.policy = None
        self.stored = "SNAPSHOT_STORAGE_STATE_COMPLETED"
        self.enterContext(patch.object(substrate, "_rpc", self.rpc))
        self.wire = self.enterContext(patch.object(substrate, "_request", return_value=b"{}"))

    def rpc(self, method, body, *, missing_ok=False):
        self.calls.append(method)
        if method == "GetActorTemplate":
            self.assertEqual(body, {"actorTemplate": TEMPLATE})
            return self.template
        if method == "GetActorEgressPolicy":
            self.assertEqual(body, {"actor": REF, "name": "default"})
            self.assertTrue(missing_ok)
            return self.policy
        if method == "CreateActor":
            self.assertEqual(body["actor"], {"metadata": REF, "actorTemplate": TEMPLATE,
                                              "workerSelector": SELECTOR})
            if self.actor:
                raise RuntimeError("already exists")
            self.actor = {**body["actor"], "metadata": {**REF, "version": "1", "uid": UID},
                          "status": {"state": "ACTOR_STATE_SUSPENDED"}}
            return self.actor
        self.assertEqual(body["actor"], REF)
        if method == "GetActor":
            self.assertTrue(self.actor or missing_ok)
            return self.actor
        options = {"uid": UID, "version": self.actor["metadata"]["version"]}
        self.actor["metadata"]["version"] = str(int(options["version"]) + 1)
        if method == "DeleteActor":
            self.assertEqual(body["options"], options)
            prior, self.actor = self.actor, None
            return prior
        if method == "ResumeActor":
            self.actor["status"] = {"state": "ACTOR_STATE_RUNNING", "workerAssignment": {
                "workerPool": "sovite-pilot", "workerNamespace": "sovite-pilot-pool",
                "sandboxRuntime": {"sandboxClass": "gvisor"}}}
        else:
            self.assertEqual(method, "SuspendActor")
            options["mode"] = "DURABILITY_MODE_SYNCHRONOUS"
            self.actor["status"] = {
                "state": "ACTOR_STATE_SUSPENDED", "lastAssignedGeneration": 1,
                "snapshots": [{"generation": 1, "actorTemplateUid": TEMPLATE_UID,
                               "fidelity": "SNAPSHOT_FIDELITY_MEMORY",
                               "durableSnapshot": {"state": self.stored}}]}
        self.assertEqual(body["options"], options)
        return {"actor": self.actor}

    def test_inhibited_between_creation_and_activation(self):
        def guard():
            if self.actor:
                raise PermissionError
        self.b = substrate.SubstrateBackend(RUN, guest_image=IMAGE, guard=guard)
        with self.assertRaises(PermissionError):
            self.b.create()
        self.assertNotIn("ResumeActor", self.calls)
        self.wire.assert_not_called()
        self.b.close()
        self.assertIn("DeleteActor", self.calls)

    def test_roundtrip(self):
        self.b.create()
        self.assertEqual(self.b.identity, "sovite-pilot/sp-" + RUN)
        self.assertEqual(self.b.exchange(b'{"op":"tick"}'), b"{}")
        self.b.suspend()
        with self.assertRaises(RuntimeError):
            self.b.exchange(b"{}")
        self.b.resume()
        self.b.close()
        self.b.close()
        self.assertEqual(self.calls.count("ResumeActor"), 2)
        self.assertEqual(self.calls.count("DeleteActor"), 1)
        self.assertEqual(self.calls[-1], "GetActor")
        self.assertIsNone(self.actor)
        self.assertEqual(self.wire.call_count, 3)

    def test_collision_and_replacement_never_deleted(self):
        self.b.create()
        other = substrate.SubstrateBackend(RUN, guard=lambda: None, guest_image=IMAGE)
        with self.assertRaises(RuntimeError):
            other.create()
        with self.assertRaises(RuntimeError):
            other.close()
        self.actor["metadata"]["uid"] = TEMPLATE_UID
        with self.assertRaises(RuntimeError):
            self.b.close()
        self.assertNotIn("DeleteActor", self.calls)

    def test_no_actor_on_template_drift(self):
        self.template["containers"][0]["command"] = ["other-program"]
        with self.assertRaises(RuntimeError):
            self.b.create()
        self.b.close()
        self.assertEqual(self.calls, ["GetActorTemplate"])

    def test_recreated_template_blocks_resume(self):
        self.b.create()
        self.b.suspend()
        self.template["metadata"]["uid"] = UID
        with self.assertRaises(RuntimeError):
            self.b.resume()
        self.b.close()
        self.assertEqual(self.calls.count("ResumeActor"), 1)

    def test_unconfirmed_checkpoint(self):
        self.b.create()
        self.stored = "SNAPSHOT_STORAGE_STATE_PENDING"
        with self.assertRaises(RuntimeError):
            self.b.suspend()
        with self.assertRaises(RuntimeError):
            self.b.resume()
        self.b.close()

    def test_no_revert_or_fallback(self):
        self.b.create()
        self.actor["status"] = {"state": "ACTOR_STATE_CRASHED"}
        with self.assertRaises(RuntimeError):
            self.b.resume()
        self.b.close()
        self.assertEqual(self.calls.count("ResumeActor"), 1)

    def test_egress_drift_and_bad_input(self):
        with self.assertRaises(ValueError):
            substrate.SubstrateBackend("other/actor", guard=lambda: None, guest_image=IMAGE)
        with self.assertRaises(ValueError):
            substrate.SubstrateBackend(RUN, guard=lambda: None, guest_image="example.invalid/probe:latest")
        self.b.create()
        with self.assertRaises(RuntimeError):
            self.b.exchange(b"a" * 16385)
        self.policy = {"rules": [{}]}
        with self.assertRaises(RuntimeError):
            self.b.exchange(b"{}")
        self.wire.assert_called_once_with(self.b.identity)
        self.b.close()


class WireTests(unittest.TestCase):
    def test_rpc_pin_and_transport(self):
        fake = self.enterContext(patch.object(substrate, "_PROTO"))
        fake.read_bytes.return_value = b"fixture"
        fake.name, fake.parent = "ateapi.proto", "/opt/ate"
        invoke = self.enterContext(patch.object(subprocess, "run"))
        with self.assertRaises(RuntimeError):
            substrate._rpc("GetActor", {"actor": REF})
        invoke.assert_not_called()
        self.enterContext(patch.object(substrate, "_SHA256", hashlib.sha256(b"fixture").hexdigest()))
        invoke.return_value = subprocess.CompletedProcess([], 69, b"")
        self.assertIsNone(substrate._rpc("GetActor", {"actor": REF}, missing_ok=True))
        args, kwargs = invoke.call_args
        self.assertEqual(args[0][-2:], ["api.ate-system.svc:443", "substrate.ateapi.v1.Control/GetActor"])
        self.assertEqual(kwargs["env"], {})
        self.assertEqual(json.loads(kwargs["input"]), {"actor": REF})
        invoke.return_value = subprocess.CompletedProcess([], 71, b"")
        with self.assertRaises(RuntimeError):
            substrate._rpc("GetActor", {"actor": REF}, missing_ok=True)

    def test_connect_and_bounded_probe(self):
        self.enterContext(patch.object(substrate.ssl, "SSLContext"))
        sock = Mock()
        def connect(conn):
            conn.sock = sock
        self.enterContext(patch.object(substrate.http.client.HTTPSConnection, "connect", connect))
        def replies(status, data):
            sock.makefile.side_effect = [
                BytesIO(b"HTTP/1.1 200 Connection Established\r\n\r\n"),
                BytesIO(b"HTTP/1.1 %d status\r\nContent-Length: %d\r\n\r\n" % (status, len(data)) + data)]
        replies(200, b"{}")
        identity = "sovite-pilot/sp-" + RUN
        self.assertEqual(substrate._request(identity, b"{}"), b"{}")
        wire = b"".join(call.args[0] for call in sock.sendall.call_args_list)
        self.assertIn(b"CONNECT actor-upstream:8080 HTTP/1.1\r\n", wire)
        self.assertIn(b"POST /v1/probe HTTP/1.1\r\n", wire)
        self.assertIn(b"ate-target-actor: " + identity.encode(), wire)
        self.assertEqual(wire.count(b"ate-target-actor:"), 1)
        for status, data in [(307, b"{}"), (200, b"a" * 4097)]:
            replies(status, data)
            with self.assertRaises(RuntimeError):
                substrate._request(identity, b"{}")
