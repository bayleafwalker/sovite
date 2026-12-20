"""Contract simulation of SIG v1.0.15, including negative ownership controls."""
from datetime import datetime, timezone
import json
import unittest
from unittest.mock import MagicMock, patch

from sovite.runtime_pilot import sig


RUN = "a" * 32
IMAGE = "example.invalid/probe@sha256:" + "d" * 64
NAME = "sovite-" + RUN
NS = "sovite-pilot-sig"
HOST = NAME + "." + NS + ".svc.cluster.local"


def owner(kind, uid):
    version = "extensions.agents.x-k8s.io/v1beta1" if kind == "SandboxClaim" else "agents.x-k8s.io/v1beta1"
    return [{"kind": kind, "controller": True, "name": NAME, "uid": uid, "apiVersion": version}]


def condition(typ, version):
    return [{"type": typ, "status": "True", "observedGeneration": version,
             "reason": "PodTerminated" if typ == "Suspended" else "DependenciesReady",
             "message": "", "lastTransitionTime": "2026-12-20T08:00:00Z"}]


class PilotSigTests(unittest.TestCase):
    def setUp(self):
        self.b = sig.SigBackend(RUN, guard=lambda: None, guest_image=IMAGE)
        self.spec = {
            "containers": [{"name": "probe", "image": IMAGE, "ports": [{"containerPort": 8080}],
                            "securityContext": {"runAsUser": 65532}}],
            "automountServiceAccountToken": False, "runtimeClassName": "sovite-pilot-gvisor",
            "serviceAccountName": "sovite-probe",
        }
        self.resources = {
            sig._EXT_ROOT + "/sandboxwarmpools/sovite-probe": {
                "spec": {"replicas": 0, "sandboxTemplateRef": {"name": "sovite-probe"}}},
            sig._EXT_ROOT + "/sandboxtemplates/sovite-probe": {
                "spec": {"service": True, "networkPolicyManagement": "Unmanaged",
                         "podTemplate": {"spec": self.spec}}},
        }
        self.calls = []
        self.enterContext(patch.object(sig, "_api", self.api))
        self.wire = self.enterContext(patch.object(sig, "_request", return_value=(200, b"{}")))
        self.http = self.enterContext(patch.object(sig.http.client, "HTTPConnection"))

    def api(self, path, method="GET", body=None, *, missing_ok=False):
        self.calls.append((path, method, body))
        if method == "POST":
            self.assertEqual(path, "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/" + NS + "/sandboxclaims")
            self.assertEqual(body["spec"]["warmPoolRef"], {"name": "sovite-probe"})
            self.assertEqual(body["spec"]["lifecycle"]["shutdownPolicy"], "DeleteForeground")
            expiry = datetime.fromisoformat(body["spec"]["lifecycle"]["shutdownTime"])
            self.assertLessEqual(abs((expiry - datetime.now(timezone.utc)).total_seconds() - 86400), 5)
            self.claim = self.resources[self.b._claim] = body
            body["metadata"].update(uid="claim", generation=1)
            body["status"] = {"conditions": condition("Ready", 1),
                              "sandbox": {"name": NAME, "serviceFQDN": HOST}}
            self.box = self.resources[self.b._box] = {
                "metadata": {"uid": "box", "ownerReferences": owner("SandboxClaim", "claim"),
                             "resourceVersion": "23", "generation": 1},
                "spec": {"operatingMode": "Running"},
                "status": {"conditions": condition("Ready", 1), "serviceFQDN": HOST},
            }
            labels = {"agents.x-k8s.io/sandbox-uid": "box"}
            self.resources[self.b._service] = {
                "metadata": {"ownerReferences": owner("Sandbox", "box")},
                "spec": {"clusterIP": "None", "selector": labels},
            }
            self.pod = self.resources[self.b._pod] = {
                "metadata": {"uid": "pod-1", "ownerReferences": owner("Sandbox", "box"),
                             "labels": {**labels, "agents.x-k8s.io/claim-uid": "claim"}},
                "spec": self.spec,
            }
            return body
        if method == "PATCH":
            self.assertEqual(path, self.b._box)
            meta = self.box["metadata"]
            self.assertEqual(body[:2], [
                {"op": "test", "path": "/metadata/uid", "value": "box"},
                {"op": "test", "path": "/metadata/resourceVersion", "value": meta["resourceVersion"]},
            ])
            self.assertEqual(body[2]["path"], "/spec/operatingMode")
            meta["generation"] += 1
            meta["resourceVersion"] = str(int(meta["resourceVersion"]) + 1)
            mode = self.box["spec"]["operatingMode"] = body[2]["value"]
            if mode == "Suspended":
                del self.resources[self.b._pod]
            else:
                self.pod["metadata"]["uid"] = "pod-2"
                self.resources[self.b._pod] = self.pod
            self.box["status"]["conditions"] = condition("Suspended" if mode == "Suspended" else "Ready",
                                                         meta["generation"])
            return self.box
        if method == "DELETE":
            self.assertEqual(path, self.b._claim)
            self.assertEqual(body["preconditions"], {"uid": "claim"})
            self.assertEqual(body["propagationPolicy"], "Foreground")
            self.resources.clear()
            return {}
        return self.resources.get(path) if missing_ok else self.resources[path]

    def test_suspend_resume_cold_uid_and_cleanup(self):
        self.b.create()
        self.assertEqual(self.b.identity, NS + "/" + NAME)
        self.b.suspend()
        with self.assertRaises(RuntimeError):
            self.b.exchange(b"{}")
        self.b.resume()
        self.assertEqual(self.b.exchange(b"{}"), b"{}")
        self.http.assert_called_with(HOST, 8080, timeout=10)
        self.wire.assert_called_with(self.http.return_value, "POST", "/v1/probe",
                                     {"Content-Type": "application/json"}, b"{}", 4096)
        self.b.close()
        self.b.close()
        self.assertEqual([x[1] for x in self.calls if x[1] != "GET"], ["POST", "PATCH", "PATCH", "DELETE"])

    def test_external_worker_loss_has_no_api_writes(self):
        self.b.create()
        self.calls.clear()
        self.pod["metadata"]["uid"] = "recovered"
        with self.assertRaises(RuntimeError):
            self.b.exchange(b"{}")
        self.b.resume()
        self.b.exchange(b"{}")
        self.assertTrue(all(call[1] == "GET" for call in self.calls))

    def test_fresh_handle_and_reused_name_cannot_delete(self):
        self.b.create()
        sig.SigBackend(RUN, guard=lambda: None, guest_image=IMAGE).close()
        self.claim["metadata"]["uid"] = "replacement"
        with self.assertRaises(RuntimeError):
            self.b.close()
        self.assertFalse(any(call[1] == "DELETE" for call in self.calls))

    def test_owner_identity_and_endpoint_fail_closed(self):
        self.b.create()
        self.wire.reset_mock()
        for obj, change in (
            (self.claim["status"]["sandbox"], {"serviceFQDN": "untrusted.invalid"}),
            (self.box["metadata"], {"uid": "unrelated"}),
            (self.box["metadata"], {"ownerReferences": owner("SandboxClaim", "different")}),
            (self.box["status"], {"conditions": condition("Ready", 0)}),
            (self.resources[self.b._service]["spec"], {"selector": {}}),
            (self.pod["spec"], {"automountServiceAccountToken": True}),
            (self.pod["spec"]["containers"][0], {"image": "example.invalid/mutated"}),
            (self.pod["metadata"]["labels"], {"agents.x-k8s.io/claim-uid": "different"}),
        ):
            with self.subTest(change=change), patch.dict(obj, change), self.assertRaises(RuntimeError):
                self.b.exchange(b"{}")
        self.wire.assert_not_called()

    def test_uncertain_create_does_not_adopt(self):
        with patch.object(sig, "_api", side_effect=lambda *a, **k: self.api(*a, **k) if len(a) == 1 else {}):
            with self.assertRaises(RuntimeError):
                self.b.create()
        with self.assertRaisesRegex(RuntimeError, "unconfirmed"):
            self.b.close()
        self.assertTrue(all(call[1] == "GET" for call in self.calls))

    def test_discards_response_if_the_pod_changed_in_flight(self):
        self.b.create()

        def replaced(*args):
            self.pod["metadata"]["uid"] = "new"
            return 200, b"{}"

        self.wire.side_effect = replaced
        with self.assertRaisesRegex(RuntimeError, "pod replaced"):
            self.b.exchange(b"{}")

    def test_redirect_is_not_followed(self):
        self.b.create()
        self.wire.reset_mock()
        self.wire.return_value = (302, b"")
        with self.assertRaises(RuntimeError):
            self.b.exchange(b"{}")
        self.assertEqual(self.wire.call_count, 1)
        with self.assertRaises(RuntimeError):
            self.b.exchange(b"x" * 16385)
        self.assertEqual(self.wire.call_count, 1)

    def test_zero_reserve_and_image_checked_before_create(self):
        self.spec["containers"][0]["image"] = "wrong"
        with self.assertRaises(RuntimeError):
            self.b.create()
        self.assertTrue(all(call[1] == "GET" for call in self.calls))
        with self.assertRaises(ValueError):
            sig.SigBackend("../untrusted", guard=lambda: None, guest_image=IMAGE)
        with self.assertRaises(ValueError):
            sig.SigBackend(RUN, guard=lambda: None, guest_image="example.invalid/probe:latest")


class WireTests(unittest.TestCase):
    def test_read_cap_and_error_body(self):
        conn = MagicMock()
        response = conn.getresponse.return_value.__enter__.return_value
        response.status = 200
        response.read.return_value = b"x" * 4097
        with self.assertRaises(RuntimeError):
            sig._request(conn, "POST", "/v1/probe", {}, b"{}", 4096)
        response.read.assert_called_once_with(4097)
        conn.close.assert_called_once()
        response.status = 401
        self.assertEqual(sig._request(conn, "POST", "/v1/probe", {}, b"{}", 4096), (401, b""))

    def test_api_uses_mounted_credentials_and_fixed_origin(self):
        with patch.object(sig.ssl, "create_default_context") as tls, \
             patch.object(sig.http.client, "HTTPSConnection") as https, \
             patch.object(sig.Path, "read_text", return_value="token\n"), \
             patch.object(sig, "_request", return_value=(200, b"{}")) as send:
            sig._api("/path", "PATCH", [])
            https.assert_called_once_with("kubernetes.default.svc", timeout=10, context=tls.return_value)
            self.assertEqual(send.call_args.args[3]["Content-Type"], "application/json-patch+json")
            self.assertEqual(send.call_args.args[3]["Authorization"], "Bearer token")
            self.assertEqual(json.loads(send.call_args.args[4]), [])
            send.return_value = (404, b"")
            self.assertIsNone(sig._api("/path", missing_ok=True))
            with self.assertRaises(RuntimeError):
                sig._api("/path")
