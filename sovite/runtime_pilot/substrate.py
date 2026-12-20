"""One private, credential-free probe actor on standalone Agent Substrate 1.1.

Use the Control RPCs directly. The actor CLI in this release omits the UID and
version preconditions needed for safe suspend, resume and deletion. The driver
has mTLS credentials. Neither the actor nor its snapshots receive them.
"""
import hashlib
import http.client
import json
from pathlib import Path
import re
import ssl
import subprocess
import time


# agent-substrate/substrate@16a64bfcacc70d0c151d3a4be810fe87632f34a5
# api/ateapi/v1/ateapi.proto imports only well-known Google protobuf types.
_PROTO = Path("/opt/ate/ateapi.proto")
_SHA256 = "ec93def984a1b0e48bd7106a2a585b65587e3a12ddfab86f845806b3761f1d68"
_CA = "/var/run/ate/ca.crt"
_CERT = "/var/run/ate/credential-bundle.pem"
_SPACE = "sovite-pilot"
_TEMPLATE = {"atespace": _SPACE, "name": "sovite-probe-v1"}
_SELECTOR = {"matchLabels": {"sovite.dev/pool": "sovite-pilot"}}
_MEMORY = "SNAPSHOT_FIDELITY_MEMORY"
_RUNNING = "ACTOR_STATE_RUNNING"
_SUSPENDED = "ACTOR_STATE_SUSPENDED"


def _require(ok, reason="unexpected Substrate identity"):
    if not ok:
        raise RuntimeError(reason)


def _rpc(method, body, *, missing_ok=False):
    """Fixed local descriptor and addresses, TLS, no reflection or implicit port-forward."""
    _require(hashlib.sha256(_PROTO.read_bytes()).hexdigest() == _SHA256, "wrong ateapi schema")
    seconds = 90 if method in {"ResumeActor", "SuspendActor", "DeleteActor"} else 15
    command = [
        "/usr/local/bin/grpcurl", "-connect-timeout", "5", "-max-time", str(seconds),
        "-max-msg-sz", "262144", "-cacert", _CA, "-cert", _CERT, "-key", _CERT,
        "-import-path", str(_PROTO.parent), "-proto", _PROTO.name,
        "-d", "@", "api.ate-system.svc:443", "substrate.ateapi.v1.Control/" + method,
    ]
    try:
        # The input is a closed message, never probe bytes or a caller's flags.
        result = subprocess.run(command, input=json.dumps(body).encode(), timeout=seconds + 5,
                                env={}, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired):
        raise RuntimeError(f"unconfirmed {method} transport") from None
    if missing_ok and result.returncode == 64 + 5:  # grpcurl 1.9.4 offset + gRPC NOT_FOUND
        return None
    _require(result.returncode == 0, f"{method} failed ({result.returncode})")
    try:
        response = json.loads(result.stdout)
    except (ValueError, RecursionError):
        raise RuntimeError(f"invalid {method} response") from None
    _require(isinstance(response, dict), f"invalid {method} response")
    return response


def _request(identity, payload=None):
    """mTLS to the CONNECT listener. Never forward the routing header to the guest."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cafile=_CA)
    context.load_cert_chain(_CERT)
    context.set_alpn_protocols(["http/1.1"])
    conn = http.client.HTTPSConnection("atenet-router.ate-system.svc", 8444,
                                       timeout=10, context=context)
    try:
        # HTTPConnection.set_tunnel sends CONNECT *before* TLS. Here the proxy
        # itself authenticates the driver, and the inner request is plain HTTP.
        conn.connect()
        conn.auto_open = False
        conn.send(("CONNECT actor-upstream:8080 HTTP/1.1\r\n"
                   "Host: actor-upstream:8080\r\n"
                   f"ate-target-actor: {identity}\r\n\r\n").encode("ascii"))
        with http.client.HTTPResponse(conn.sock, method="CONNECT") as tunnel:
            tunnel.begin()
            _require(tunnel.status == 200, "Substrate router refused tunnel")
        headers = {"Host": "actor-upstream:8080", "Connection": "close"}
        if payload is None:
            conn.request("GET", "/healthz", headers=headers)
        else:
            headers["Content-Type"] = "application/json"
            conn.request("POST", "/v1/probe", payload, headers)
        with conn.getresponse() as response:
            _require(response.status == 200, "Substrate guest request failed")
            data = response.read(4097)
            _require(len(data) <= 4096 and (payload is None or data), "invalid probe response")
            return data
    except (OSError, http.client.HTTPException):
        raise RuntimeError("Substrate transport failure") from None
    finally:
        conn.close()


def _metadata(resource, ref):
    meta = resource["metadata"]
    _require(ref.items() <= meta.items() and re.fullmatch(
        r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", meta["uid"]))
    _require(re.fullmatch(r"[1-9][0-9]*", str(meta["version"])))
    return meta


class SubstrateBackend:
    """Single-use actor owner. A name alone never permits adoption or cleanup."""

    def __init__(self, run_id: str, *, guest_image: str, guard):
        self._guard = guard
        if not re.fullmatch(r"[a-f0-9]{32}", run_id):
            raise ValueError("invalid pilot run")
        if not re.fullmatch(r"[a-z0-9][a-z0-9_./:-]*@sha256:[a-f0-9]{64}", guest_image):
            raise ValueError("digest-pinned guest image required")
        self._image = guest_image
        self._ref = {"atespace": _SPACE, "name": "sp-" + run_id}
        self._state = "new"
        self._uid = self._template_uid = None
        self._generation = 0

    @property
    def owner_uid(self):
        return self._uid

    @property
    def identity(self) -> str:
        return _SPACE + "/" + self._ref["name"]

    def _check_template(self):
        template = _rpc("GetActorTemplate", {"actorTemplate": _TEMPLATE})
        meta = _metadata(template, _TEMPLATE)
        _require(not meta.get("deleteTime") and self._template_uid in (None, meta["uid"]))
        expected = {
            "containers": [{
                "name": "probe", "image": self._image,
                "securityContext": {"runAsUser": 65532, "runAsGroup": 65532,
                                    "capabilities": {"drop": ["ALL"]}},
                "wakeupProbe": {"httpGet": {"path": "/healthz", "port": 8080},
                                "timeoutSeconds": 30},
            }],
            "workerSelector": _SELECTOR,
            "resources": {"limits": {"cpuMillicores": "500", "memoryBytes": "536870912"}},
            "snapshotConfig": {"preferredFidelity": _MEMORY, "goldenSnapshotConfig": {
                "mode": "GOLDEN_SNAPSHOT_MODE_DISABLED"}},
        }
        spec = {k: v for k, v in template.items() if k not in ("metadata", "status")}
        _require(spec == expected, "unapproved actor template")
        self._template_uid = meta["uid"]

    def _actor(self, *, cleanup=False):
        actor = _rpc("GetActor", {"actor": self._ref}, missing_ok=cleanup)
        if actor is None and cleanup:
            return None
        meta = _metadata(actor, self._ref)
        _require(meta["uid"] == self._uid)
        if not cleanup:
            _require(not meta.get("deleteTime") and actor["actorTemplate"] == _TEMPLATE
                     and actor.get("workerSelector") == _SELECTOR and not actor.get("sourceTag"))
        return actor

    def _guarded(self, method, actor, **options):
        meta = actor["metadata"]
        if method != "DeleteActor":
            self._guard()
        return _rpc(method, {"actor": self._ref, "options": {
            "uid": self._uid, "version": meta["version"], **options}})

    def _running(self):
        actor = self._actor()
        status = actor["status"]
        _require(status["state"] == _RUNNING, "actor not running")
        worker = status["workerAssignment"]
        _require(worker["workerPool"] == "sovite-pilot" and
                 worker["workerNamespace"] == "sovite-pilot-pool" and
                 worker["sandboxRuntime"]["sandboxClass"] == "gvisor", "wrong worker")
        return actor

    def _deny_egress(self):
        _require(_rpc("GetActorEgressPolicy", {"actor": self._ref, "name": "default"},
                      missing_ok=True) is None, "unexpected egress policy")

    def create(self) -> None:
        _require(self._state == "new", "actor owner already used")
        self._check_template()
        self._guard()
        self._state = "creating"
        actor = _rpc("CreateActor", {"actor": {"metadata": self._ref, "actorTemplate": _TEMPLATE,
                                               "workerSelector": _SELECTOR}})
        # Record ownership only from a successful create. Never guess after a timeout.
        self._uid = _metadata(actor, self._ref)["uid"]
        _require(actor["status"]["state"] == _SUSPENDED, "actor activated before admission")
        self._state = "suspended"
        self.resume()

    def resume(self) -> None:
        _require(self._state in ("running", "suspended"), "actor cannot resume")
        expected_suspended = self._state == "suspended"
        self._state = "resuming"
        self._check_template()
        self._deny_egress()
        deadline = time.monotonic() + 90
        actor = self._actor()
        while actor["status"]["state"] in ("ACTOR_STATE_SUSPENDING", "ACTOR_STATE_RESUMING"):
            _require(time.monotonic() < deadline, "actor transition timed out")
            time.sleep(0.5)
            actor = self._actor()
        if actor["status"]["state"] == _SUSPENDED:
            self._guarded("ResumeActor", actor)
        else:
            # A worker-loss trial can observe a surviving activation. Never silently
            # revert a crashed actor or create a substitute.
            _require(not expected_suspended and actor["status"]["state"] == _RUNNING,
                     "unexpected actor recovery state")
        self._running()
        self._guard()
        _request(self.identity)
        self._state = "running"

    def suspend(self) -> None:
        _require(self._state == "running", "actor cannot suspend")
        self._state = "suspending"
        self._guarded("SuspendActor", self._running(), mode="DURABILITY_MODE_SYNCHRONOUS")
        status = self._actor()["status"]
        _require(status["state"] == _SUSPENDED and not status.get("workerAssignment"))
        generation = status["lastAssignedGeneration"]
        latest = [s for s in status["snapshots"] if s["generation"] == generation]
        _require(generation > self._generation and len(latest) == 1
                 and latest[0]["actorTemplateUid"] == self._template_uid
                 and latest[0]["fidelity"] == _MEMORY
                 and latest[0]["durableSnapshot"]["state"] == "SNAPSHOT_STORAGE_STATE_COMPLETED",
                 "unconfirmed memory checkpoint")
        self._generation = generation
        self._state = "suspended"

    def exchange(self, payload: bytes) -> bytes:
        _require(isinstance(payload, bytes) and 0 < len(payload) <= 16384, "invalid probe size")
        _require(self._state == "running", "actor not ready")
        self._deny_egress()
        before = self._running()
        self._guard()
        response = _request(self.identity, payload)
        _require(self._running()["metadata"]["version"] == before["metadata"]["version"],
                 "actor changed during probe")
        return response

    def close(self) -> None:
        if self._state in ("new", "closed"):
            self._state = "closed"
            return
        _require(self._uid, "unconfirmed creation, inspect actor manually")
        self._state = "closing"
        actor = self._actor(cleanup=True)
        if actor is not None:
            self._guarded("DeleteActor", actor)
            deadline = time.monotonic() + 60
            while self._actor(cleanup=True) is not None:
                _require(time.monotonic() < deadline, "unconfirmed actor deletion")
                time.sleep(0.5)
        self._state = "closed"
