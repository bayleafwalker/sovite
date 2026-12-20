"""In-cluster SIG Agent Sandbox v1.0.15 pilot with no CLI or kubeconfig.

A zero-reserve SandboxWarmPool forces cold claims. Suspended means the pod
terminated. Resume creates a fresh pod with the same Sandbox UID, without a PVC.
The runner alone receives a projected Kubernetes service-account token.
"""
from datetime import datetime, timedelta, timezone
import http.client
import json
from pathlib import Path
import re
import ssl
import time


_NS = "sovite-pilot-sig"
_PROFILE = "sovite-probe"
_SECRETS = Path("/var/run/secrets/kubernetes.io/serviceaccount")
_EXT = "extensions.agents.x-k8s.io/v1beta1"
_SIG = "agents.x-k8s.io/v1beta1"
_EXT_ROOT = f"/apis/{_EXT}/namespaces/{_NS}"
_CLAIMS = _EXT_ROOT + "/sandboxclaims"
_BOXES = f"/apis/{_SIG}/namespaces/{_NS}/sandboxes"
_CORE = f"/api/v1/namespaces/{_NS}"
_LABEL = "sovite.dev/pilot-run"


def _require(ok, reason="unexpected Kubernetes identity"):
    if not ok:
        raise RuntimeError(reason)


def _request(conn, method, path, headers, body, limit):
    # No redirect following, proxy environment, error bodies or mutation retries.
    try:
        conn.request(method, path, body=body, headers=headers)
        with conn.getresponse() as response:
            if response.status not in (200, 201, 202):
                return response.status, b""
            data = response.read(limit + 1)
            _require(len(data) <= limit, "response too large")
            return response.status, data
    except (OSError, http.client.HTTPException):
        raise RuntimeError("SIG transport failure") from None
    finally:
        conn.close()


def _api(path, method="GET", body=None, *, missing_ok=False):
    # Reopen the token for each call so rotations survive overnight trials.
    context = ssl.create_default_context(cafile=str(_SECRETS / "ca.crt"))
    conn = http.client.HTTPSConnection("kubernetes.default.svc", timeout=10, context=context)
    headers = {
        "Authorization": "Bearer " + (_SECRETS / "token").read_text().strip(),
        "Content-Type": "application/json-patch+json" if method == "PATCH" else "application/json",
    }
    encoded = None if body is None else json.dumps(body).encode()
    status, data = _request(conn, method, path, headers, encoded, 1024 * 1024)
    if status == 404 and missing_ok:
        return None
    _require(data, f"Kubernetes {method} returned {status}")
    resource = json.loads(data)
    _require(isinstance(resource, dict), "invalid API response")
    return resource


def _owner(obj, kind, name, uid):
    controllers = [ref for ref in obj["metadata"].get("ownerReferences", []) if ref.get("controller")]
    _require(len(controllers) == 1 and controllers[0]["kind"] == kind
             and controllers[0]["apiVersion"] == (_EXT if kind == "SandboxClaim" else _SIG)
             and controllers[0]["name"] == name and controllers[0]["uid"] == uid)


def _condition(obj, kind):
    return any(c["type"] == kind and c["status"] == "True"
               and c.get("observedGeneration") == obj["metadata"]["generation"]
               for c in obj.get("status", {}).get("conditions", []))


def _wait(check):
    deadline = time.monotonic() + 180
    while not check():
        _require(time.monotonic() < deadline, "SIG reconciliation timed out")
        time.sleep(0.5)


class SigBackend:
    """One local owner per claim. A fresh process cannot adopt by name."""

    def __init__(self, run_id: str, *, guest_image: str, guard):
        self._guard = guard
        if not re.fullmatch(r"[a-f0-9]{32}", run_id):
            raise ValueError("invalid pilot run")
        if not re.fullmatch(r"[a-z0-9][a-z0-9_./:-]{0,253}@sha256:[a-f0-9]{64}", guest_image):
            raise ValueError("digest-pinned guest image required")
        self._image = guest_image
        self._run = run_id
        self._name = "sovite-" + run_id
        self._claim = _CLAIMS + "/" + self._name
        self._box = _BOXES + "/" + self._name
        self._pod = _CORE + "/pods/" + self._name
        self._service = _CORE + "/services/" + self._name
        self._host = f"{self._name}.{_NS}.svc.cluster.local"
        self._state = "new"
        self._uid = self._box_uid = self._pod_uid = None

    @property
    def owner_uid(self):
        return self._uid

    @property
    def identity(self) -> str:
        return f"{_NS}/{self._name}"

    def _guest(self, spec):
        containers = spec["containers"]
        _require(len(containers) == 1 and not spec.get("initContainers")
                 and not spec.get("ephemeralContainers")
                 and spec.get("serviceAccountName") == _PROFILE
                 and spec.get("automountServiceAccountToken") is False
                 and spec.get("runtimeClassName") == "sovite-pilot-gvisor"
                 and not any(spec.get(x) for x in ("hostNetwork", "hostPID", "hostIPC"))
                 and all("emptyDir" in v for v in spec.get("volumes", [])),
                 "unexpected sandbox profile")
        probe = containers[0]
        _require(probe["name"] == "probe" and probe["image"] == self._image
                 and not any(probe.get(key) for key in ("env", "envFrom", "command", "args"))
                 and probe.get("securityContext", {}).get("runAsUser") == 65532
                 and any(port["containerPort"] == 8080 for port in probe["ports"]),
                 "unexpected probe container")

    def create(self) -> None:
        _require(self._state == "new", "SIG instance already used")
        pool = _api(f"{_EXT_ROOT}/sandboxwarmpools/{_PROFILE}")["spec"]
        _require(pool["replicas"] == 0 and pool["sandboxTemplateRef"]["name"] == _PROFILE)
        template = _api(f"{_EXT_ROOT}/sandboxtemplates/{_PROFILE}")["spec"]
        _require(template["service"] is True and template["networkPolicyManagement"] == "Unmanaged"
                 and not template.get("volumeClaimTemplates"), "unexpected SIG template")
        self._guest(template["podTemplate"]["spec"])
        expires = datetime.now(timezone.utc) + timedelta(hours=24)
        self._guard()
        self._state = "creating"
        claim = _api(_CLAIMS, "POST", {
            "apiVersion": _EXT, "kind": "SandboxClaim",
            "metadata": {"namespace": _NS, "name": self._name, "labels": {_LABEL: self._run}},
            "spec": {"warmPoolRef": {"name": _PROFILE}, "lifecycle": {
                "shutdownTime": expires.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "shutdownPolicy": "DeleteForeground"}},
        })
        _require(claim.get("kind") == "SandboxClaim" and claim.get("apiVersion") == _EXT)
        self._uid = self._check_claim(claim)
        _wait(self._ready)
        self._state = "running"

    def _check_claim(self, claim):
        meta = claim["metadata"]
        _require(meta["namespace"] == _NS and meta["name"] == self._name
                 and meta["labels"][_LABEL] == self._run and meta["uid"]
                 and claim["spec"]["warmPoolRef"]["name"] == _PROFILE
                 and (self._uid is None or self._uid == meta["uid"]))
        return meta["uid"]

    def _bound(self):
        claim = _api(self._claim)
        self._check_claim(claim)
        _require(not claim["metadata"].get("deletionTimestamp"))
        binding = claim.get("status", {}).get("sandbox", {})
        if not binding.get("name"):
            _require(self._box_uid is None, "lost SIG binding")
            return claim, None
        _require(binding["name"] == self._name)
        box = _api(self._box)
        _owner(box, "SandboxClaim", self._name, self._uid)
        meta = box["metadata"]
        _require(not meta.get("deletionTimestamp") and meta["uid"]
                 and (self._box_uid is None or self._box_uid == meta["uid"]))
        self._box_uid = meta["uid"]
        return claim, box

    def _ready(self):
        self._guard()
        claim, box = self._bound()
        if not box or not _condition(claim, "Ready") or not _condition(box, "Ready"):
            return False
        _require(box["spec"].get("operatingMode", "Running") == "Running"
                 and claim["status"]["sandbox"]["serviceFQDN"] == self._host
                 and box["status"]["serviceFQDN"] == self._host)
        service = _api(self._service, missing_ok=True)
        pod = _api(self._pod, missing_ok=True)
        # During the explicit loss exercise Ready can briefly describe
        # the previous pod. Wait for the controller and a different UID.
        if self._state == "recovering" and (
            not service or not pod or pod["metadata"].get("deletionTimestamp")
            or pod["metadata"]["uid"] == self._pod_uid
        ):
            return False
        _require(service and pod, "SIG resources missing")
        for obj in (service, pod):
            _owner(obj, "Sandbox", self._name, self._box_uid)
            _require(not obj["metadata"].get("deletionTimestamp"))
        selector = {"agents.x-k8s.io/sandbox-uid": self._box_uid}
        _require(service["spec"]["clusterIP"] == "None" and service["spec"]["selector"] == selector)
        meta = pod["metadata"]
        _require(selector.items() <= meta["labels"].items()
                 and meta["labels"]["agents.x-k8s.io/claim-uid"] == self._uid)
        self._guest(pod["spec"])
        if self._state == "running":
            _require(meta["uid"] == self._pod_uid, "SIG pod replaced")
            return True
        if self._state == "resuming":
            _require(meta["uid"] != self._pod_uid, "SIG pod was not replaced")
        # A newly created headless Service can briefly have a negative DNS entry.
        self._guard()
        try:
            status, _ = _request(http.client.HTTPConnection(self._host, 8080, timeout=3),
                                 "GET", "/healthz", {}, None, 4096)
        except RuntimeError:
            return False
        if status != 200:
            return False
        self._pod_uid = meta["uid"]
        return True

    def _set_mode(self, mode):
        _, box = self._bound()
        self._guard()
        _api(self._box, "PATCH", [
            {"op": "test", "path": "/metadata/uid", "value": self._box_uid},
            {"op": "test", "path": "/metadata/resourceVersion", "value": box["metadata"]["resourceVersion"]},
            {"op": "add", "path": "/spec/operatingMode", "value": mode},
        ])

    def suspend(self) -> None:
        _require(self._state == "running" and self._ready(), "SIG not running")
        self._state = "suspending"
        self._set_mode("Suspended")

        def stopped():
            _, box = self._bound()
            return (box["spec"].get("operatingMode") == "Suspended"
                    and _condition(box, "Suspended") and _api(self._pod, missing_ok=True) is None)
        _wait(stopped)
        self._state = "suspended"

    def resume(self) -> None:
        if self._state == "running":
            # External worker disruption. Never delete or recreate a pod here.
            self._state = "recovering"
        else:
            _require(self._state == "suspended", "SIG not suspended")
            self._state = "resuming"
            self._set_mode("Running")
        _wait(self._ready)
        self._state = "running"

    def exchange(self, payload: bytes) -> bytes:
        _require(isinstance(payload, bytes) and 0 < len(payload) <= 16384, "invalid probe size")
        _require(self._state == "running" and self._ready(), "SIG not ready")
        self._guard()
        status, response = _request(http.client.HTTPConnection(self._host, 8080, timeout=10),
                                    "POST", "/v1/probe", {"Content-Type": "application/json"},
                                    payload, 4096)
        _require(status == 200 and response, "SIG probe failed")
        _require(self._ready(), "SIG binding changed during probe")
        return response

    def close(self) -> None:
        if self._state in ("new", "closed"):
            self._state = "closed"
            return
        _require(self._uid, "unconfirmed SIG creation, inspect claim expiration")
        self._state = "closing"
        claim = _api(self._claim, missing_ok=True)
        if claim:
            self._check_claim(claim)
            if not claim["metadata"].get("deletionTimestamp"):
                _api(self._claim, "DELETE", {
                    "apiVersion": "v1", "kind": "DeleteOptions", "propagationPolicy": "Foreground",
                    "preconditions": {"uid": self._uid},
                }, missing_ok=True)
        _wait(lambda: all(_api(path, missing_ok=True) is None
                          for path in (self._claim, self._box, self._service, self._pod)))
        self._state = "closed"
