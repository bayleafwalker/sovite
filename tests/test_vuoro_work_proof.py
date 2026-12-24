"""Read-only Work owner evidence cannot authorize foreign or resurrected review attempts."""
from copy import deepcopy
from dataclasses import replace
from datetime import datetime, timezone
import asyncio
import ssl
import time
from types import SimpleNamespace

import pytest
from vuoro_client import Profile

from sovite.dispatch_coordinator import OwnerOccurrenceProof
from sovite.vuoro_work_proof import (WorkProofEnrollment, VuoroWorkAuthorityReader, VuoroWorkProofResolver,
                                     exact_owner_facts, work_fence)
from test_dispatch_coordinator import _multi, _run_proof, _specific, TASK
from test_operator_recipes import installed  # noqa: F401


PRINCIPAL = "github:owner:1"


def utc(value):
    return datetime.fromtimestamp(value, tz=timezone.utc).isoformat()


def enrollment(proof):
    proof = replace(proof, run_id="run_" + "1" * 26, attempt_id="att_" + "2" * 26,
                    invocation_id="inv_" + "3" * 26, lease_id="lease_" + "4" * 26)
    fence = work_fence(principal_id=PRINCIPAL, workspace_id=proof.workspace_id, repository_id=proof.repository_id,
                       item_id=proof.work_item_id, run_id=proof.run_id, lease_id=proof.lease_id, generation=3)
    return WorkProofEnrollment("daily-review", replace(proof, fence=fence), PRINCIPAL, "client-1", "grant-1", 1, 3, "a" * 64)


def facts(value, now):
    p, binding = value.occurrence, value.owner_binding()
    run = {**{k: binding[k] for k in ("repo_id", "workspace_id", "principal_id", "client_id", "grant_id")},
           "run_id": p.run_id, "state": "active", "issued_at": utc(now-20), "superseded_by_run_id": None}
    receipt = {"schema": "sprintctl-run-invocation-receipt/v1", "repo_id": p.repository_id, "invocation_id": p.invocation_id,
               "attempt_id": p.attempt_id, "owner_record_kind": "run", "owner_record_id": p.run_id,
               "owner_record_digest": value.run_receipt_digest, "owner_binding": binding}
    lease = {"repo_id": p.repository_id, "item_id": p.work_item_id, "evaluated_at": utc(now),
             "current_lease": {"lease_id": p.lease_id, "generation": value.lease_generation, "item_id": p.work_item_id,
                 "run_id": p.run_id, "principal_id": value.remote_principal_id, "workspace_id": p.workspace_id,
                 "state": "active", "stale": False, "ended_at": None, "superseded_by": None, "expires_at": utc(now+60)}}
    return run, receipt, lease


class Reader:
    def __init__(self, value):
        self.value = value
        self.calls = 0

    def read(self, enrollment):
        self.calls += 1
        return deepcopy(self.value)


def test_exact_work_proof_binds_one_admitted_job_and_current_lease(installed):
    platform, coordinator, injected, _ = _multi(installed, _specific())
    item = enrollment(injected.occurrence)
    injected.occurrence = item.occurrence
    reader = Reader(facts(item, time.time()))
    owner = VuoroWorkProofResolver(platform, reader, (item,))
    coordinator.owner_proof = owner
    p = item.occurrence
    request = SimpleNamespace(recipe_id=item.recipe_id, caller=p.principal_id, workspace_id=p.workspace_id,
        repository_id=p.repository_id, occurrence_id=p.occurrence_id, generation=p.generation,
        task_digest=p.task_digest, input_class=p.input_class)
    assert owner.resolve_review_occurrence(request) == p
    request.recipe_id = "other"
    assert owner.resolve_review_occurrence(request) is None
    assert owner.resolve_occurrence(replace(p, invocation_id="inv_" + "5" * 26)) is None
    job = coordinator.admit(p, TASK)
    proof = _run_proof(coordinator, injected, job)
    assert owner.resolve(proof) == proof
    duplicate = replace(item, occurrence=replace(p, occurrence_id="duplicate-logical-occurrence"))
    with pytest.raises(ValueError):
        VuoroWorkProofResolver(platform, reader, (item, duplicate))
    assert owner.resolve(replace(proof, job_fence="f" * 32)) is None
    assert owner.resolve(replace(proof, job_id="f" * 32)) is None
    reader.value[2]["current_lease"]["stale"] = True
    assert owner.resolve(proof) is None
    assert owner.resolve_occurrence(p) is None
    assert len(coordinator.budget.calls) == 1 and coordinator.worker.calls == 0


@pytest.mark.parametrize("part,key,value", [
    (0,"state","superseded"), (0,"workspace_id","other"), (0,"client_id","other"),
    (1,"owner_record_digest","b"*64), (1,"attempt_id","att_"+"6"*26),
    (2,"item_id",True), (2,"evaluated_at",utc(100)),
])
def test_foreign_or_stale_owner_facts_refused(part,key,value):
    now = time.time()
    p = OwnerOccurrenceProof("occ", "run-1", "attempt-1", "invocation-1", 1, "lease-1", "fence-1",
        "sha256:"+"a"*64, "caller", "work", "repo", "b"*64, "C3", False, True, True)
    item = enrollment(p)
    verified = facts(item, now)
    exact_owner_facts(item, *verified, now)
    verified[part][key] = value
    with pytest.raises(ValueError):
        exact_owner_facts(item, *verified, now)


@pytest.mark.parametrize("field,value", [("lease_id","lease_"+"0"*26),("generation",True),("stale",True),
                                         ("state","released"),("expires_at",utc(100)),("principal_id","foreign")])
def test_current_lease_must_be_exact_and_live(field,value):
    p = OwnerOccurrenceProof("occ", "run-1", "attempt-1", "invocation-1", 1, "lease-1", "fence-1",
        "sha256:"+"a"*64, "caller", "work", "repo", "b"*64, "C3", False, True, True)
    item = enrollment(p)
    now = time.time()
    verified = facts(item, now)
    verified[2]["current_lease"][field] = value
    with pytest.raises(ValueError):
        exact_owner_facts(item, *verified, now)


def test_reader_invokes_only_exact_catalog_read_operations(monkeypatch):
    from vuoro_client import AsyncVuoroClient
    p = OwnerOccurrenceProof("occ", "run-1", "attempt-1", "invocation-1", 1, "lease-1", "fence-1",
        "sha256:"+"a"*64, "caller", "work", "repo", "b"*64, "C3", False, True, True)
    item = enrollment(p)
    result = facts(item,time.time())
    calls=[]
    class FixtureClient:
        def __init__(self, profile, resolver, transport):
            assert resolver(profile.credential_ref) == "synthetic-work-read-only-token"
            self._http = SimpleNamespace(follow_redirects=True,event_hooks={"response":[]})
        async def __aenter__(self):return self
        async def __aexit__(self,*args):pass
        async def handshake(self):
            assert self._http.follow_redirects is False and len(self._http.event_hooks["response"]) == 1
        async def invoke(self, op, args, **kwargs):
            assert kwargs == {"repo_id":"repo"}
            calls.append((op,args));return {"work.run.invocation-receipt-get-v1":result[1],"work.lease.read-v1":result[2],"work.run.resolve-v2":result[0]}[op]
    monkeypatch.setattr("vuoro_client.AsyncVuoroClient", FixtureClient)
    read = VuoroWorkAuthorityReader(profile=Profile("work-reader", "https://work.example", "read-ref", "prod"),
        credential_resolver=lambda _: "synthetic-work-read-only-token", tls_context=ssl.create_default_context(), expected_environment="prod")
    assert read.read(item) == result
    assert calls == [("work.run.invocation-receipt-get-v1", {"run_id":item.occurrence.run_id,"invocation_id":item.occurrence.invocation_id,"attempt_id":item.occurrence.attempt_id}),
        ("work.lease.read-v1",{"item_id":1}), ("work.run.resolve-v2",{"run_id":item.occurrence.run_id})]
    async def nested():
        with pytest.raises(ValueError):read.read(item)
    asyncio.run(nested())


@pytest.mark.parametrize("mode", ["valid", "nonce", "scope", "body", "expired", "redirect", "receipt", "wrong-ca"])
def test_scoped_work_proof_actual_tls_nonce_and_owner_facts(tmp_path, mode, monkeypatch):
    import hashlib
    import json
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sovite.vuoro_budget_dispatch import CloudCommitmentBudgetContext, _canonical
    from sovite.vuoro_work_proof import ScopedWorkAuthorityReader
    from test_vuoro_budget_dispatch import SCOPE, owner_proof, token
    from test_operator_peer_identity import certificate

    scope = SCOPE
    proof = owner_proof(scope)
    fence = work_fence(principal_id=scope.principal_id, workspace_id=scope.workspace_id, repository_id=scope.repo_id,
        item_id=int(scope.work_item_id), run_id=scope.run_id, lease_id=scope.lease_id, generation=scope.lease_generation)
    item = WorkProofEnrollment("daily-review", replace(proof, fence=fence), scope.principal_id,
        scope.client_id, scope.grant_id, 0, scope.lease_generation, "a"*64)
    cert,key = certificate(tmp_path,"work-proof")
    other,_ = certificate(tmp_path,"work-proof-wrong")
    signing = Ed25519PrivateKey.generate()
    calls=[]
    monkeypatch.setenv("HTTPS_PROXY","http://127.0.0.1:1")
    monkeypatch.setenv("ALL_PROXY","http://127.0.0.1:1")
    monkeypatch.setenv("NO_PROXY","")

    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def do_POST(self):
            raw=self.rfile.read(int(self.headers["Content-Length"]))
            req=json.loads(raw); calls.append(req)
            assert self.path=="/private/mcp/budget-dispatch/v1/work-proof"
            assert raw==_canonical(req) and req["scope"]==scope.document()
            assert req["request_id"]==self.headers["X-Request-ID"]
            assert self.headers["Authorization"].startswith("Bearer ")
            if mode=="redirect":
                self.send_response(307);self.send_header("Location","https://foreign.invalid");self.end_headers();return
            now=time.time();run,receipt,lease=facts(item,now)
            response={"schema_version":"budget-dispatch-work-proof/v1","scope_digest":scope.digest(),
                "request_id":req["request_id"],"body_sha256":hashlib.sha256(raw).hexdigest(),"nonce":req["nonce"],
                "checked_at":now,"expires_at":now+4,"run":run,"receipt":receipt,"lease":lease}
            if mode=="nonce":response["nonce"]="0"*64
            if mode=="scope":response["scope_digest"]="0"*64
            if mode=="body":response["body_sha256"]="0"*64
            if mode=="expired":response["expires_at"]=now-1
            if mode=="receipt":response["receipt"]["owner_record_digest"]="b"*64
            encoded=_canonical(response);self.send_response(200)
            self.send_header("Content-Type","application/json");self.send_header("Content-Length",str(len(encoded)))
            self.end_headers();self.wfile.write(encoded)
    server=ThreadingHTTPServer(("127.0.0.1",0),Handler)
    tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);tls.minimum_version=ssl.TLSVersion.TLSv1_3;tls.load_cert_chain(cert,key)
    server.socket=tls.wrap_socket(server.socket,server_side=True)
    thread=threading.Thread(target=server.serve_forever,kwargs={"poll_interval":.02},daemon=True);thread.start()
    resource=f"https://127.0.0.1:{server.server_port}/private/mcp"
    context=CloudCommitmentBudgetContext(scope,"local-caller","installed-grant",fence,"provider-1","messages-api",
        resource,"fixture-env","https://auth.example.invalid",signing.public_key(),"as-fixture","scoped-oauth-ref",
        lambda _: token(signing,resource), (other if mode=="wrong-ca" else cert).read_text(), "fixture-catalog")
    reader=ScopedWorkAuthorityReader(lambda _:context)
    try:
        if mode=="valid":
            exact_owner_facts(item,*reader.read(item),time.time());assert len(calls)==1
        elif mode=="wrong-ca":
            import httpx
            with pytest.raises(httpx.HTTPError):reader.read(item)
            assert not calls
        elif mode=="receipt":
            with pytest.raises(ValueError):exact_owner_facts(item,*reader.read(item),time.time())
            assert len(calls)==1
        else:
            with pytest.raises(ValueError):reader.read(item)
            assert len(calls)==1
    finally:
        server.shutdown();server.server_close();thread.join(timeout=3)
