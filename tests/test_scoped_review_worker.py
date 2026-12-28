"""Exercise the full private typed review queue, actual owner lease and worker."""
import asyncio
from dataclasses import replace
from threading import get_ident
import time

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import select

from sovite.adapters import AdapterRunner, RuntimeFailure, require_authorization
from sovite.api import create_app
from sovite.db import Job, WorkerExecutionLease
from sovite.dispatch_coordinator import DispatchUncertain
from sovite.scoped_review_worker import ScopedReviewWorker
from sovite.vuoro_work_proof import VuoroWorkProofResolver
from sovite.worker import Worker
from test_review_dispatch import fixture, PATH, headers, CALLER
from test_operator_recipes import installed  # noqa: F401
from test_vuoro_work_proof import enrollment as work_enrollment, facts, Reader


class SyncReader(Reader):
    def __init__(self, value):
        super().__init__(value)
        self.threads = set()

    def read(self, enrollment):
        self.threads.add(get_ident())
        with pytest.raises(RuntimeError):
            asyncio.get_running_loop()
        return super().read(enrollment)


class CheckingRunner(AdapterRunner):
    def __init__(self, reader, phase):
        super().__init__()
        self.reader, self.phase = reader, phase
        self.effects = 0

    async def run(self, recipe, task, job_id, **kwargs):
        if self.phase == "before-provider":
            self.reader.value[2]["current_lease"]["stale"] = True
        require_authorization(self.authorization_check)
        self.effects += 1
        if self.phase == "after-provider":
            self.reader.value[2]["current_lease"]["stale"] = True
            return {"result": "must not be released"}
        if self.phase == "retryable-error":
            raise RuntimeFailure("upstream_unavailable", True)
        return await super().run(recipe, task, job_id, **kwargs)


@pytest.mark.parametrize("phase,expected,effects", [("success", "completed", 1),
    ("before-provider", "blocked", 0), ("after-provider", "blocked", 1),
    ("retryable-error", "blocked", 1)])
def test_scoped_worker_keeps_work_and_budget_authority_through_result(installed, phase, expected, effects):
    platform, recipe, body, _, _, issuer, budget, coordinator, owner = fixture(installed)
    item = replace(work_enrollment(issuer.occurrence), recipe_id=recipe["id"])
    reader = SyncReader(facts(item, time.time()))
    resolver = VuoroWorkProofResolver(platform, reader, (item,))
    budget.owner = coordinator.owner_proof = resolver
    runner = CheckingRunner(reader, phase)
    scoped = ScopedReviewWorker(runner_factory=lambda: runner)
    coordinator.worker = scoped
    with TestClient(create_app(platform.settings, platform, review_dispatch_owner=owner)) as client:
        response = client.post(PATH, headers=headers(CALLER), json=body)
        assert response.status_code == 201, response.text
        with platform.db.sessions() as session:
            job = session.scalar(select(Job))
        assert Worker(platform).claim() is None
        with pytest.raises(ValueError):
            asyncio.run(Worker(platform).execute(job))
        with pytest.raises(DispatchUncertain):
            scoped.dispatch(job=job, evidence=None, proof=None, authorization_check=lambda: True)
        assert scoped.run_occurrence(owner, item.occurrence) == {"job_id": job.id, "status": expected}
        assert scoped.run_occurrence(owner, item.occurrence) is None
        assert runner.effects == effects
        assert len(budget.calls) == len(budget.mark_calls) == 1
        assert len(reader.threads) >= 2
        with platform.db.sessions() as session:
            current = session.get(Job, job.id)
            lease = session.get(WorkerExecutionLease, job.id)
            assert current.status == expected and current.attempts == 1
            assert lease.phase == "finished" and lease.lease_until == 0 and current.lease_owner is None
            if expected == "completed":
                assert current.artifact_key and current.artifact_sha256
            else:
                assert current.error_code == "execution_uncertain" and current.artifact_key is None
        assert platform.db.verify_audit()["valid"]
        assert client.post(PATH, headers=headers(CALLER), json=body).json()["receipt"] == response.json()["receipt"]


def test_scoped_recovery_retires_lost_started_attempt_without_ordinary_replay(installed):
    platform, recipe, body, _, _, issuer, budget, coordinator, owner = fixture(installed)
    item = replace(work_enrollment(issuer.occurrence), recipe_id=recipe["id"])
    reader = SyncReader(facts(item, time.time()))
    resolver = VuoroWorkProofResolver(platform, reader, (item,))
    budget.owner = coordinator.owner_proof = resolver
    runner = CheckingRunner(reader, "success")
    scoped = ScopedReviewWorker(runner_factory=lambda: runner)
    coordinator.worker = scoped
    with TestClient(create_app(platform.settings, platform, review_dispatch_owner=owner)) as client:
        assert client.post(PATH, headers=headers(CALLER), json=body).status_code == 201
        with platform.db.sessions() as session:
            job = session.scalar(select(Job))
        claimed = Worker(platform, dispatch_occurrence_key=job.resolved["dispatch_occurrence"]["key"]).claim()
        assert claimed.id == job.id
        with platform.db.sessions.begin() as session:
            current = session.get(Job, job.id)
            lease = session.get(WorkerExecutionLease, job.id)
            current.lease_until = lease.lease_until = time.time() - 1
            current.cancel_requested = True
        reader.value[2]["current_lease"]["stale"] = True
        assert Worker(platform).recover_expired()["retired"] == 0
        assert Worker(platform).claim() is None
        assert scoped.recover_expired(owner) == 1
        assert scoped.recover_expired(owner) == 0
        with platform.db.sessions() as session:
            current = session.get(Job, job.id)
            lease = session.get(WorkerExecutionLease, job.id)
            assert (current.status, current.error_code, current.attempts) == ("blocked", "execution_uncertain", 1)
            assert lease.phase == "finished" and lease.lease_until == 0 and current.lease_owner is None
        assert scoped.run_occurrence(owner, item.occurrence) is None
        assert len(budget.calls) == 1 and not budget.mark_calls and runner.effects == 0
        assert platform.db.verify_audit()["valid"]


def test_trusted_review_worker_refuses_native_and_tool_execution():
    from sovite.model_peer import PROTOCOL
    recipe = {"mode":"enforced", "harness":{"kind":"tool-agent"},
        "model":{"adapter":"openai-compatible", "wire_api":"chat", "identity_protocol":PROTOCOL,"destination":"peer"},
        "agent":{"tools":[],"max_steps":1}, "tools":[], "destinations":[{"id":"peer","boundary":"private"}]}
    assert ScopedReviewWorker.accepts_recipe(recipe)
    for changed in ({"harness":{"kind":"native-codex"}}, {"tools":[{"kind":"http-json"}]},
                    {"model":{**recipe["model"],"identity_protocol":"self-reported"}},
                    {"destinations":[{"id":"peer","boundary":"external"}]},
                    {"agent":{"tools":[],"max_steps":2}}):
        assert not ScopedReviewWorker.accepts_recipe({**recipe,**changed})
