"""Refusals specific to development coordinator sessions."""
from copy import deepcopy

import pytest

from sovite import policy
from sovite.db import Job
from sovite.lease_service import replay_safe
from sovite.worker import Worker
from test_coordinator_session import bundle_for, git
from test_result_access import configure, installed
from test_subscription_providers import provider_bundle
from test_workflow_admission import request


@pytest.mark.parametrize("kind", sorted(policy.COORDINATORS))
def test_capability_cannot_opt_in_to_coordinator(kind):
    bundle = provider_bundle()
    bundle["harnesses"][0]["capabilities"] = [kind]
    with pytest.raises(policy.PolicyError, match="explicit harness kind"):
        policy.validate_bundle(bundle)


@pytest.mark.parametrize("override", [
    {"idempotent": True},
    {"endpoint": "https://example.invalid/run"},
    {"cancel_endpoint": "https://example.invalid/cancel"},
])
def test_coordinator_must_be_local_and_nonreplayable(override):
    bundle = bundle_for("/mirror")
    bundle["harnesses"][0].update(override)
    with pytest.raises(policy.PolicyError, match="local and cannot be replayed"):
        policy.validate_bundle(bundle)


def test_coordinator_refuses_api_model_even_without_subscription_credentials():
    bundle = provider_bundle("opencode-go")
    harness = bundle_for("/mirror")["harnesses"][0]
    del harness["authentication"]
    bundle["harnesses"] = [harness]
    with pytest.raises(policy.PolicyError, match="matching subscription model"):
        policy.validate_bundle(bundle)


@pytest.mark.parametrize("kind", sorted(policy.COORDINATORS))
def test_persisted_idempotent_bit_cannot_authorize_replay(kind):
    assert not replay_safe({"harness": {"kind": kind, "idempotent": True}})


@pytest.fixture
def session_bundle(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    git(source, "init", "-b", "main")
    git(source, "commit", "--allow-empty", "-m", "base")
    mirror = tmp_path / "mirror.git"
    git(source, "clone", "--bare", ".", str(mirror))
    return bundle_for(mirror)


def test_lease_renewal_rechecks_coordinator_binding(installed, session_bundle):
    platform, _ = installed
    configure(platform, session_bundle)
    row = platform.submit("incident-forensics", "edit", "cloud-codex", "binding", "C0")
    worker = Worker(platform)
    assert worker.claim().id == row.id
    assert worker.renew(row.id)
    with platform.db.sessions.begin() as session:
        job = session.get(Job, row.id)
        changed = deepcopy(job.resolved)
        changed["harness"]["repository"]["allowed_areas"] = ["other"]
        job.resolved = changed
    assert not worker.renew(row.id)


@pytest.mark.parametrize("contract,clearance,expected", [
    ("class-aware", "C1", 200),
    ("reference", "C1", 404),
    ("class-aware", "C0", 404),
])
def test_record_requires_class_aware_and_clearance_before_completion(
        installed, session_bundle, contract, clearance, expected):
    platform, _ = installed
    session_bundle["destinations"][-1]["clearance"] = "C1"
    configure(platform, session_bundle, return_contract=contract, output_class="C1",
              receipt_class="C0", caller_clearance=clearance)
    row = platform.submit("incident-forensics", "edit", "cloud-codex", "record", "C0")
    response = request(platform, "GET", "/api/coordinator-sessions/" + row.receipt,
                       token=platform.settings.caller_tokens["cloud-codex"])
    assert response.status_code == expected
