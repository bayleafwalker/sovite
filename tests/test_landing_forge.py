"""Contract checks use synthetic object stores and no transport credentials."""
import json

import pytest

from sovite import landing_forge as ports


REFUSALS = """
repository-unregistered landing-not-granted project-suspended landing-not-configured
context-no-longer-active branch-not-an-attempt-branch branch-is-target-or-default
branch-exists branch-protected landing-owned-by-another not-published head-sha-mismatch
base-not-recent rebase-needed path-excluded submodule-not-allowed candidate-not-linear
candidate-too-large commit-too-large name-too-long path-too-long tree-too-deep
too-many-entries too-many-changed-paths empty-directory names-collide ci-skip-marker
pull-request-not-opened-here pull-request-changed review-missing candidate-empty
commit-not-acceptable tree-not-acceptable objects-not-acceptable objects-incomplete
pull-request-missing pull-request-closed pull-request-target-mismatch
pull-request-merged-elsewhere pull-request-not-open pull-request-draft
pull-request-not-mergeable checks-missing checks-not-successful forge-merge-refused
forge-refused provider-not-configured future-refusal
""".split()

BINDING = dict(repository="github:org/sample", branch="session/test-1", head="1" * 40)


@pytest.mark.parametrize("reason", REFUSALS)
def test_refusals(monkeypatch, reason):
    def post(body):
        return 200, dict(json.loads(body), outcome="refused", reason_code=reason, message="private")
    monkeypatch.setattr(ports, "post", post)
    assert ports.Broker().execute("status", BINDING, None, None) == dict(outcome="refused", reason_code=reason)


@pytest.mark.parametrize("code,reason", [(400, "request-invalid"), (401, "unauthenticated"),
                                         (409, "provider-not-configured")])
def test_transport_refusals(monkeypatch, code, reason):
    monkeypatch.setattr(ports, "post", lambda _: (code, {}))
    assert ports.Broker().execute("status", BINDING, None, None) == dict(outcome="refused", reason_code=reason)


@pytest.mark.parametrize("field", ["operation", "branch", "head", "repository"])
def test_foreign_answer(monkeypatch, field):
    def post(body):
        return 200, dict(json.loads(body), outcome="succeeded", **{field: "different"})
    monkeypatch.setattr(ports, "post", post)
    assert ports.Broker().execute("merge", BINDING, None, None)["outcome"] == "unknown"
