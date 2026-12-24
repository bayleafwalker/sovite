"""Adversarial tests for operator-only, preview-only route policy evaluation."""
import time
import copy

import yaml

import pytest

from sovite.route_policy import VERSION, preview
from test_workflow_admission import installed as installed_fixture, request


@pytest.fixture
def installed(installed_fixture):
    platform, binding = installed_fixture
    return platform, binding


def document(grants, *, routes=None, observations=None):
    return {"schema_version": VERSION,
            "routes": routes or [{"id": "primary", "grant_ids": grants, "selection": "specific"}],
            "observations": observations or []}


def obs(platform, grant, **changes):
    bundle, generation = platform.active()
    recipe = __import__("sovite.policy", fromlist=["resolve_recipe"]).resolve_recipe(bundle, grant)
    result = {"grant_id": grant, "model_id": recipe["model"]["id"], "harness_id": recipe["harness"]["id"],
              "generation": generation, "provenance": "operator:console-note-17", "observed_at": time.time() - 2,
              "expires_at": time.time() + 100, "availability": "available", "entitlement": "entitled",
              "billing_basis": "subscription allowance"}
    result.update(changes)
    return result


def test_preview_is_operator_authenticated_and_checks_current_authority(installed):
    platform, _ = installed
    grant = "implementer-grant"
    result = preview(platform, document([grant]))
    assert result["preview_only"] and result["dispatch"] == "not_performed"
    assert result["candidates"][0]["grant_id"] == grant
    assert result["candidates"][0]["expected_generation"] == platform.active()[1]
    missing = preview(platform, document(["not-installed"]))
    assert missing["zero_candidates"]
    assert missing["exclusions"][0]["reason"] == "grant_not_installed"
    platform.inhibit(grant, "pause")
    result = preview(platform, document([grant]))
    assert result["zero_candidates"]
    assert result["exclusions"][0]["reason"] == "grant_inhibited"
    denied = request(platform, "POST", "/api/route-policy/preview", token=platform.settings.caller_tokens["workflow-consumer"],
                     json={"policy": document([grant])})
    assert denied.status_code == 403
    accepted = request(platform, "POST", "/api/route-policy/preview", token=platform.settings.operator_token,
                       json={"policy": document(["inline_reviewer-grant"])})
    assert accepted.status_code == 200
    assert accepted.json()["preview_only"] is True
    assert accepted.json()["dispatch"] == "not_performed"


def test_stale_generation_identity_and_unavailable_observations_are_excluded(installed):
    platform, _ = installed
    grant = "implementer-grant"
    stale = obs(platform, grant, generation="sha256:" + "0" * 64)
    result = preview(platform, document([grant], observations=[stale]))
    assert result["exclusions"][0]["reason"] == "observation_generation_mismatch"
    wrong = obs(platform, grant, model_id="different-model")
    assert preview(platform, document([grant], observations=[wrong]))["exclusions"][0]["reason"] == "observation_identity_mismatch"
    unavailable = obs(platform, grant, availability="unavailable")
    assert preview(platform, document([grant], observations=[unavailable]))["exclusions"][0]["reason"] == "unavailable"


def test_unknown_is_preserved_and_expired_override_is_ignored(installed):
    platform, _ = installed
    grant = "implementer-grant"
    unknown = obs(platform, grant, availability="unknown", entitlement="unknown")
    policy_doc = document([grant], observations=[unknown], routes=[{
        "id": "primary", "grant_ids": [grant], "selection": "specific",
        "priority_override": {"priority": -9, "starts_at": 10, "ends_at": 20}}])
    result = preview(platform, policy_doc, now=time.time())
    assert result["candidates"][0]["observation_state"] == "unknown"
    assert result["candidates"][0]["priority"] == 0
    unknown["observed_at"], unknown["expires_at"] = 0.5, 1
    assert preview(platform, policy_doc, now=time.time())["exclusions"][0]["reason"] == "observation_stale"


def test_latest_qualified_uses_structured_release_and_stable_ties(installed):
    platform, _ = installed
    bundle, _ = platform.active()
    bundle = copy.deepcopy(bundle)
    cloned = copy.deepcopy(next(g for g in bundle["grants"] if g["id"] == "implementer-grant"))
    cloned["id"] = "implementer-copy"
    bundle["grants"].append(cloned)
    with open(platform.settings.bundle_path, "w") as stream:
        yaml.safe_dump(bundle, stream)
    platform.reload(platform.settings.bundle_path)
    grants = ["implementer-grant", "implementer-copy"]
    observations = [obs(platform, grants[0], release={"major": 1, "minor": 9, "patch": 0}),
                    obs(platform, grants[1], release={"major": 2, "minor": 0, "patch": 0})]
    result = preview(platform, document(grants, routes=[{"id": "latest", "grant_ids": grants,
                            "selection": "latest_qualified"}], observations=observations))
    assert [c["grant_id"] for c in result["candidates"]] == ["implementer-copy", "implementer-grant"]
    repeated = preview(platform, document(grants, routes=[{"id": "latest", "grant_ids": grants,
                              "selection": "latest_qualified"}], observations=observations))
    assert [c["grant_id"] for c in repeated["candidates"]] == [c["grant_id"] for c in result["candidates"]]


def test_qualification_and_disabled_grants_remain_blocked(installed):
    platform, _ = installed
    grant = "implementer-grant"
    platform.settings.require_qualification = True
    result = preview(platform, document([grant]))
    assert result["exclusions"][0]["reason"] == "qualification_required"
    platform.settings.require_qualification = False
    bundle, _ = platform.active()
    bundle = copy.deepcopy(bundle)
    next(g for g in bundle["grants"] if g["id"] == grant)["enabled"] = False
    with open(platform.settings.bundle_path, "w") as stream:
        yaml.safe_dump(bundle, stream)
    platform.reload(platform.settings.bundle_path)
    assert preview(platform, document([grant]))["exclusions"][0]["reason"] == "grant_disabled"


def test_protected_class_cannot_be_overridden_by_route_input(installed):
    platform, _ = installed
    malicious = document(["implementer-grant"])
    malicious["routes"][0]["input_class"] = "C0"
    with pytest.raises(ValueError, match="Invalid route entry"):
        preview(platform, malicious)


def test_capability_filter_and_zero_candidates_are_explicit(installed):
    platform, _ = installed
    result = preview(platform, document(["implementer-grant"], routes=[{"id": "native", "grant_ids": ["implementer-grant"],
                     "required_harness_capabilities": ["interactive-authentication"], "selection": "specific"}]))
    assert result["zero_candidates"] and result["candidates"] == []
    assert result["exclusions"][0]["reason"] == "harness_capability_mismatch"
