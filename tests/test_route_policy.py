"""Adversarial tests for operator-only, preview-only route policy evaluation."""
import time
import copy

import yaml

import pytest

from sovite.policy import resolve_recipe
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
    recipe = resolve_recipe(bundle, grant)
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
    fitness = {"state": "qualified", "provenance": "operator:held-out-corpus"}
    observations = [obs(platform, grants[0], release={"major": 1, "minor": 9, "patch": 0}, model_fitness=fitness),
                    obs(platform, grants[1], release={"major": 2, "minor": 0, "patch": 0}, model_fitness=fitness)]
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


def api_preview(platform, policy, **values):
    return request(platform, "POST", "/api/route-policy/preview", json={"policy": policy, **values})


def test_preview_resolves_operator_class_at_owner_boundary(installed):
    platform, _ = installed
    policy_doc = document(["public-direct", "inline_reviewer-grant"])
    default = api_preview(platform, policy_doc)
    assert default.status_code == 200
    assert default.json()["input_class"] == "C3"
    assert default.json()["candidates"] == []
    explicit = api_preview(platform, policy_doc, input_class="C0", expected_generation=platform.active()[1])
    assert explicit.status_code == 200
    result = explicit.json()
    public = result["candidates"][0]
    assert result["input_class"] == public["input_class"] == "C0"
    assert public["grant_id"] == "public-direct"
    assert public["provider_model"] == "synthetic-public"
    assert public["model_adapter"] == public["harness_kind"] == "demo"
    assert public["model_id"] == "public-model"
    assert public["expected_generation"] == result["generation"]
    assert public["owner_admission"] == "permitted_at_observation"
    assert public["installation_qualification"] == "not_required"
    assert result["provider_readiness"] == "not_probed"
    assert len(result["candidates"]) == 1
    assert result["exclusions"] == [{"route_id": "primary", "grant_id": "inline_reviewer-grant",
                                      "reason": "workflow_binding_required"}]
    protected = api_preview(platform, document(["public-direct"]), input_class="C3")
    assert protected.json()["exclusions"][0]["reason"] == "class_denied"
    unknown = api_preview(platform, document(["public-direct"]), input_class="C999")
    assert unknown.status_code == 422
    assert unknown.json()["detail"]["code"] == "invalid_input_class"
    assert request(platform, "GET", "/api/jobs").json()["items"] == []


def test_expected_generation_rechecked_after_configuration_change(installed):
    platform, _ = installed
    bundle, old = platform.active()
    bundle = copy.deepcopy(bundle)
    next(g for g in bundle["grants"] if g["id"] == "public-direct")["enabled"] = False
    with open(platform.settings.bundle_path, "w") as stream:
        yaml.safe_dump(bundle, stream)
    platform.reload(platform.settings.bundle_path)
    assert platform.active()[1] != old
    stale = api_preview(platform, document(["public-direct"]), input_class="C0", expected_generation=old)
    assert stale.status_code == 409
    assert stale.json()["detail"]["code"] == "revision_superseded"
    current = api_preview(platform, document(["public-direct"]), input_class="C0")
    assert current.json()["exclusions"][0]["reason"] == "grant_disabled"


def test_latest_requires_explicit_fitness_observation_separate_from_owner_gate(installed):
    platform, _ = installed
    grant = "implementer-grant"
    route = {"id": "latest", "grant_ids": [grant], "selection": "latest_qualified"}
    observation = obs(platform, grant, release={"major": 1, "minor": 2, "patch": 3})

    def evaluate():
        return preview(platform, document([grant], routes=[route], observations=[observation]))

    assert evaluate()["exclusions"][0]["reason"] == "model_fitness_unknown"
    observation["model_fitness"] = {"state": "unqualified", "provenance": "operator:held-out-corpus"}
    assert evaluate()["exclusions"][0]["reason"] == "model_fitness_unqualified"
    observation["model_fitness"]["state"] = "qualified"
    received = evaluate()["candidates"][0]["observation"]
    assert received["source"] == "operator_supplied"
    assert received["model_fitness"] == observation["model_fitness"]
    assert received["release"] == observation["release"]
    observation.pop("release")
    assert evaluate()["exclusions"][0]["reason"] == "release_order_unknown"
    observation["release"] = {"major": 1, "minor": 2, "patch": 3}
    platform.settings.require_qualification = True
    assert evaluate()["exclusions"][0]["reason"] == "qualification_required"


def test_required_billing_basis_is_fail_closed(installed):
    platform, _ = installed
    grant = "implementer-grant"
    route = {"id": "explicit", "grant_ids": [grant], "selection": "specific",
             "required_billing_basis": "subscription allowance"}
    def evaluate(observations):
        return preview(platform, document([grant], routes=[route], observations=observations))
    assert evaluate([])["exclusions"][0]["reason"] == "billing_basis_unknown"
    unknown = obs(platform, grant, billing_basis="unknown")
    assert evaluate([unknown])["exclusions"][0]["reason"] == "billing_basis_unknown"
    assert evaluate([obs(platform, grant, billing_basis="metered API")])["exclusions"][0]["reason"] == "billing_basis_mismatch"
    assert evaluate([obs(platform, grant)])["candidates"][0]["observation"]["billing_basis"] == "subscription allowance"
    assert preview(platform, document([grant], observations=[unknown]))["candidates"][0]["observation_state"] == "unknown"


def test_priority_override_interval_and_grant_ties_are_stable(installed):
    platform, _ = installed
    grant = "implementer-grant"
    routes = [{"id": "first", "grant_ids": [grant], "selection": "specific"},
              {"id": "promoted", "grant_ids": [grant], "selection": "specific",
               "priority_override": {"priority": -9, "starts_at": 10, "ends_at": 20}}]
    policy_doc = document([grant], routes=routes)
    for now, expected in ((9, ["first", "promoted"]), (10, ["promoted", "first"]),
                          (19.9, ["promoted", "first"]), (20, ["first", "promoted"])):
        result = preview(platform, policy_doc, now=now)
        assert [c["route_id"] for c in result["candidates"]] == expected
        assert [c["order"] for c in result["candidates"]] == [0, 1]


def test_trial_preview_is_conditional_and_offer_is_displayable_observation(installed):
    platform, _ = installed
    grant = "implementer-grant"
    now = 100
    offer = {"kind": "unit_cost_reduction", "reduction_percent": 50,
             "provenance": "public offer page, captured by operator",
             "billing_basis": "eligible API unit cost", "observed_at": 90, "expires_at": 110}
    route = {"id": "trial", "grant_ids": [grant], "selection": "specific",
             "trial": {"id": "model-trial-a", "starts_at": 100, "ends_at": 200, "basis_points": 10000}}
    observation = obs(platform, grant, offer=offer, observed_at=90, expires_at=110)
    result = preview(platform, document([grant], routes=[route], observations=[observation]), now=now)
    candidate = result["candidates"][0]
    assert candidate["trial_eligibility"] == "conditional_occurrence_required"
    assert candidate["observation"]["offer"] == offer
    route["trial"]["starts_at"] = 101
    assert preview(platform, document([grant], routes=[route]), now=now)["exclusions"][0]["reason"] == "trial_outside_window"


def test_offer_claim_does_not_qualify_unknown_or_unqualified_model(installed):
    platform, _ = installed
    grant = "implementer-grant"
    route = {"id": "latest", "grant_ids": [grant], "selection": "latest_qualified"}
    offer = {"kind": "unit_cost_reduction", "reduction_percent": 50,
             "provenance": "public offer page", "billing_basis": "eligible API unit cost",
             "observed_at": time.time() - 2, "expires_at": time.time() + 100}
    observation = obs(platform, grant, offer=offer)
    result = preview(platform, document([grant], routes=[route], observations=[observation]))
    assert result["exclusions"][0]["reason"] == "model_fitness_unknown"
    observation["model_fitness"] = {"state": "unqualified", "provenance": "operator review"}
    result = preview(platform, document([grant], routes=[route], observations=[observation]))
    assert result["exclusions"][0]["reason"] == "model_fitness_unqualified"


def test_offer_requires_explicit_billing_basis(installed):
    platform, _ = installed
    grant = "implementer-grant"
    offer = {"kind": "unit_cost_reduction", "reduction_percent": 50,
             "provenance": "public offer page", "billing_basis": "unknown",
             "observed_at": time.time() - 2, "expires_at": time.time() + 100}
    assert api_preview(platform, document([grant], observations=[obs(platform, grant, offer=offer)])).status_code == 422


@pytest.mark.parametrize("basis_points", [-1, 10001, True])
def test_trial_basis_points_are_strict_integer_range(installed, basis_points):
    platform, _ = installed
    route = {"id": "trial", "grant_ids": ["implementer-grant"], "selection": "specific",
             "trial": {"id": "trial-a", "starts_at": 1, "ends_at": 2, "basis_points": basis_points}}
    assert api_preview(platform, document(["implementer-grant"], routes=[route])).status_code == 422


@pytest.mark.parametrize("field,value", [
    ("id", []), ("selection", {}), ("grant_ids", ["implementer-grant"] * 2),
    ("grant_ids", [f"grant{i}" for i in range(513)]),
    ("selector", {"model_ids": ["model"] * 2}),
    ("required_harness_capabilities", ["interactive-authentication"] * 2),
    ("priority_override", {"priority": 10**400, "starts_at": 10, "ends_at": 20}),
    ("priority_override", {"priority": 0, "starts_at": 10**400, "ends_at": 20}),
    ("required_billing_basis", "unknown"),
])
def test_malformed_route_returns_422(installed, field, value):
    platform, _ = installed
    policy_doc = document(["implementer-grant"])
    policy_doc["routes"][0][field] = value
    response = api_preview(platform, policy_doc)
    assert response.status_code == 422
    assert response.json()["detail"]["code"] == "invalid_route_policy"


@pytest.mark.parametrize("field,value", [
    ("grant_id", []), ("model_id", "bad\nmodel"), ("harness_id", "h" * 97),
    ("generation", "not-a-generation"), ("availability", {}), ("entitlement", []),
    ("observed_at", 10**400), ("expires_at", -1), ("provenance", "p" * 513),
    ("billing_basis", "\ud800"), ("family", {}), ("class", ""),
    ("release", {"major": 10**400, "minor": 0, "patch": 0}),
    ("release", {"major": 1, "minor": 0, "patch": 0, "prerelease": ["x" * 65]}),
    ("model_fitness", {"state": [], "provenance": "operator:review"}),
    ("model_fitness", {"state": "qualified"}),
])
def test_malformed_observation_returns_422(installed, field, value):
    platform, _ = installed
    grant = "implementer-grant"
    observation = obs(platform, grant, **{field: value})
    if field == "billing_basis":
        # JSON-escaped unpaired surrogate is accepted by stock JSON decoding;
        # the policy cannot echo it or let response encoding fail.
        import json
        response = request(platform, "POST", "/api/route-policy/preview",
                           content=json.dumps({"policy": document([grant], observations=[observation])}))
    else:
        response = api_preview(platform, document([grant], observations=[observation]))
    assert response.status_code == 422
    assert response.json()["detail"]["code"] in {"invalid_route_policy", "invalid_request"}


def test_duplicate_observation_grant_and_json_keys_are_rejected(installed):
    platform, _ = installed
    grant = "implementer-grant"
    policy_doc = document([grant], observations=[obs(platform, grant), obs(platform, grant, model_id="different")])
    assert api_preview(platform, policy_doc).status_code == 422
    response = request(platform, "POST", "/api/route-policy/preview",
                       content='{"policy":{"schema_version":"sovite.route-policy/v1",'
                               '"routes":[],"routes":[{"id":"primary","grant_ids":["implementer-grant"],'
                               '"selection":"specific"}],"observations":[]}}')
    assert response.status_code == 422


def test_match_bound_refuses_before_any_owner_authorization(installed, monkeypatch):
    from sovite import route_policy

    platform, _ = installed
    monkeypatch.setattr(route_policy, "_MAX_MATCHES", 2)

    def forbidden(*args, **kwargs):
        pytest.fail("over-broad preview must fail before attempting owner admission")

    monkeypatch.setattr(platform, "authorize", forbidden)
    routes = [{"id": f"route{index}", "grant_ids": ["implementer-grant"], "selection": "specific"}
              for index in range(3)]
    response = api_preview(platform, document([], routes=routes))
    assert response.status_code == 422
    assert response.json()["detail"]["code"] == "invalid_route_policy"


def test_latest_prerelease_stability_and_tie_break(installed):
    platform, _ = installed
    bundle, _ = platform.active()
    bundle = copy.deepcopy(bundle)
    template = next(g for g in bundle["grants"] if g["id"] == "implementer-grant")
    grants = ["implementer-grant", "aaa-copy", "prerelease-text", "prerelease-number"]
    for grant in grants[1:]:
        bundle["grants"].append({**copy.deepcopy(template), "id": grant})
    with open(platform.settings.bundle_path, "w") as stream:
        yaml.safe_dump(bundle, stream)
    platform.reload(platform.settings.bundle_path)
    release = {"major": 1, "minor": 2, "patch": 3}
    fitness = {"state": "qualified", "provenance": "operator:model-test"}
    observations = [
        obs(platform, grants[0], release=release, model_fitness=fitness),
        obs(platform, grants[1], release=release, model_fitness=fitness),
        obs(platform, grants[2], release={**release, "prerelease": ["beta"]}, model_fitness=fitness),
        obs(platform, grants[3], release={**release, "prerelease": [2]}, model_fitness=fitness),
    ]
    route = {"id": "latest", "grant_ids": grants, "selection": "latest_qualified"}
    result = preview(platform, document(grants, routes=[route], observations=observations))
    assert [candidate["grant_id"] for candidate in result["candidates"]] == [grants[1], grants[0], grants[2], grants[3]]


def test_observation_identity_and_freshness_refusals_precede_claims(installed):
    platform, _ = installed
    grant = "implementer-grant"
    policy_doc = document([grant], observations=[obs(platform, grant, observed_at=10, expires_at=20,
                                                  availability="unavailable")])
    assert preview(platform, policy_doc, now=9)["exclusions"][0]["reason"] == "observation_stale"
    assert preview(platform, policy_doc, now=10)["exclusions"][0]["reason"] == "unavailable"
    assert preview(platform, policy_doc, now=20)["exclusions"][0]["reason"] == "observation_stale"
    policy_doc["observations"][0]["harness_id"] = "foreign"
    assert preview(platform, policy_doc, now=20)["exclusions"][0]["reason"] == "observation_identity_mismatch"


def test_installed_route_boundary_preview_matches_actual_model_destination(installed):
    platform, _ = installed
    routes = [{"id": "private", "selector": {}, "harness_kind": "demo", "model_boundary": "private", "selection": "specific"},
              {"id": "public", "selector": {}, "harness_kind": "demo", "model_boundary": "public", "selection": "specific"}]
    result = preview(platform, document([], routes=routes), input_class="C0")
    assert result["candidates"]
    assert all(c["route_id"] == c["model_boundary"] for c in result["candidates"])
    assert any(e["reason"] == "model_boundary_mismatch" for e in result["exclusions"])
    routes = [{"id": "claude", "selector": {}, "native_harness_kind": "native-claude", "selection": "specific"}]
    result = preview(platform, document([], routes=routes), input_class="C0")
    assert result["zero_candidates"]
    assert any(e["reason"] == "native_harness_kind_mismatch" for e in result["exclusions"])


@pytest.mark.parametrize("kind,capabilities", [("native-claude", []), ("agent-http", ["native-claude"])])
def test_native_selector_survives_installed_harness_instance_and_transport(kind, capabilities):
    from sovite.route_policy import installed_binding_exclusion
    route = {"native_harness_kind": "native-claude", "model_boundary": "public"}
    model = {"id": "new-release", "adapter": "claude-subscription", "destination": "claude-public"}
    harness = {"id": "new-harness-instance", "kind": kind, "capabilities": capabilities}
    destination = [{"id": "claude-public", "kind": "cloud", "boundary": "public"}]
    assert installed_binding_exclusion(route, model, harness, destination) is None
    assert installed_binding_exclusion({**route, "native_harness_kind": "native-codex"}, model, harness, destination) == "native_harness_kind_mismatch"
