"""Deterministic, preview-only routing over the currently installed grants.

Every candidate has passed current operator admission for the selected input
class and generation. Operator-supplied route observations add ranking and
filtering information; they do not establish owner or provider qualification.
"""
from __future__ import annotations

import hashlib
import json
import re
import time

from .flow import FlowError, destination_boundary, resolve_input_class
from .policy import COORDINATORS, NATIVE_HARNESSES, native_harness_kind
from .service import PlatformError

VERSION = "sovite.route-policy/v1"
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,95}")
_GENERATION = re.compile(r"sha256:[a-f0-9]{64}")
_PRERELEASE = re.compile(r"[A-Za-z0-9-]{1,64}")
_MAX_TIMESTAMP = 253402300799  # Last second of year 9999.
_MAX_RELEASE_COMPONENT = 2**31 - 1
_MAX_MATCHES = 4096


class RoutePolicyError(ValueError):
    pass


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise RoutePolicyError(message)


def _identifier(value) -> bool:
    return type(value) is str and bool(_ID.fullmatch(value))


def _identifiers(values) -> bool:
    return (type(values) is list and len(values) <= 512
            and all(_identifier(value) for value in values)
            and len(set(values)) == len(values))


def _text(value) -> bool:
    # Printable, trimmed UTF-8 metadata. Reject controls and unpaired surrogates
    # before they could be echoed by the JSON response encoder.
    return (type(value) is str and 0 < len(value) <= 512
            and value == value.strip() and value.isprintable())


def known_billing_basis(value) -> bool:
    """The same exact, bounded basis is used by preview and owner evidence."""
    return _text(value) and value.casefold() != "unknown"


def _choice(value, choices) -> bool:
    return type(value) is str and value in choices


def _generation(value) -> bool:
    return type(value) is str and bool(_GENERATION.fullmatch(value))


def _timestamp(value) -> bool:
    # Comparison to a bounded range also rejects NaN and infinity without
    # converting arbitrary-size JSON integers to floats.
    return type(value) in (int, float) and 0 <= value <= _MAX_TIMESTAMP


def _release_number(value) -> bool:
    return type(value) is int and 0 <= value <= _MAX_RELEASE_COMPONENT


def _release(value):
    """Return a sortable structured release key; never parse display strings."""
    if type(value) is not dict or set(value) - {"major", "minor", "patch", "prerelease"}:
        return None
    numbers = [value.get(key) for key in ("major", "minor", "patch")]
    if not all(_release_number(number) for number in numbers):
        return None
    pre = value.get("prerelease", [])
    if type(pre) is not list or len(pre) > 16:
        return None
    if not all(_release_number(part) or (type(part) is str and _PRERELEASE.fullmatch(part))
               for part in pre):
        return None
    # Numeric prerelease identifiers sort before text. Stable releases sort
    # above prereleases at the same numeric version.
    prerelease = tuple((0, part) if type(part) is int else (1, part) for part in pre)
    return (*numbers, (0, prerelease) if pre else (1, ()))


def _validate_routes(routes):
    _need(type(routes) is list and 1 <= len(routes) <= 64, "routes must contain 1 to 64 entries")
    allowed = {"id", "grant_ids", "selector", "required_harness_capabilities", "model_id",
               "model_adapter", "model_family", "model_class", "required_billing_basis",
               "harness_kind", "native_harness_kind", "model_boundary", "selection", "priority_override", "trial"}
    seen = set()
    for route in routes:
        _need(type(route) is dict and set(route) <= allowed and {"id", "selection"} <= set(route),
              "Invalid route entry")
        _need(_identifier(route["id"]), "Invalid route id")
        _need(route["id"] not in seen, "Route ids must be unique")
        seen.add(route["id"])
        _need(_choice(route["selection"], {"specific", "latest_qualified"}), "Invalid route selection")
        _need("grant_ids" in route or "selector" in route, "Route needs grant_ids or selector")
        if "grant_ids" in route:
            _need(_identifiers(route["grant_ids"]), "Invalid grant_ids")
        if "selector" in route:
            selector = route["selector"]
            _need(type(selector) is dict and set(selector) <= {"model_ids", "harness_ids"},
                  "Selector accepts model_ids and harness_ids only")
            for key, values in selector.items():
                _need(_identifiers(values), f"Invalid selector {key}")
        _need(_identifiers(route.get("required_harness_capabilities", [])),
              "Invalid required harness capabilities")
        for key in ("model_id", "model_adapter", "model_family", "model_class"):
            if key in route:
                _need(_identifier(route[key]), f"Invalid {key}")
        for key, choices in (
                ("harness_kind", {"demo", "tool-agent", "agent-http", *NATIVE_HARNESSES, *COORDINATORS}),
                ("native_harness_kind", NATIVE_HARNESSES),
                ("model_boundary", {"private", "public"})):
            if key in route:
                _need(_choice(route[key], choices), f"Invalid {key}")
        if "required_billing_basis" in route:
            basis = route["required_billing_basis"]
            _need(known_billing_basis(basis), "Invalid required billing basis")
        if "priority_override" in route:
            override = route["priority_override"]
            _need(type(override) is dict and set(override) == {"priority", "starts_at", "ends_at"},
                  "Invalid priority override")
            _need(type(override["priority"]) is int and -1_000_000 <= override["priority"] <= 1_000_000,
                  "Invalid priority override value")
            _need(_timestamp(override["starts_at"]) and _timestamp(override["ends_at"])
                  and override["starts_at"] < override["ends_at"], "Invalid priority override interval")
        if "trial" in route:
            trial = route["trial"]
            _need(type(trial) is dict and set(trial) == {"id", "starts_at", "ends_at", "basis_points"},
                  "Invalid route trial")
            _need(_identifier(trial["id"]), "Invalid route trial id")
            _need(_timestamp(trial["starts_at"]) and _timestamp(trial["ends_at"])
                  and trial["starts_at"] < trial["ends_at"], "Invalid route trial interval")
            _need(type(trial["basis_points"]) is int and 0 <= trial["basis_points"] <= 10000,
                  "Invalid route trial basis points")


def _validate_observations(observations):
    _need(type(observations) is list and len(observations) <= 512, "observations must be a bounded list")
    required = {"grant_id", "model_id", "harness_id", "generation", "provenance", "observed_at",
                "expires_at", "availability", "entitlement", "billing_basis"}
    allowed = required | {"family", "class", "release", "model_fitness", "offer"}
    by_grant = {}
    for observation in observations:
        _need(type(observation) is dict and required <= set(observation) <= allowed, "Invalid observation")
        _need(all(_identifier(observation[key]) for key in ("grant_id", "model_id", "harness_id"))
              and _generation(observation["generation"]) and _text(observation["provenance"]),
              "Invalid observation identity, generation or provenance")
        _need(_timestamp(observation["observed_at"]) and _timestamp(observation["expires_at"])
              and observation["observed_at"] < observation["expires_at"], "Invalid observation freshness")
        _need(_choice(observation["availability"], {"available", "unavailable", "unknown"})
              and _choice(observation["entitlement"], {"entitled", "not_entitled", "unknown"}),
              "Invalid observation state")
        _need(_text(observation["billing_basis"]), "Invalid billing basis")
        for key in ("family", "class"):
            if key in observation:
                _need(_identifier(observation[key]), f"Invalid observation {key}")
        if "release" in observation:
            _need(_release(observation["release"]) is not None, "Invalid structured release")
        if "model_fitness" in observation:
            fitness = observation["model_fitness"]
            _need(type(fitness) is dict and set(fitness) == {"state", "provenance"}
                  and _choice(fitness["state"], {"qualified", "unqualified", "unknown"})
                  and _text(fitness["provenance"]), "Invalid model fitness observation")
        if "offer" in observation:
            offer = observation["offer"]
            offer_fields = {"kind", "reduction_percent", "provenance", "billing_basis", "observed_at", "expires_at"}
            _need(type(offer) is dict and set(offer) == offer_fields
                  and offer["kind"] == "unit_cost_reduction"
                  and type(offer["reduction_percent"]) is int and 1 <= offer["reduction_percent"] <= 100
                  and _text(offer["provenance"]) and known_billing_basis(offer["billing_basis"])
                  and _timestamp(offer["observed_at"]) and _timestamp(offer["expires_at"])
                  and offer["observed_at"] < offer["expires_at"], "Invalid offer observation")
        grant_id = observation["grant_id"]
        _need(grant_id not in by_grant, "Duplicate observation grant identity")
        by_grant[grant_id] = observation
    return by_grant


def validate_preferences(document):
    """The versioned preference document excludes live/claimed observations."""
    _need(type(document) is dict and set(document) == {"schema_version", "routes"},
          "Policy preferences must contain schema_version and routes only")
    _need(document["schema_version"] == VERSION, "Unsupported route policy version")
    _validate_routes(document["routes"])


def _validate(document):
    _need(type(document) is dict and set(document) == {"schema_version", "routes", "observations"},
          "Policy must contain schema_version, routes, and observations only")
    validate_preferences({"schema_version": document["schema_version"], "routes": document["routes"]})
    return document["routes"], _validate_observations(document["observations"])


def _matches_selection(route, grant_id, model, harness):
    selector = route.get("selector", {})
    return (grant_id in route.get("grant_ids", [grant_id])
            and model["id"] in selector.get("model_ids", [model["id"]])
            and harness["id"] in selector.get("harness_ids", [harness["id"]]))


def installed_binding_exclusion(route, model, harness, destinations):
    """Apply the same installed binding restrictions in preview and admission."""
    if (harness["kind"] in COORDINATORS and not route.get("grant_ids")
            and not route.get("selector", {}).get("harness_ids") and "harness_kind" not in route):
        return "coordinator_requires_explicit_selection"
    if set(route.get("required_harness_capabilities", [])) - set(harness.get("capabilities", [])):
        return "harness_capability_mismatch"
    if route.get("model_id", model["id"]) != model["id"]:
        return "model_id_mismatch"
    if route.get("model_adapter", model["adapter"]) != model["adapter"]:
        return "model_adapter_mismatch"
    if route.get("harness_kind", harness["kind"]) != harness["kind"]:
        return "harness_kind_mismatch"
    if "native_harness_kind" in route and route["native_harness_kind"] != native_harness_kind(harness):
        return "native_harness_kind_mismatch"
    if "model_boundary" in route:
        matched = [item for item in destinations if item["id"] == model["destination"]]
        if len(matched) != 1 or destination_boundary(matched[0]) != route["model_boundary"]:
            return "model_boundary_mismatch"
    return None


def _route_exclusion(route, model, harness, destinations, observation, generation, now):
    reason = installed_binding_exclusion(route, model, harness, destinations)
    if reason is not None:
        return reason
    if observation is not None:
        if (observation["model_id"], observation["harness_id"]) != (model["id"], harness["id"]):
            return "observation_identity_mismatch"
        if observation["generation"] != generation:
            return "observation_generation_mismatch"
        if not observation["observed_at"] <= now < observation["expires_at"]:
            return "observation_stale"
        if observation["availability"] == "unavailable":
            return "unavailable"
        if observation["entitlement"] == "not_entitled":
            return "not_entitled"
    facts = observation or {}
    for key, route_key in (("family", "model_family"), ("class", "model_class")):
        if route_key in route and facts.get(key) != route[route_key]:
            return f"{route_key}_unknown_or_mismatch"
    if "required_billing_basis" in route:
        basis = facts.get("billing_basis", "unknown")
        if basis.casefold() == "unknown":
            return "billing_basis_unknown"
        if basis != route["required_billing_basis"]:
            return "billing_basis_mismatch"
    if route["selection"] == "latest_qualified":
        fitness = facts.get("model_fitness", {}).get("state", "unknown")
        if fitness != "qualified":
            return f"model_fitness_{fitness}"
        if "release" not in facts:
            return "release_order_unknown"
    return None


def _observation_projection(observation):
    if observation is None:
        return None, "unknown"
    keys = ("provenance", "observed_at", "expires_at", "availability", "entitlement",
            "billing_basis", "family", "class", "release", "model_fitness", "offer")
    projection = {key: observation[key] for key in keys if key in observation}
    projection["source"] = "operator_supplied"
    projection.setdefault("model_fitness", {"state": "unknown"})
    unknown = (observation["availability"] == "unknown" or observation["entitlement"] == "unknown"
               or observation["billing_basis"].casefold() == "unknown")
    return projection, "unknown" if unknown else "submitted"


def trial_cohort(proof, trial_id: str) -> int:
    """Stable 0..9999 cohort from authenticated logical occurrence identity only."""
    scope = {key: getattr(proof, key) for key in
             ("principal_id", "workspace_id", "repository_id", "work_item_id", "occurrence_id")}
    encoded = json.dumps({"trial_id": trial_id, "scope": scope}, sort_keys=True,
                         separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return int.from_bytes(hashlib.sha256(encoded).digest()[:8], "big") % 10000


def trial_exclusion(route, now, proof=None):
    trial = route.get("trial")
    if trial is None:
        return None
    if not trial["starts_at"] <= now < trial["ends_at"]:
        return "trial_outside_window"
    if trial["basis_points"] == 0:
        return "trial_zero_cohort"
    if proof is None:
        return "trial_occurrence_required"
    return None if trial_cohort(proof, trial["id"]) < trial["basis_points"] else "trial_cohort_excluded"


def preview(platform, document: dict, *, input_class: str | None = None,
            expected_generation: str | None = None, now: float | None = None) -> dict:
    routes, observations = _validate(document)
    _need(expected_generation is None or _generation(expected_generation), "Invalid expected generation")
    _need(now is None or _timestamp(now), "Invalid preview time")
    with platform.db.sessions.begin() as session:
        platform.db.authority_lock(session)
        evaluated_at = time.time() if now is None else now
        bundle, generation = platform.active(session)
        if expected_generation is not None and expected_generation != generation:
            raise PlatformError("revision_superseded", "The configuration revision is no longer active", 409)
        try:
            selected_class = resolve_input_class(bundle, input_class)
        except FlowError as exc:
            raise PlatformError("invalid_input_class", "The input class is unavailable", 422) from exc

        qualification_required = (platform.settings.require_qualification
                                  or bool(platform.settings.hosting_envelope_path)
                                  or bundle.get("mode") == "enforced")
        installation_qualification = "required_and_satisfied" if qualification_required else "not_required"
        agents = {agent["id"]: agent for agent in bundle["agents"]}
        models = {model["id"]: model for model in bundle["models"]}
        harnesses = {harness["id"]: harness for harness in bundle["harnesses"]}
        destinations = {item["id"]: item for item in bundle["destinations"]}
        bindings = {}
        for grant in sorted(bundle["grants"], key=lambda grant: grant["id"]):
            agent = agents[grant["agent"]]
            bindings[grant["id"]] = (models[agent["model"]], harnesses[agent["harness"]])

        # Bound the amount of work and returned metadata before calling the
        # owner admission check. A broad selector may match many installed grants.
        selections = []
        matches = 0
        for route in routes:
            missing = [grant_id for grant_id in route.get("grant_ids", []) if grant_id not in bindings]
            selected = [grant_id for grant_id, (model, harness) in bindings.items()
                        if _matches_selection(route, grant_id, model, harness)]
            matches += len(missing) + len(selected)
            _need(matches <= _MAX_MATCHES, "Preview exceeds the matched binding limit")
            selections.append((missing, selected))

        groups, exclusions = [], []
        authorization_denials = {}
        for route_index, (route, (missing, selected)) in enumerate(zip(routes, selections)):
            priority = route_index
            override = route.get("priority_override")
            if override and override["starts_at"] <= evaluated_at < override["ends_at"]:
                priority = override["priority"]
            for grant_id in missing:
                exclusions.append({"route_id": route["id"], "grant_id": grant_id,
                                   "reason": "grant_not_installed"})
            group = []
            for grant_id in selected:
                model, harness = bindings[grant_id]
                observation = observations.get(grant_id)
                # Cache each grant's authoritative decision within this locked
                # snapshot, even when several alternative routes name it.
                if grant_id not in authorization_denials:
                    try:
                        platform.authorize(session, grant_id, "operator", selected_class,
                                           generation=generation, is_operator=True)
                    except PlatformError as exc:
                        authorization_denials[grant_id] = exc.code
                    else:
                        authorization_denials[grant_id] = None
                trial_reason = trial_exclusion(route, evaluated_at)
                if trial_reason == "trial_occurrence_required":
                    # A preview has no authenticated occurrence. Present an
                    # otherwise eligible trial as conditional, never admitted.
                    trial_reason = None
                reason = authorization_denials[grant_id] or trial_reason or _route_exclusion(
                    route, model, harness, bundle["destinations"], observation, generation, evaluated_at)
                if reason:
                    exclusions.append({"route_id": route["id"], "grant_id": grant_id, "reason": reason})
                    continue
                projection, observation_state = _observation_projection(observation)
                group.append({
                    "route_id": route["id"], "route_index": route_index, "priority": priority,
                    "grant_id": grant_id, "expected_generation": generation,
                    "model_id": model["id"], "provider_model": model["model"], "model_adapter": model["adapter"],
                    "harness_id": harness["id"], "harness_kind": harness["kind"],
                    "native_harness_kind": native_harness_kind(harness), "input_class": selected_class,
                    "model_boundary": destination_boundary(destinations[model["destination"]]),
                    **({"trial_eligibility": "conditional_occurrence_required"} if "trial" in route else {}),
                    "owner_admission": "permitted_at_observation",
                    "installation_qualification": installation_qualification,
                    "observation": projection, "observation_state": observation_state,
                })
            # Selected grants are ordered by grant identity. A stable version
            # sort retains that tie-break for latest_qualified alternatives.
            if route["selection"] == "latest_qualified":
                group.sort(key=lambda candidate: _release(observations[candidate["grant_id"]]["release"]),
                           reverse=True)
            groups.append((priority, route_index, group))

        candidates = [candidate for _, _, group in sorted(groups) for candidate in group]
        for index, candidate in enumerate(candidates):
            candidate["order"] = index
        return {"schema_version": VERSION, "generation": generation, "input_class": selected_class,
                "evaluated_at": evaluated_at, "preview_only": True, "dispatch": "not_performed",
                "provider_readiness": "not_probed",
                "candidates": candidates, "exclusions": exclusions, "zero_candidates": not candidates}
