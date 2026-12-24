"""Deterministic, preview-only routing over the currently installed grants.

This module never dispatches work. Every returned candidate has passed the
platform's current operator admission check for the exact active generation.
"""
from __future__ import annotations

import re
import time
import math

from . import policy
from .service import PlatformError

VERSION = "sovite.route-policy/v1"
_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,95}$")


class RoutePolicyError(ValueError):
    pass


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise RoutePolicyError(message)


def _release(value):
    """Return a sortable structured release key; never parse display strings."""
    if type(value) is not dict or set(value) - {"major", "minor", "patch", "prerelease"}:
        return None
    numbers = [value.get(k) for k in ("major", "minor", "patch")]
    if any(type(n) is not int or n < 0 for n in numbers):
        return None
    pre = value.get("prerelease", [])
    if type(pre) is not list or any(type(p) not in (str, int) or p == "" for p in pre):
        return None
    # Stable releases sort above prereleases at the same numeric version.
    return (*numbers, (1, ()) if not pre else (0, tuple((0, p) if type(p) is int else (1, p) for p in pre)))


def _validate(document):
    _need(type(document) is dict and set(document) == {"schema_version", "routes", "observations"},
          "Policy must contain schema_version, routes, and observations only")
    _need(document["schema_version"] == VERSION, "Unsupported route policy version")
    routes = document["routes"]
    observations = document["observations"]
    _need(type(routes) is list and 1 <= len(routes) <= 64, "routes must contain 1 to 64 entries")
    _need(type(observations) is list and len(observations) <= 512, "observations must be a bounded list")
    _need(len({r.get("id") for r in routes if type(r) is dict}) == len(routes), "Route ids must be unique")
    for route in routes:
        allowed = {"id", "grant_ids", "selector", "required_harness_capabilities", "model_id", "model_adapter", "model_family", "model_class", "selection", "priority_override"}
        _need(type(route) is dict and set(route) <= allowed and {"id", "selection"} <= set(route), "Invalid route entry")
        _need(type(route["id"]) is str and _ID.fullmatch(route["id"]), "Invalid route id")
        _need(type(route["selection"]) is str and route["selection"] in {"specific", "latest_qualified"}, "Invalid route selection")
        _need("grant_ids" in route or "selector" in route, "Route needs grant_ids or selector")
        if "grant_ids" in route:
            _need(type(route["grant_ids"]) is list and all(type(x) is str and _ID.fullmatch(x) for x in route["grant_ids"]), "Invalid grant_ids")
        if "selector" in route:
            selector = route["selector"]
            _need(type(selector) is dict and set(selector) <= {"model_ids", "harness_ids"}, "Selector accepts model_ids and harness_ids only")
            for key, vals in selector.items():
                _need(type(vals) is list and all(type(x) is str and _ID.fullmatch(x) for x in vals), f"Invalid selector {key}")
        caps = route.get("required_harness_capabilities", [])
        _need(type(caps) is list and all(type(x) is str and _ID.fullmatch(x) for x in caps), "Invalid required harness capabilities")
        for key in ("model_id", "model_adapter", "model_family", "model_class"):
            if key in route:
                _need(type(route[key]) is str and _ID.fullmatch(route[key]), f"Invalid {key}")
        if "priority_override" in route:
            o = route["priority_override"]
            _need(type(o) is dict and set(o) == {"priority", "starts_at", "ends_at"}, "Invalid priority override")
            _need(type(o["priority"]) is int and type(o["starts_at"]) in (int, float) and type(o["ends_at"]) in (int, float) and math.isfinite(o["starts_at"]) and math.isfinite(o["ends_at"]) and o["starts_at"] < o["ends_at"], "Invalid priority override interval")
    seen = set()
    for obs in observations:
        keys = {"grant_id", "model_id", "harness_id", "generation", "provenance", "observed_at", "expires_at", "availability", "entitlement", "billing_basis", "family", "class", "release"}
        _need(type(obs) is dict and set(obs) <= keys and {"grant_id", "model_id", "harness_id", "generation", "provenance", "observed_at", "expires_at", "availability", "entitlement", "billing_basis"} <= set(obs), "Invalid observation")
        _need(all(type(obs[k]) is str and obs[k] for k in ("grant_id", "model_id", "harness_id", "generation", "provenance")), "Invalid observation identity or provenance")
        _need(type(obs["observed_at"]) in (int, float) and type(obs["expires_at"]) in (int, float) and math.isfinite(obs["observed_at"]) and math.isfinite(obs["expires_at"]) and obs["expires_at"] > obs["observed_at"], "Invalid observation freshness")
        _need(obs["availability"] in {"available", "unavailable", "unknown"} and obs["entitlement"] in {"entitled", "not_entitled", "unknown"}, "Invalid observation state")
        _need(type(obs["billing_basis"]) is str and bool(obs["billing_basis"]), "billing_basis must be explicit")
        ident = (obs["grant_id"], obs["model_id"], obs["harness_id"])
        _need(ident not in seen, "Duplicate observation identity")
        seen.add(ident)
    return routes, observations


def preview(platform, document: dict, *, now: float | None = None) -> dict:
    routes, observations = _validate(document)
    now = time.time() if now is None else now
    with platform.db.sessions.begin() as session:
        platform.db.authority_lock(session)
        bundle, generation = platform.active(session)
        candidates, exclusions = [], []
        installed_grants = {grant["id"] for grant in bundle.get("grants", [])}
        for route_index, route in enumerate(routes):
            priority = route_index
            override = route.get("priority_override")
            if override and override["starts_at"] <= now < override["ends_at"]:
                priority = override["priority"]
            for grant_id in route.get("grant_ids", []):
                if grant_id not in installed_grants:
                    exclusions.append({"route_id": route["id"], "grant_id": grant_id,
                                       "reason": "grant_not_installed"})
            for grant in bundle.get("grants", []):
                rid = grant["id"]
                recipe = policy.resolve_recipe(bundle, rid)
                model, harness = recipe["model"], recipe["harness"]
                observation = next((o for o in observations if (o["grant_id"], o["model_id"], o["harness_id"]) == (rid, model["id"], harness["id"])), None)
                if "grant_ids" in route and rid not in route["grant_ids"]:
                    continue
                selector = route.get("selector", {})
                if "model_ids" in selector and model["id"] not in selector["model_ids"]: continue
                if "harness_ids" in selector and harness["id"] not in selector["harness_ids"]: continue
                reason = None
                if set(route.get("required_harness_capabilities", [])) - set(harness.get("capabilities", [])):
                    reason = "harness_capability_mismatch"
                if route.get("model_id") and model["id"] != route["model_id"]: reason = "model_id_mismatch"
                if route.get("model_adapter") and model["adapter"] != route["model_adapter"]: reason = "model_adapter_mismatch"
                # Family/class are admitted only from explicit structured facts,
                # never guessed from provider or display strings.
                for key, route_key in (("family", "model_family"), ("class", "model_class")):
                    if route_key in route and (not observation or observation.get(key) != route[route_key]): reason = f"{route_key}_unknown_or_mismatch"
                if any(o["grant_id"] == rid and (o["model_id"], o["harness_id"]) != (model["id"], harness["id"]) for o in observations):
                    reason = "observation_identity_mismatch"
                if observation and observation["generation"] != generation: reason = "observation_generation_mismatch"
                if observation and (observation["observed_at"] > now or observation["expires_at"] <= now): reason = "observation_stale"
                if observation and observation["availability"] == "unavailable": reason = "unavailable"
                if observation and observation["entitlement"] == "not_entitled": reason = "not_entitled"
                try:
                    authorized = platform.authorize(session, rid, "operator", generation=generation, is_operator=True)
                except PlatformError as exc:
                    reason = exc.code
                    authorized = None
                if reason:
                    exclusions.append({"route_id": route["id"], "grant_id": rid, "reason": reason})
                    continue
                if route["selection"] == "latest_qualified" and (not observation or _release(observation.get("release")) is None):
                    exclusions.append({"route_id": route["id"], "grant_id": rid, "reason": "release_order_unknown"})
                    continue
                candidates.append({"route_id": route["id"], "route_index": route_index, "priority": priority,
                    "grant_id": rid, "expected_generation": generation, "model_id": model["id"],
                    "harness_id": harness["id"], "input_class": authorized["input_class"],
                    "observation": (None if observation is None else {k: observation[k] for k in ("provenance", "observed_at", "expires_at", "availability", "entitlement", "billing_basis")}),
                    "observation_state": "unknown" if observation is None or observation["availability"] == "unknown" or observation["entitlement"] == "unknown" else "submitted"})
        # Stable tie-breaks are explicit. A latest route orders by structured
        # release tuple only; route order and active priority remain dominant.
        candidates.sort(key=lambda c: c["grant_id"])
        groups = {}
        for c in candidates:
            groups.setdefault((c["priority"], c["route_index"]), []).append(c)
        ordered = []
        for group_key in sorted(groups):
            group = groups[group_key]
            route = routes[group[0]["route_index"]]
            if route["selection"] == "latest_qualified":
                by_grant = {o["grant_id"]: o for o in observations if o["generation"] == generation}
                group.sort(key=lambda c: _release(by_grant[c["grant_id"]]["release"]), reverse=True)
            ordered.extend(group)
        candidates = ordered
        for i, c in enumerate(candidates): c["order"] = i
        return {"schema_version": VERSION, "generation": generation, "preview_only": True,
                "dispatch": "not_performed", "candidates": candidates, "exclusions": exclusions,
                "zero_candidates": not candidates}
