"""Closed list of the routes that can reach a model provider for a Job.

While the shared program ledger has no gate row, or every gate is ``disabled``,
nothing here changes how a Job runs. In any other gate mode the ledger governs
provider spending, and each route is handled by its entry in ``ROUTES``:

* ``mediated``: every provider request first needs a call prepared by the
  canonical owner. The production owner always refuses.
* ``inhibited``: the route has no per-request control here, so it may not start
  or keep its lease.
* ``outside scope``: the route contacts no provider.

This module sees only Jobs owned by this database. A process that already holds
a provider credential has to be stopped by the deployment.
"""
from dataclasses import dataclass
from decimal import ROUND_CEILING, Decimal

from sqlalchemy import select

from .db import Base
from .policy import COORDINATORS
from .program_ledger import prepare as _prepare_unavailable

MEDIATED, INHIBITED, OUTSIDE_SCOPE = "mediated", "inhibited", "outside scope"
ROUTES = {
    "repository-native-direct": MEDIATED,
    "repository-native-gateway": MEDIATED,
    # Has no production wiring and no slot. Its reservation is refused.
    "patch-draft": INHIBITED,
    "tool-agent-direct": INHIBITED,
    "tool-agent-gateway": INHIBITED,
    "external-agent": INHIBITED,
    "native-subprocess": INHIBITED,
    "unclassified": INHIBITED,
    "synthetic": OUTSIDE_SCOPE,
}


def route_for(resolved) -> str:
    """Name the provider route of a resolved Job; anything unfamiliar is unclassified."""
    def part(value, name):
        found = value.get(name) if type(value) is dict else None
        return found if type(found) is dict else {}
    model = part(resolved, "model")
    gateway = part(model, "connection").get("kind") == "model-gateway"
    kind = part(resolved, "harness").get("kind")
    if type(resolved) is dict and resolved.get("repository_run") is not None:
        return "repository-native-gateway" if gateway else "repository-native-direct"
    if kind == "demo" and model.get("adapter") == "demo":
        return "synthetic"
    if kind == "tool-agent":
        return "tool-agent-gateway" if gateway else "tool-agent-direct"
    if kind == "agent-http":
        return "external-agent"
    if kind in ("native-codex", "native-claude", "native-opencode", *COORDINATORS):
        return "native-subprocess"
    return "unclassified"


def governed(session) -> bool:
    """Return whether any gate has left ``disabled``; an unknown mode counts."""
    gate = Base.metadata.tables["program_gate_state"]
    return session.execute(select(gate.c.scope_id).where(gate.c.mode != "disabled").limit(1)).first() is not None


def route_allowed(session, resolved, *, starting=False) -> bool:
    """Decide whether a Job's route may start or keep running.

    A mediated run may finish after the gate changes, because each further
    provider request is refused on its own. A new one is not started, since the
    production owner cannot prepare its first request.
    """
    handling = ROUTES[route_for(resolved)]
    if handling == OUTSIDE_SCOPE or not governed(session):
        return True
    return handling == MEDIATED and not starting


def request_allowed(session, resolved) -> bool:
    """Decide whether an owner boundary may admit a new provider request.

    The current boundaries carry no authority for a prepared ledger call. Refuse
    new provider requests while the ledger governs spending. Mediated Jobs may
    still finish their existing work through the separate route-level check.
    """
    return ROUTES[route_for(resolved)] == OUTSIDE_SCOPE or not governed(session)


def committed(projection, unit: str) -> int:
    """Micro-units one ledger call takes from its run: the actual once settled."""
    reserved, actual = (int(getattr(projection, f"{state}_{unit}_micro") or 0) for state in ("reserved", "actual"))
    return actual if projection.reservation_state == "settled" else max(reserved, actual)


def run_limit_exceeded(run, projections, allowance_limit_micro=None) -> str | None:
    """Name the run limit that legacy and ledger effects break together, or None.

    Ledger amounts stay in their projections and are never copied to
    ``usage_usd``, which holds legacy cost only. Each cost therefore counts
    once, however often a receipt is replayed or the gate changes.
    """
    def micro(value):
        return micro_units(Decimal(str(value)))
    maximum, concurrency = run.get("max_cost_usd"), run.get("concurrency")
    if type(maximum) not in (int, float) or type(concurrency) is not int:
        return "stored"
    legacy = run.get("budget_reservations", [])
    usd = sum(committed(item, "usd") for item in projections) + micro(run.get("usage_usd", 0)) + sum(
        micro(row["reserved_usd"]) for row in legacy if row["state"] != "settled")
    if Decimal(usd) > Decimal(str(maximum)) * 1_000_000:
        return "cost"
    if sum(item.slot_state != "released" for item in projections) + len(run.get("active_slots", [])) > concurrency:
        return "concurrency"
    if allowance_limit_micro is not None:
        quotas = [(row["state"], row["quota"]) for row in legacy if "quota" in row]
        allowance = sum(committed(item, "allowance") for item in projections) + sum(
            micro(quota["actual"] if state == "settled" else quota["reserved"]) for state, quota in quotas)
        if allowance > allowance_limit_micro:
            return "allowance"
    return None


def micro_units(value: Decimal) -> int:
    """Round up, so a stored amount is never below the exact amount."""
    return int((value * 1_000_000).to_integral_value(rounding=ROUND_CEILING))


@dataclass(frozen=True, slots=True)
class ProviderCall:
    """The exact limits and request that one canonical call covers."""
    call_id: str
    job_id: str
    attempt_id: str
    model_id: str
    request_digest: str
    maximum_input_tokens: int
    maximum_output_tokens: int
    usd_micro: int
    allowance_micro: int
    run_allowance_limit_micro: int | None


class UnavailableOwner:
    """The only production owner. It is fixed in code and has no setting."""

    def prepare(self, call: ProviderCall) -> None:
        """Commit a new call, or raise. An existing call must also raise."""
        _prepare_unavailable()

    def settle(self, call: ProviderCall, *, usd_micro: int, allowance_micro: int, observation: dict) -> bool:
        """Record the known outcome; return whether the call is fully settled."""
        _prepare_unavailable()
