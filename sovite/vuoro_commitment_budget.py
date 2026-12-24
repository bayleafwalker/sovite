"""Opt-in transport adapter for the shared Vuoro CommitmentBudget owner.

This module deliberately does not construct an adapter at startup. An installed
owner must provide a proof-scoped context resolver and the exact TLS trust.
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass
import re
import ssl
from urllib.parse import urlsplit

import httpx

from .dispatch_coordinator import DispatchRefused, DispatchUncertain, OwnerOccurrenceProof, OwnerRunProof


_TOKEN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_DECIMAL_ID = re.compile(r"^[1-9][0-9]*$")
_ORIGIN = re.compile(r"^https://[A-Za-z0-9.-]+(?::[0-9]{1,5})?$")


@dataclass(frozen=True)
class CommitmentBudgetContext:
    """Owner-installed, exact scope and credential context for one proof."""
    budget_id: str
    profile: object
    credential_resolver: object
    tls_context: ssl.SSLContext
    origin: str
    environment: str
    principal_id: str
    workspace_id: str
    repository_id: str
    work_item_id: int
    run_id: str
    attempt_id: str
    lease_id: str
    fence: str
    provider: str
    route: str


class CommitmentBudgetContextResolver:
    """Installed resolver verifies live owner authority before returning context.

    Implementations must reject stale or superseded proofs and must resolve the
    route from owner enrollment, never from policy or caller supplied data.
    """
    def resolve(self, proof: OwnerOccurrenceProof | OwnerRunProof) -> CommitmentBudgetContext | None:  # pragma: no cover - interface
        raise NotImplementedError


def _need(condition: bool) -> None:
    if not condition:
        raise DispatchUncertain("Vuoro commitment budget context or receipt is not exact")


def _proof_matches(context: CommitmentBudgetContext, proof: OwnerOccurrenceProof | OwnerRunProof) -> bool:
    return (context.principal_id == proof.principal_id
            and context.workspace_id == proof.workspace_id
            and context.repository_id == proof.repository_id
            and context.work_item_id == proof.work_item_id
            and context.run_id == proof.run_id
            and context.attempt_id == proof.attempt_id
            and context.lease_id == proof.lease_id
            and context.fence == proof.fence
            and proof.authenticated is True and proof.lease_active is True)


def _validate_context(context, proof):
    _need(isinstance(context, CommitmentBudgetContext) and _proof_matches(context, proof))
    _need(type(context.budget_id) is str and bool(_TOKEN.fullmatch(context.budget_id)))
    _need(type(context.work_item_id) is int and 0 < context.work_item_id < 2**63)
    _need(all(type(value) is str and bool(_TOKEN.fullmatch(value)) for value in
              (context.principal_id, context.workspace_id, context.repository_id,
               context.run_id, context.attempt_id, context.lease_id, context.fence,
               context.provider, context.route, context.environment)))
    _need(_ORIGIN.fullmatch(context.origin) is not None)
    url = urlsplit(context.origin)
    profile = context.profile
    _need(type(profile.endpoint) is str and profile.endpoint.rstrip("/") == context.origin
          and urlsplit(profile.endpoint).scheme == "https"
          and urlsplit(profile.endpoint).path in ("", "/")
          and not urlsplit(profile.endpoint).query and not urlsplit(profile.endpoint).fragment
          and profile.expected_environment == context.environment
          and bool(profile.credential_ref)
          and isinstance(context.tls_context, ssl.SSLContext)
          and callable(context.credential_resolver))
    return context


class VuoroCommitmentBudget:
    """Exact-proof adapter; reconciliation reads only the original operation key."""
    def __init__(self, context_resolver: CommitmentBudgetContextResolver):
        if context_resolver is None:
            raise ValueError("an installed owner context resolver is required")
        self.context_resolver = context_resolver

    def _context(self, proof):
        context = self.context_resolver.resolve(proof)
        return _validate_context(context, proof)

    @staticmethod
    def _sync(awaitable):
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(awaitable)
        # DispatchCoordinator is synchronous. Refuse an unsafe nested loop rather
        # than moving credential-bearing work to an implicit background thread.
        close = getattr(awaitable, "close", None)
        if close:
            close()
        raise DispatchUncertain("Vuoro budget transport cannot run inside an active event loop")

    def _invoke(self, context, operation, arguments, *, idempotency_key=None, repo_id=None):
        from vuoro_client import AsyncVuoroClient
        _need(type(operation) is str and operation.startswith("budget.reservation."))
        transport = httpx.AsyncHTTPTransport(verify=context.tls_context, proxy=None, retries=0)

        async def call():
            async with AsyncVuoroClient(context.profile, context.credential_resolver,
                                        transport=transport) as client:
                # The released API exposes an injected transport but not these
                # two HTTPX switches. Pin them on that client before its first
                # request; the supplied transport already pins CA trust and
                # disables proxy selection.
                client._http._trust_env = False
                client._http.follow_redirects = False
                try:
                    # The released client's handshake is the check that pins
                    # this authenticated origin to the enrolled environment.
                    await client.handshake()
                    result = await client.invoke(operation, arguments,
                        idempotency_key=idempotency_key, repo_id=repo_id)
                except httpx.HTTPStatusError as exc:
                    raise DispatchUncertain("Vuoro budget HTTP status was not confirmed") from exc
                return result
        try:
            return self._sync(call())
        except DispatchUncertain:
            raise
        except Exception as exc:
            # Only exact owner rejection codes below may be converted to refusal.
            code = getattr(exc, "code", None)
            status = getattr(exc, "status_code", None)
            if operation == "budget.reservation.reserve-v1":
                if status == 409 and code in {"insufficient-headroom", "unknown-spend"}:
                    raise DispatchRefused("Vuoro owner confirmed reservation refusal") from exc
                if status == 422 and code == "unknown-route":
                    raise DispatchRefused("Vuoro owner confirmed unknown route") from exc
            if isinstance(exc, httpx.HTTPStatusError) and 300 <= exc.response.status_code < 400:
                raise DispatchUncertain("Vuoro transport redirected") from exc
            raise DispatchUncertain("Vuoro budget operation outcome is ambiguous") from exc

    def _args(self, context, proof, operation, key, reservation_id=None):
        result = {"operation": operation, "operation_key": key, "budget_id": context.budget_id,
                  "repo_id": context.repository_id, "work_item_id": str(context.work_item_id),
                  "run_id": context.run_id, "attempt_id": context.attempt_id}
        if reservation_id is not None:
            result["reservation_id"] = reservation_id
        return result

    def reserve(self, *, proof, key, evidence):
        context = self._context(proof)
        _need(type(key) is str and bool(_TOKEN.fullmatch(key)))
        _need(evidence.provider == context.provider)
        result = self._invoke(context, "budget.reservation.reserve-v1", {
            "budget_id": context.budget_id, "repo_id": context.repository_id,
            "work_item_id": str(context.work_item_id), "run_id": context.run_id,
            "attempt_id": context.attempt_id, "provider": context.provider,
            "route": context.route, "amount": evidence.hold_amount,
        }, idempotency_key=key, repo_id=context.repository_id)
        reservation = result.get("reservation_id") if type(result) is dict else None
        _need(type(reservation) is str and bool(_TOKEN.fullmatch(reservation)))
        return reservation

    def _receipt(self, proof, key, operation, reservation_id=None):
        context = self._context(proof)
        args = self._args(context, proof, operation, key, reservation_id)
        try:
            result = self._invoke(context, "budget.reservation.operation-receipt-v1", args,
                                  repo_id=context.repository_id)
        except DispatchUncertain as exc:
            if getattr(exc.__cause__, "status_code", None) == 404:
                return None
            raise
        expected = reservation_id
        _need(type(result) is dict and result.get("state") == "confirmed"
              and result.get("operation") == operation
              and type(result.get("reservation_id")) is str
              and bool(_TOKEN.fullmatch(result["reservation_id"]))
              and (expected is None or result["reservation_id"] == expected))
        return result["reservation_id"]

    def reconcile_reserve(self, *, proof, key):
        return self._receipt(proof, key, "reserve")

    def mark_dispatched(self, *, proof, key, reservation_id):
        context = self._context(proof)
        _need(type(key) is str and bool(_TOKEN.fullmatch(key))
              and type(reservation_id) is str and bool(_TOKEN.fullmatch(reservation_id)))
        result = self._invoke(context, "budget.reservation.mark-dispatched-v1", {
            "reservation_id": reservation_id, "repo_id": context.repository_id,
            "work_item_id": str(context.work_item_id), "run_id": context.run_id,
            "attempt_id": context.attempt_id,
        }, idempotency_key=key, repo_id=context.repository_id)
        _need(type(result) is dict and result.get("phase") == "dispatched")
        return True

    def reconcile_dispatched(self, *, proof, key, reservation_id):
        return self._receipt(proof, key, "mark-dispatched", reservation_id) == reservation_id
