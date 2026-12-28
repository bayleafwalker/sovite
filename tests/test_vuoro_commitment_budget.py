import ssl
import json
from types import SimpleNamespace

from vuoro_client import Profile

import httpx
import pytest

from sovite.dispatch_coordinator import DispatchRefused, DispatchUncertain, OwnerOccurrenceProof
from sovite.vuoro_commitment_budget import CommitmentBudgetContext, VuoroCommitmentBudget


def proof():
    return OwnerOccurrenceProof("occ-1", "run_00000000000000000000000001", "att_00000000000000000000000001", "invoke-1", 123,
        "lease-1", "fence-1", "sha256:" + "a" * 64, "principal-1", "workspace-1",
        "repo-1", "b" * 64, "C1", False, True, True)


def context(p=None):
    p = p or proof()
    return CommitmentBudgetContext("budget-1",
        Profile("budget-owner", "https://vuoro.example", "owner-ref", "prod"), lambda _ref: "secret-token",
        ssl.create_default_context(), "https://vuoro.example", "prod", p.principal_id,
        p.workspace_id, p.repository_id, p.work_item_id, p.run_id, p.attempt_id,
        p.lease_id, p.fence, "provider-1", "messages-api", "grant-1")


class Resolver:
    def __init__(self, value): self.value = value
    def resolve(self, proof, *, operation_key, evidence=None, reservation_id=None):
        assert operation_key.startswith("dispatch_")
        return self.value


class SyntheticService(httpx.AsyncBaseTransport):
    def __init__(self):
        self.calls, self.result, self.error = [], {"reservation_id": "reservation-1"}, None
        self.receipt = None
    async def handle_async_request(self, request):
        if request.headers.get("authorization") != "Bearer secret-token":
            return httpx.Response(401, json={"error": {"code": "authority-required", "message": "denied"}})
        if request.url.path == "/api/meta/v1/handshake":
            return httpx.Response(200, json={"client_protocol": {"minimum": 1, "maximum": 1},
                "environment": {"name": "prod", "environment_class": "test"}})
        if request.url.path == "/api/catalog/v1":
            names = ("budget.reservation.reserve-v1", "budget.reservation.mark-dispatched-v1",
                     "budget.reservation.operation-receipt-v1")
            return httpx.Response(200, json={"revision": "catalog-1", "operations": [
                {"name": name, "input_schema": {"type": "object"},
                 "result_schema": {"type": "object"}} for name in names]})
        payload = json.loads(request.content)
        self.calls.append((payload, request.headers))
        if self.error:
            status, code = self.error
            return httpx.Response(status, json={"status": "rejected",
                "error": {"code": code, "message": "synthetic owner response"}})
        result = self.result
        if payload["operation"] == "budget.reservation.operation-receipt-v1":
            operation = payload["arguments"]["operation"]
            result = self.receipt or {"state": "confirmed", "operation": operation,
                "reservation_id": "reservation-1", "current_phase": "held" if operation == "reserve" else "dispatched",
                "cancel_requested": False}
        return httpx.Response(200, json={"status": "accepted", "result": result})
    async def aclose(self): pass


@pytest.fixture(autouse=True)
def synthetic_service(monkeypatch):
    service = SyntheticService()
    monkeypatch.setattr("sovite.vuoro_commitment_budget.httpx.AsyncHTTPTransport",
        lambda **kwargs: _assert_transport(kwargs, service))
    return service


def _assert_transport(kwargs, service):
    assert isinstance(kwargs.get("verify"), ssl.SSLContext)
    assert kwargs.get("proxy") is None and kwargs.get("retries") == 0
    return service


def test_reserve_uses_released_client_and_exact_owner_context(synthetic_service):
    adapter = VuoroCommitmentBudget(Resolver(context()))
    evidence = SimpleNamespace(provider="provider-1", hold_amount="1.25", grant_id="grant-1", generation=proof().generation)
    assert adapter.reserve(proof=proof(), key="dispatch_reserve_12345678", evidence=evidence) == "reservation-1"
    payload, headers = synthetic_service.calls[0]
    assert payload["operation"] == "budget.reservation.reserve-v1"
    args = payload["arguments"]
    assert args == {"budget_id": "budget-1", "repo_id": "repo-1", "work_item_id": "123",
                    "run_id": "run_00000000000000000000000001", "attempt_id": "att_00000000000000000000000001", "provider": "provider-1",
                    "route": "messages-api", "amount": "1.25"}
    assert payload["idempotency_key"] == "dispatch_reserve_12345678"
    assert payload["repo_id"] == "repo-1"
    assert headers["authorization"] == "Bearer secret-token"


def test_wrong_proof_scope_fails_before_transport(synthetic_service):
    adapter = VuoroCommitmentBudget(Resolver(context()))
    changed = OwnerOccurrenceProof(**{**proof().__dict__, "repository_id": "other-repo"})
    with pytest.raises(DispatchUncertain):
        adapter.reconcile_reserve(proof=changed, key="dispatch_reserve_12345678")
    assert synthetic_service.calls == []


def test_wrong_owner_token_is_rejected(synthetic_service):
    ctx = context()
    ctx = CommitmentBudgetContext(**{**ctx.__dict__, "credential_resolver": lambda _ref: "wrong-token"})
    adapter = VuoroCommitmentBudget(Resolver(ctx))
    with pytest.raises(DispatchUncertain):
        adapter.reconcile_reserve(proof=proof(), key="dispatch_reserve_12345678")


def test_receipt_is_read_only_exact_and_unknown_404_is_not_refusal(synthetic_service):
    adapter = VuoroCommitmentBudget(Resolver(context()))
    synthetic_service.receipt = {"state": "confirmed", "operation": "mark-dispatched",
                         "reservation_id": "reservation-1", "current_phase": "dispatched", "cancel_requested": False}
    assert adapter.reconcile_dispatched(proof=proof(), key="dispatch_mark_12345678",
                                        reservation_id="reservation-1")
    payload, _ = synthetic_service.calls[0]
    assert payload["operation"] == "budget.reservation.operation-receipt-v1"
    args = payload["arguments"]
    assert args == {"operation": "mark-dispatched", "operation_key": "dispatch_mark_12345678",
                    "budget_id": "budget-1", "repo_id": "repo-1", "work_item_id": "123",
                    "run_id": "run_00000000000000000000000001", "attempt_id": "att_00000000000000000000000001",
                    "reservation_id": "reservation-1"}
    assert payload["idempotency_key"] is None and payload["repo_id"] == "repo-1"


def test_only_owner_confirmed_allowlisted_reserve_refusals_advance(synthetic_service):
    synthetic_service.error = (409, "insufficient-headroom")
    adapter = VuoroCommitmentBudget(Resolver(context()))
    with pytest.raises(DispatchRefused):
        adapter.reserve(proof=proof(), key="dispatch_reserve_12345678",
                        evidence=SimpleNamespace(provider="provider-1", hold_amount="1.25", grant_id="grant-1", generation=proof().generation))
    synthetic_service.error = (409, "idempotency-conflict")
    with pytest.raises(DispatchUncertain):
        adapter.reserve(proof=proof(), key="dispatch_reserve_12345678",
                        evidence=SimpleNamespace(provider="provider-1", hold_amount="1.25", grant_id="grant-1", generation=proof().generation))


def test_unknown_refusal_code_and_different_receipt_remain_held(synthetic_service):
    synthetic_service.error = (409, "idempotency-conflict")
    adapter = VuoroCommitmentBudget(Resolver(context()))
    with pytest.raises(DispatchUncertain):
        adapter.reserve(proof=proof(), key="dispatch_reserve_12345678",
                        evidence=SimpleNamespace(provider="provider-1", hold_amount="1.25", grant_id="grant-1", generation=proof().generation))
    synthetic_service.error = None
    synthetic_service.receipt = {"state": "confirmed", "operation": "reserve",
                                "reservation_id": "different-reservation", "current_phase": "finished", "cancel_requested": False}
    with pytest.raises(DispatchUncertain):
        adapter.reconcile_reserve(proof=proof(), key="dispatch_reserve_12345678")


def test_transport_timeout_is_ambiguous_and_does_not_refuse(synthetic_service):
    async def timeout(_request):
        raise httpx.ReadTimeout("synthetic response loss")
    synthetic_service.handle_async_request = timeout
    adapter = VuoroCommitmentBudget(Resolver(context()))
    with pytest.raises(DispatchUncertain):
        adapter.reconcile_reserve(proof=proof(), key="dispatch_reserve_12345678")


def test_mark_requires_exact_dispatched_phase(synthetic_service):
    adapter = VuoroCommitmentBudget(Resolver(context()))
    synthetic_service.result = {"phase": "dispatched", "replayed": False}
    assert adapter.mark_dispatched(proof=proof(), key="dispatch_mark_12345678",
                                   reservation_id="reservation-1") is True
    synthetic_service.result = {"phase": "finished", "replayed": False}
    with pytest.raises(DispatchUncertain):
        adapter.mark_dispatched(proof=proof(), key="dispatch_mark_12345678",
                                reservation_id="reservation-1")


@pytest.mark.parametrize("phase,cancel_requested", [("expired", False), ("finished", False), ("held", True), ("dispatched", False)])
def test_historical_reserve_receipts_never_authorize_new_dispatch(synthetic_service, phase, cancel_requested):
    adapter = VuoroCommitmentBudget(Resolver(context()))
    synthetic_service.receipt = {"state": "confirmed", "operation": "reserve", "reservation_id": "reservation-1",
                                 "current_phase": phase, "cancel_requested": cancel_requested}
    with pytest.raises(DispatchUncertain):
        adapter.reserve(proof=proof(), key="dispatch_reserve_12345678",
                       evidence=SimpleNamespace(provider="provider-1", hold_amount="1.25", grant_id="grant-1", generation=proof().generation))
    assert len(synthetic_service.calls) == 2
    with pytest.raises(DispatchUncertain):
        adapter.reconcile_reserve(proof=proof(), key="dispatch_reserve_12345678")


def test_cancelled_dispatch_receipt_is_not_authority(synthetic_service):
    adapter = VuoroCommitmentBudget(Resolver(context()))
    synthetic_service.result = {"phase": "dispatched", "replayed": True}
    synthetic_service.receipt = {"state": "confirmed", "operation": "mark-dispatched", "reservation_id": "reservation-1",
                                 "current_phase": "dispatched", "cancel_requested": True}
    with pytest.raises(DispatchUncertain):
        adapter.mark_dispatched(proof=proof(), key="dispatch_mark_12345678", reservation_id="reservation-1")


def test_unenrolled_grant_does_not_make_reservation(synthetic_service):
    adapter = VuoroCommitmentBudget(Resolver(context()))
    with pytest.raises(DispatchUncertain):
        adapter.reserve(proof=proof(), key="dispatch_reserve_12345678",
                       evidence=SimpleNamespace(provider="provider-1", hold_amount="1.25", grant_id="other", generation=proof().generation))
    assert synthetic_service.calls == []


def test_exact_receipt_not_found_returns_unknown(synthetic_service):
    adapter = VuoroCommitmentBudget(Resolver(context()))
    synthetic_service.error = (404, "not-found")
    assert adapter.reconcile_reserve(proof=proof(), key="dispatch_reserve_12345678") is None
    assert len(synthetic_service.calls) == 1
