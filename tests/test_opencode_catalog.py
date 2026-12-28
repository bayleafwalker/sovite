from dataclasses import asdict, replace
import copy
import hashlib
import json
import os
from pathlib import Path
import sys
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest
import yaml

from sovite.db import canonical, digest
from sovite.dispatch_coordinator import DispatchCoordinator, OwnerOccurrenceProof
from sovite.opencode_catalog import (
    CatalogError, CatalogSourceEnrollment, ENROLLMENT_SCHEMA, MAX_OUTPUT, OpenCodeEntitlementCollector,
    OpenCodeInventory, REQUEST_SCHEMA, SOURCE_SCHEMA, main,
)
from sovite.owner_route_evidence import OwnerRouteEvidence, RouteEvidenceEnrollment, route_evidence_scope
from sovite.policy import bundle_generation, resolve_recipe, validate_bundle
from sovite.route_evidence_attestor import FACT_SCHEMA, RouteEvidenceAttestor, RouteFactIssuer, _signed
from sovite.route_policy_store import save_policy
from test_dispatch_coordinator import ScopedOwner, SharedBudget, TASK, WorkerBoundary
from test_operator_recipes import installed
from test_subscription_providers import provider_bundle

INSTALLATION = "synthetic-catalog-installation"
GRANT = "incident-forensics"
MODEL = "synthetic-catalog-model"
SELECTOR = "opencode-go/" + MODEL
VERSION = "2.5.1"


def _bundle():
    bundle = provider_bundle("opencode-go")
    bundle["models"][0]["model"] = MODEL
    bundle["harnesses"][0].update(version=VERSION, capabilities=["bounded-result"])
    return validate_bundle(bundle)


def _executable(tmp_path, *, output=SELECTOR + "\nopencode/other-model\n", action=None, version=VERSION):
    path = tmp_path / "synthetic-opencode"
    script = f"""#!{sys.executable}
import json, os, sys, time
assert 'CATALOG_SYNTHETIC_PRIVATE' not in os.environ
assert not os.listdir(os.environ['HOME'])
assert not os.listdir(os.getcwd())
assert not any(k in json.loads(os.environ['OPENCODE_CONFIG_CONTENT']) for k in ('providers', 'models', 'model'))
if sys.argv[1:] == ['--version']:
    print('opencode v{version}')
elif sys.argv[1:] == ['--standalone', '--log-level', 'none', 'models']:
    {action or f'sys.stdout.write({output!r})'}
else:
    raise SystemExit(4)
"""
    path.write_text(script)
    path.chmod(0o555)
    return OpenCodeInventory(str(path), "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest(), VERSION, 2, 60)


@pytest.fixture
def scenario():
    bundle = _bundle()
    generation = bundle_generation(bundle)
    proof = OwnerOccurrenceProof("occurrence", "run", "attempt", "invocation", 1,
        "lease", "fence", generation, "operator", "workspace", "repository", digest(TASK), "C0", True, True, True)
    recipe = resolve_recipe(bundle, GRANT)
    route = {"grant_id": GRANT, "model_id": recipe["model"]["id"], "provider_model": MODEL,
             "model_adapter": "opencode-go", "model_family": "synthetic-family", "model_class": "synthetic-class",
             "harness_id": recipe["harness"]["id"], "harness_capabilities": recipe["harness"]["capabilities"],
             "provider": "opencode-go", "release": [1, 0, 0, []]}
    keys = {role: Ed25519PrivateKey.generate() for role in ("account", "catalog", "entitlement")}
    scope = (proof.principal_id, proof.workspace_id, proof.repository_id, (GRANT,))
    now = time.time()
    account_ref = "sha256:" + "a" * 64
    account = CatalogSourceEnrollment("account-owner", "account", keys["account"].public_key(),
                                     *scope, account_ref, now - 60, now + 300, 180)
    catalog = CatalogSourceEnrollment("catalog-owner", "catalog", keys["catalog"].public_key(),
                                     *scope, account_ref, now - 60, now + 300, 180)
    issuer = RouteFactIssuer("entitlement-collector", "entitlement", keys["entitlement"].public_key(),
                             *scope, now - 60, now + 300, 120)
    receipts = []
    for entry, fact in [(account, {"account_entitled": True, "model_available": True, "selector": SELECTOR}),
                        (catalog, {"catalog_present": True, "harness_version": VERSION, "selector": SELECTOR})]:
        fact["evidence_ref"] = "sha256:" + digest({"synthetic": entry.role})
        payload = {"schema": SOURCE_SCHEMA, "installation_id": INSTALLATION, "issuer_id": entry.issuer_id,
                   "role": entry.role, "account_ref": account_ref, "scope_digest": route_evidence_scope(proof, "C0"),
                   "generation": generation, "observed_at": now - 1, "expires_at": now + 90,
                   "route": copy.deepcopy(route), "fact": fact}
        receipts.append(_signed(keys[entry.role], payload))
    return bundle, proof, route, keys, issuer, account, catalog, receipts


def _collector(scenario, catalog, *, account=None, clock=time.time):
    _, _, _, keys, entry, owner, _, _ = scenario
    return OpenCodeEntitlementCollector(installation_id=INSTALLATION, fact_issuer=entry, private_key=keys["entitlement"],
                                        account_issuer=account or owner, catalog=catalog, clock=clock)


def _collect(scenario, collector, receipts):
    bundle, proof, *_ = scenario
    return collector.collect(proof=proof, input_class="C0", bundle=bundle, receipts=receipts)


def test_controlled_subprocess_and_account_receipt_produce_exact_fact(scenario, tmp_path, monkeypatch):
    monkeypatch.setenv("CATALOG_SYNTHETIC_PRIVATE", "synthetic-inherited-secret")
    collector = _collector(scenario, _executable(tmp_path))
    result = _collect(scenario, collector, scenario[-1][:1])
    assert result["mode"] == "opencode-models" and result["state"] == "catalog_checked"
    assert result["observation"]["selectors"] == ["opencode-go/" + MODEL, "opencode/other-model"]
    assert len(result["facts"]) == len(result["evidence"]) == 1
    fact = result["facts"][0]["payload"]
    assert fact["route"] == scenario[2] and fact["role"] == "entitlement"
    assert fact["fact"] == {"account_entitled": True, "model_available": True,
                            "evidence_ref": "sha256:" + digest(result["evidence"][0])}
    assert result["evidence"][0]["account_receipt"] == "sha256:" + digest(scenario[-1][0])
    assert result["evidence"][0]["catalog"]["observation"] == "sha256:" + digest(result["observation"])
    assert fact["expires_at"] <= result["observation"]["expires_at"]
    assert "synthetic-inherited-secret" not in repr(result)
    assert "hold_amount" not in repr(result) and "billing_basis" not in repr(result)


def test_catalog_presence_is_not_entitlement_and_absence_never_falls_back(scenario, tmp_path):
    inventory = _executable(tmp_path, output="opencode/other-model\n")
    collector = _collector(scenario, inventory)
    none = _collect(scenario, collector, [])
    assert none["state"] == "no_authorized_receipts" and none["observation"] is None and not none["facts"]
    absent = _collect(scenario, collector, scenario[-1][:1])
    assert absent["state"] == "catalog_checked" and not absent["facts"]
    assert absent["observation"]["selectors"] == ["opencode/other-model"]
    with pytest.raises(CatalogError, match="unexpected_reviewed_catalog_receipt"):
        _collect(scenario, collector, scenario[-1])


@pytest.mark.parametrize("defect", ["tamper", "scope", "generation", "account_ref", "wrong_issuer", "expired",
    "future", "over_ttl", "unentitled", "unavailable", "wrong_model", "wrong_harness", "invalid_release",
    "selector", "extra_field", "duplicate", "missing_catalog", "catalog_mismatch", "catalog_stale", "catalog_negative"])
def test_reviewed_catalog_requires_two_exact_independent_signed_receipts(scenario, defect):
    _, _, _, keys, _, _, catalog, original = scenario
    receipts = copy.deepcopy(original)
    account, review = [receipt["payload"] for receipt in receipts]
    changed = review if defect.startswith("catalog_") else account
    if defect == "tamper":
        account["route"]["model_class"] = "wrong-class"
    elif defect == "duplicate":
        receipts.append(copy.deepcopy(receipts[0]))
    elif defect == "missing_catalog":
        receipts.pop()
    else:
        if defect == "scope":
            changed["scope_digest"] = "sha256:" + "b" * 64
        elif defect == "generation":
            changed["generation"] = "sha256:" + "b" * 64
        elif defect == "account_ref":
            changed["account_ref"] = "sha256:" + "b" * 64
        elif defect == "wrong_issuer":
            changed["issuer_id"] = "uninstalled-issuer"
        elif defect in ("expired", "catalog_stale"):
            changed["expires_at"] = time.time() - 0.1
        elif defect == "future":
            changed["observed_at"] = time.time() + 1
        elif defect == "over_ttl":
            changed["expires_at"] = time.time() + 181
        elif defect == "unentitled":
            changed["fact"]["account_entitled"] = False
        elif defect == "unavailable":
            changed["fact"]["model_available"] = False
        elif defect == "wrong_model":
            changed["route"]["provider_model"] = "wrong-model"
        elif defect == "wrong_harness":
            changed["route"]["harness_id"] = "wrong-harness"
        elif defect == "invalid_release":
            changed["route"]["release"] = "unknown"
        elif defect == "selector":
            changed["fact"]["selector"] = "opencode-go/wrong-model"
        elif defect == "extra_field":
            changed["fact"]["quota"] = 100
        elif defect == "catalog_mismatch":
            changed["fact"]["harness_version"] = "99.1.1"
        elif defect == "catalog_negative":
            changed["fact"]["catalog_present"] = False
        index = 1 if changed is review else 0
        receipts[index] = _signed(keys[changed["role"]], changed)
    result = _collect(scenario, _collector(scenario, catalog), receipts)
    assert not result["facts"] and result["observation"] is None


@pytest.mark.parametrize("output", ["malformed-no-provider\n", "opencode-go/x", "opencode-go/x\nopencode-go/x\n",
                                    "opencode-go/x\n\n", "opencode-go/with space\n", "opencode-go/x\n" * 5000])
def test_closed_actual_command_protocol(scenario, tmp_path, output):
    with pytest.raises(CatalogError, match="invalid_catalog_protocol"):
        _executable(tmp_path, output=output).observe()


def test_executable_pin_version_timeout_output_and_failure(tmp_path):
    wrong = _executable(tmp_path, version="9.9.9")
    with pytest.raises(CatalogError, match="catalog_version_mismatch"):
        wrong.observe()
    with pytest.raises(CatalogError, match="unreviewed_catalog_executable"):
        replace(wrong, executable_sha256="sha256:" + "f" * 64).observe()
    Path(wrong.executable).chmod(0o755)
    with pytest.raises(CatalogError, match="unreviewed_catalog_executable"):
        wrong.observe()
    Path(wrong.executable).unlink()
    blocked = _executable(tmp_path, action="time.sleep(20)")
    with pytest.raises(CatalogError, match="catalog_command_timeout"):
        replace(blocked, timeout_seconds=1).observe()
    Path(blocked.executable).unlink()
    large = _executable(tmp_path, action=f"sys.stdout.write('x' * {MAX_OUTPUT + 1})")
    with pytest.raises(CatalogError, match="catalog_output_too_large"):
        large.observe()
    Path(large.executable).unlink()
    failed = _executable(tmp_path, action="sys.stderr.write('synthetic-secret-error'); raise SystemExit(7)")
    with pytest.raises(CatalogError, match="^catalog_command_failed$"):
        failed.observe()


def test_enrollment_separates_keys_scope_and_roles(scenario):
    _, _, _, keys, entry, account, catalog, _ = scenario
    for wrong in (replace(catalog, public_key=account.public_key),
                  replace(catalog, public_key=entry.public_key), replace(catalog, account_ref="sha256:" + "b" * 64),
                  replace(catalog, workspace_id="elsewhere")):
        with pytest.raises(CatalogError):
            _collector(scenario, wrong)
    with pytest.raises(CatalogError):
        _collector(scenario, catalog, account=replace(account, public_key=entry.public_key))


@pytest.mark.parametrize("mode", ["command", "reviewed"])
def test_real_attestor_owner_store_accepts_only_collected_entitlement(scenario, installed, tmp_path, mode):
    platform, _, _ = installed
    bundle, proof, route, keys, entry, account, catalog, receipts = scenario
    generation = platform.activate(platform.compile(bundle))
    assert generation == proof.generation
    platform.settings = replace(platform.settings, installation_id=INSTALLATION)
    owner = ScopedOwner(proof)
    attestor_key = Ed25519PrivateKey.generate()
    enrollment = RouteEvidenceEnrollment("attestor", attestor_key.public_key(), proof.principal_id,
                                         proof.workspace_id, proof.repository_id, (GRANT,))
    store = OwnerRouteEvidence(platform, installation_id=INSTALLATION, enrollments=[enrollment], owner_proof=owner)
    roles = [entry]
    upstream = []
    now = time.time()
    for role, fact in (("qualification", {"qualified": True}),
                       ("pricing", {"billing_basis": "fixture-account-basis", "hold_amount": "0.731", "offer": None})):
        key = Ed25519PrivateKey.generate()
        roles.append(RouteFactIssuer(role, role, key.public_key(), *(
            proof.principal_id, proof.workspace_id, proof.repository_id, (GRANT,)), now - 60, now + 300, 120))
        fact["evidence_ref"] = "sha256:" + digest({"synthetic": role})
        payload = {"schema": FACT_SCHEMA, "installation_id": INSTALLATION, "issuer_id": role, "role": role,
                   "scope_digest": route_evidence_scope(proof, "C0"), "generation": proof.generation,
                   "observed_at": now - 1, "expires_at": now + 80, "route": route, "fact": fact}
        upstream.append(_signed(key, payload))
    attestor = RouteEvidenceAttestor(installation_id=INSTALLATION, enrollment=enrollment, private_key=attestor_key,
                                     fact_issuers=roles)
    source = _executable(tmp_path) if mode == "command" else catalog
    collector = _collector(scenario, source)
    result = _collect(scenario, collector, receipts[:1] if mode == "command" else receipts)
    first = attestor.attest(proof=proof, input_class="C0", bundle=bundle, revision=1, facts=upstream)
    assert store.publish(proof=proof, input_class="C0", envelope=first) == 1
    assert store.resolve_occurrence(grant_id=GRANT, generation=generation, input_class="C0",
                                    recipe={}, proof=proof) is None
    envelope = attestor.attest(proof=proof, input_class="C0", bundle=bundle, revision=2, facts=upstream + result["facts"])
    assert store.publish(proof=proof, input_class="C0", envelope=envelope) == 2
    evidence = store.resolve_occurrence(grant_id=GRANT, generation=generation, input_class="C0", recipe={}, proof=proof)
    assert evidence.model_adapter == "opencode-go" and evidence.hold_amount == "0.731"
    save_policy(platform, "catalog-test", None, {"schema_version": "sovite.route-policy/v1",
        "routes": [{"id": "test", "selection": "latest_qualified", "model_family": route["model_family"],
                    "model_class": route["model_class"], "selector": {}}]}, actor="operator")
    coordinator = DispatchCoordinator(platform, policy_id="catalog-test", evidence=store, budget=SharedBudget(owner),
                                      worker=WorkerBoundary(platform), owner_proof=owner)
    job = coordinator.admit(proof, TASK)
    assert job.grant_id == GRANT and len(coordinator.budget.calls) == 1 and coordinator.worker.calls == 0


def test_cli_explicit_reviewed_catalog_enrollment_and_owner_only_output(scenario, tmp_path):
    bundle, proof, _, keys, entry, account, catalog, receipts = scenario
    def encoded(item):
        return {**vars(item), "public_key": item.public_key.public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()}
    enrollment = {"schema": ENROLLMENT_SCHEMA, "installation_id": INSTALLATION, "fact_issuer": encoded(entry),
                  "account_issuer": encoded(account), "catalog": {"kind": "reviewed-catalog", "issuer": encoded(catalog)}}
    request = {"schema": REQUEST_SCHEMA, "proof_kind": "occurrence", "proof": asdict(proof),
               "input_class": "C0", "receipts": receipts, "selected_grant_id": None}
    (tmp_path / "enrollment.json").write_bytes(canonical(enrollment))
    (tmp_path / "request.json").write_bytes(canonical(request))
    (tmp_path / "bundle.yaml").write_text(yaml.safe_dump(bundle))
    key = tmp_path / "key.pem"
    key.write_bytes(keys["entitlement"].private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                     serialization.NoEncryption()))
    output = tmp_path / "out.json"
    args = ["--enrollment", str(tmp_path / "enrollment.json"), "--private-key", str(key),
            "--bundle", str(tmp_path / "bundle.yaml"), "--request", str(tmp_path / "request.json"), "--output", str(output)]
    key.chmod(0o644)
    with pytest.raises(SystemExit):
        main(args)
    assert not output.exists()
    key.chmod(0o600)
    assert main(args) == 0
    data = json.loads(output.read_bytes())
    assert data["mode"] == "reviewed-catalog" and data["observation"] is None and len(data["facts"]) == 1
    assert data["evidence"][0]["catalog"]["receipt"] == "sha256:" + digest(receipts[1])
    assert output.stat().st_mode & 0o077 == 0
    with pytest.raises(SystemExit):
        main(args)


def test_timeout_terminates_private_catalog_process_group(tmp_path):
    pid_file = tmp_path / "child.pid"
    action = (
        "import subprocess; "
        f"child = subprocess.Popen([{sys.executable!r}, '-c', 'import time; time.sleep(20)']); "
        f"open({str(pid_file)!r}, 'w').write(str(child.pid)); time.sleep(20)"
    )
    command = replace(_executable(tmp_path, action=action), timeout_seconds=1)
    with pytest.raises(CatalogError, match="catalog_command_timeout"):
        command.observe()
    child = Path("/proc") / pid_file.read_text() / "stat"
    # A terminated orphan may briefly be a zombie awaiting the system reaper.
    assert not child.exists() or child.read_text().split(") ", 1)[1][0] == "Z"
