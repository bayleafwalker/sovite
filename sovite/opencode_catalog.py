"""Private OpenCode catalog and independently scoped account entitlement collector."""
from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass, fields
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import signal
import stat
import subprocess
import tempfile
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .db import canonical, digest
from .dispatch_coordinator import OwnerOccurrenceProof, OwnerRunProof, _release_key
from .owner_route_evidence import _id, _sha, _time, route_evidence_scope
from .policy import PolicyError, authorize_job, bundle_generation, load_bundle, native_harness_kind, validate_bundle
from .route_evidence_attestor import (
    FACT_SCHEMA, ROUTE_FIELDS, RouteFactIssuer, _closed, _grants_valid, _json_file,
    _private_file, _raw_key, _scope, _signed, _ttl_valid,
)
from .service import PlatformError

SOURCE_SCHEMA = "sovite.opencode-catalog-source/v1"
ENROLLMENT_SCHEMA = "sovite.opencode-catalog-enrollment/v1"
REQUEST_SCHEMA = "sovite.opencode-catalog-request/v1"
COLLECTION_SCHEMA = "sovite.opencode-catalog-collection/v1"
SOURCE_FIELDS = {"schema", "installation_id", "issuer_id", "role", "account_ref", "scope_digest",
                 "generation", "observed_at", "expires_at", "route", "fact"}
_SELECTOR = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}/[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,511}")
_VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.-]+)?")
MAX_OUTPUT = 512 * 1024
MAX_ROWS = 4096
MAX_RECEIPTS = 512
MAX_RECEIPT_BYTES = 16 * 1024


class CatalogError(ValueError):
    """Bounded failure, without subprocess output or auth material."""


@dataclass(frozen=True)
class CatalogSourceEnrollment:
    """Independent reviewed catalog or account authority for an enrolled account."""
    issuer_id: str
    role: str
    public_key: Ed25519PublicKey
    principal_id: str
    workspace_id: str
    repository_id: str
    grant_ids: tuple[str, ...]
    account_ref: str
    not_before: float
    expires_at: float
    max_ttl_seconds: int = 300


def _version(value):
    return type(value) is str and len(value) <= 64 and _VERSION.fullmatch(value) is not None


def _selector(value):
    return type(value) is str and _SELECTOR.fullmatch(value) is not None


def _reference(value):
    return "sha256:" + digest(value)


def _scope_valid(entry, role):
    return (entry.role == role and isinstance(entry.public_key, Ed25519PublicKey)
            and all(_id(value) for value in (entry.issuer_id, *_scope(entry)))
            and _grants_valid(entry.grant_ids) and _time(entry.not_before) and _time(entry.expires_at)
            and entry.not_before < entry.expires_at and _ttl_valid(entry.max_ttl_seconds))


def _command(fd, executable, args, work, env, deadline):
    """Read bounded stdout, suppress stderr, terminate the private process group."""
    process = subprocess.Popen([str(executable), *args], executable=f"/proc/self/fd/{fd}",
                               pass_fds=(fd,), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, cwd=work, env=env, start_new_session=True)
    data = bytearray()
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not selector.select(remaining):
                    raise CatalogError("catalog_command_timeout")
                chunk = os.read(process.stdout.fileno(), min(65536, MAX_OUTPUT + 1 - len(data)))
                if not chunk:
                    break
                data.extend(chunk)
                if len(data) > MAX_OUTPUT:
                    raise CatalogError("catalog_output_too_large")
        # Leave the leader unreaped until the private session is cleaned. This
        # keeps its process-group identity from being reused during cleanup.
        status = os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        while status is None:
            if time.monotonic() >= deadline:
                raise CatalogError("catalog_command_timeout")
            time.sleep(0.01)
            status = os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        if status.si_code != os.CLD_EXITED or status.si_status != 0:
            raise CatalogError("catalog_command_failed")
        return bytes(data)
    finally:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            raise CatalogError("catalog_cleanup_unconfirmed") from None
        finally:
            process.stdout.close()


@dataclass(frozen=True)
class OpenCodeInventory:
    """An explicitly reviewed executable and exact local catalog protocol."""
    executable: str
    executable_sha256: str
    version: str
    timeout_seconds: int = 20
    max_age_seconds: int = 300

    def __post_init__(self):
        if (type(self.executable) is not str or not Path(self.executable).is_absolute()
                or not _sha(self.executable_sha256) or not _version(self.version)
                or type(self.timeout_seconds) is not int or not 1 <= self.timeout_seconds <= 60
                or not _ttl_valid(self.max_age_seconds)):
            raise CatalogError("invalid_catalog_installation")

    def observe(self, *, clock=time.time):
        """Use only the fixed no-prompt, non-account, no-injected-catalog command."""
        try:
            path = Path(self.executable).resolve(strict=True)
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as stream:
                info = os.fstat(fd)
                if (not stat.S_ISREG(info.st_mode) or info.st_mode & 0o222
                        or not info.st_mode & 0o111 or not 0 < info.st_size <= 512 * 1024 * 1024):
                    raise CatalogError("unreviewed_catalog_executable")
                executable_hash = "sha256:" + hashlib.file_digest(stream, "sha256").hexdigest()
                if executable_hash != self.executable_sha256:
                    raise CatalogError("unreviewed_catalog_executable")
                with tempfile.TemporaryDirectory(prefix="sovite-opencode-catalog-") as directory:
                    work = Path(directory)
                    names = ("home", "config", "cache", "state", "data", "cwd")
                    for name in names:
                        (work / name).mkdir()
                    env = {"HOME": str(work / "home"), "XDG_CONFIG_HOME": str(work / "config"),
                           "XDG_CACHE_HOME": str(work / "cache"), "XDG_STATE_HOME": str(work / "state"),
                           "XDG_DATA_HOME": str(work / "data"), "PATH": os.defpath,
                           "OPENCODE_DISABLE_AUTOUPDATE": "1", "OPENCODE_DISABLE_DEFAULT_PLUGINS": "1",
                           "OPENCODE_DISABLE_LSP_DOWNLOAD": "1", "OPENCODE_DISABLE_CLAUDE_CODE": "1",
                           "OPENCODE_DISABLE_PROJECT_CONFIG": "1", "OPENCODE_DISABLE_MODELS_FETCH": "1",
                           "OPENCODE_DISABLE_AUTOCOMPACT": "1",
                           "OPENCODE_CONFIG_CONTENT": json.dumps({"plugins": [], "instructions": [], "skills": [],
                                                                 "update": "disable", "warming": False})}
                    deadline = time.monotonic() + self.timeout_seconds
                    version = _command(fd, path, ["--version"], work / "cwd", env, deadline)
                    if version != f"opencode v{self.version}\n".encode("ascii"):
                        raise CatalogError("catalog_version_mismatch")
                    raw = _command(fd, path, ["--standalone", "--log-level", "none", "models"],
                                   work / "cwd", env, deadline)
                stream.seek(0)
                if "sha256:" + hashlib.file_digest(stream, "sha256").hexdigest() != executable_hash:
                    raise CatalogError("catalog_executable_changed")
        except OSError:
            raise CatalogError("catalog_command_unavailable") from None
        try:
            if raw and not raw.endswith(b"\n"):
                raise CatalogError("invalid_catalog_protocol")
            values = raw.decode("ascii").split("\n")[:-1]
        except UnicodeDecodeError:
            raise CatalogError("invalid_catalog_protocol") from None
        if len(values) > MAX_ROWS or any(not _selector(value) for value in values) or len(set(values)) != len(values):
            raise CatalogError("invalid_catalog_protocol")
        observed_at = clock()
        if not _time(observed_at):
            raise CatalogError("invalid_catalog_clock")
        return {"source": "opencode-models", "executable_sha256": executable_hash, "version": self.version,
                "observed_at": observed_at, "expires_at": observed_at + self.max_age_seconds,
                "selectors": sorted(values)}


def _verify_source(envelope, entry, installation_id, scope, generation, now):
    if not _closed(envelope, {"payload", "signature"}):
        return None
    payload, signature = envelope["payload"], envelope["signature"]
    if (not _closed(payload, SOURCE_FIELDS) or payload["schema"] != SOURCE_SCHEMA
            or payload["installation_id"] != installation_id or payload["issuer_id"] != entry.issuer_id
            or payload["role"] != entry.role or payload["account_ref"] != entry.account_ref
            or payload["scope_digest"] != scope or payload["generation"] != generation
            or not _closed(payload["route"], ROUTE_FIELDS)
            or payload["route"]["grant_id"] not in entry.grant_ids
            or type(signature) is not str or len(signature) != 88):
        return None
    observed_at, expires_at = payload["observed_at"], payload["expires_at"]
    if (not _time(observed_at) or not _time(expires_at)
            or not entry.not_before <= observed_at <= now < min(expires_at, entry.expires_at)
            or not 0 < expires_at - observed_at <= entry.max_ttl_seconds):
        return None
    fact = payload["fact"]
    if entry.role == "account":
        if (not _closed(fact, {"account_entitled", "model_available", "selector", "evidence_ref"})
                or fact["account_entitled"] is not True or fact["model_available"] is not True):
            return None
    elif (not _closed(fact, {"catalog_present", "selector", "harness_version", "evidence_ref"})
            or fact["catalog_present"] is not True or not _version(fact["harness_version"])):
        return None
    if not _selector(fact["selector"]) or not _sha(fact["evidence_ref"]):
        return None
    try:
        entry.public_key.verify(base64.b64decode(signature, validate=True), canonical(payload))
    except (ValueError, InvalidSignature):
        return None
    return payload, min(expires_at, entry.expires_at), _reference(envelope)


def _route_matches(route, recipe, version):
    model, harness = recipe["model"], recipe["harness"]
    release = route["release"]
    if release is not None:
        if type(release) is not list or len(release) != 4 or type(release[3]) is not list:
            return False
        if _release_key((*release[:3], tuple(release[3]))) is None:
            return False
    return (all(_id(route[field]) for field in ("grant_id", "model_id", "model_adapter", "model_family",
                                               "model_class", "harness_id", "provider"))
            and _version(harness.get("version")) and harness["version"] == version
            and native_harness_kind(harness) == "native-opencode" and model["adapter"] == "opencode-go"
            and route["model_adapter"] == model["adapter"] == route["provider"]
            and route["grant_id"] == recipe["grant"]["id"] and route["model_id"] == model["id"]
            and route["provider_model"] == model["model"] and route["harness_id"] == harness["id"]
            and route["harness_capabilities"] == harness.get("capabilities", []))


class OpenCodeEntitlementCollector:
    """Combine exact account evidence with one explicit catalog source."""

    def __init__(self, *, installation_id, fact_issuer, private_key, account_issuer, catalog, clock=time.time):
        if (not _id(installation_id) or not isinstance(fact_issuer, RouteFactIssuer)
                or not _scope_valid(fact_issuer, "entitlement")
                or not isinstance(private_key, Ed25519PrivateKey)
                or _raw_key(private_key.public_key()) != _raw_key(fact_issuer.public_key)
                or not isinstance(account_issuer, CatalogSourceEnrollment) or not _scope_valid(account_issuer, "account")
                or not _sha(account_issuer.account_ref) or _scope(account_issuer) != _scope(fact_issuer)
                or not set(account_issuer.grant_ids) <= set(fact_issuer.grant_ids)
                or account_issuer.issuer_id == fact_issuer.issuer_id
                or _raw_key(account_issuer.public_key) == _raw_key(fact_issuer.public_key)):
            raise CatalogError("invalid_account_enrollment")
        if isinstance(catalog, CatalogSourceEnrollment):
            if (not _scope_valid(catalog, "catalog") or _scope(catalog) != _scope(account_issuer)
                    or catalog.account_ref != account_issuer.account_ref
                    or not set(catalog.grant_ids) <= set(fact_issuer.grant_ids)
                    or catalog.issuer_id in (fact_issuer.issuer_id, account_issuer.issuer_id)
                    or _raw_key(catalog.public_key) in (_raw_key(fact_issuer.public_key), _raw_key(account_issuer.public_key))):
                raise CatalogError("invalid_reviewed_catalog_enrollment")
        elif not isinstance(catalog, OpenCodeInventory):
            raise CatalogError("invalid_catalog_installation")
        self.installation_id = installation_id
        self.fact_issuer = fact_issuer
        self._key = private_key
        self.account_issuer = account_issuer
        self.catalog = catalog
        self._clock = clock

    def collect(self, *, proof, input_class, bundle, receipts, selected_grant_id=None):
        now = self._clock()
        try:
            scope = route_evidence_scope(proof, input_class)
            bundle = validate_bundle(bundle)
        except (PlatformError, PolicyError):
            raise CatalogError("invalid_catalog_scope") from None
        entry = self.fact_issuer
        if (_scope(proof) != _scope(entry) or bundle_generation(bundle) != proof.generation
                or not _time(now) or not entry.not_before <= now < entry.expires_at
                or type(receipts) is not list or len(receipts) > MAX_RECEIPTS):
            raise CatalogError("invalid_catalog_scope")
        if isinstance(proof, OwnerRunProof):
            if selected_grant_id not in entry.grant_ids:
                raise CatalogError("invalid_catalog_scope")
            grants = (selected_grant_id,)
        else:
            if selected_grant_id is not None:
                raise CatalogError("invalid_catalog_scope")
            grants = entry.grant_ids

        reviewed = isinstance(self.catalog, CatalogSourceEnrollment)
        slots = {}
        for receipt in receipts:
            try:
                encoded = canonical(receipt)
                if len(encoded) > MAX_RECEIPT_BYTES:
                    raise CatalogError("catalog_receipt_too_large")
                receipt = json.loads(encoded)
            except (TypeError, ValueError, RecursionError):
                raise CatalogError("invalid_catalog_receipt") from None
            payload = receipt.get("payload") if type(receipt) is dict else None
            route = payload.get("route") if type(payload) is dict else None
            grant = route.get("grant_id") if type(route) is dict else None
            role = payload.get("role") if type(payload) is dict else None
            if role == "catalog" and not reviewed:
                raise CatalogError("unexpected_reviewed_catalog_receipt")
            if _id(grant) and grant in grants and role in ("account", "catalog"):
                slots.setdefault((grant, role), []).append(receipt)

        eligible = []
        for grant in sorted(grants):
            accounts = slots.get((grant, "account"), [])
            catalogs = slots.get((grant, "catalog"), [])
            if len(accounts) != 1 or (reviewed and len(catalogs) != 1):
                continue
            account = _verify_source(accounts[0], self.account_issuer, self.installation_id,
                                     scope, proof.generation, now)
            if account is None:
                continue
            route = account[0]["route"]
            selector = account[0]["fact"]["selector"]
            review = None
            if reviewed:
                review = _verify_source(catalogs[0], self.catalog, self.installation_id, scope, proof.generation, now)
                if review is None or canonical(review[0]["route"]) != canonical(route) or review[0]["fact"]["selector"] != selector:
                    continue
                version = review[0]["fact"]["harness_version"]
            else:
                version = self.catalog.version
            try:
                recipe = authorize_job(bundle, grant, proof.principal_id, input_class,
                                       is_operator=(proof.is_operator if isinstance(proof, OwnerOccurrenceProof)
                                                    else proof.principal_id == "operator"))
                if not _route_matches(route, recipe, version) or selector != "opencode-go/" + route["provider_model"]:
                    continue
            except (PolicyError, TypeError, ValueError):
                continue
            eligible.append((route, selector, account, review))

        observation = None
        if eligible and not reviewed:
            observation = self.catalog.observe(clock=self._clock)
        finished_at = self._clock()
        if (not _time(finished_at) or not now <= finished_at
                or not entry.not_before <= finished_at < entry.expires_at
                or (observation is not None and not observation["observed_at"] <= finished_at)):
            raise CatalogError("collector_enrollment_expired_or_clock_changed")
        now = finished_at
        facts, evidence = [], []
        for route, selector, account, review in eligible:
            if observation is not None and selector not in observation["selectors"]:
                continue
            catalog_deadline = review[1] if reviewed else observation["expires_at"]
            expires_at = min(account[1], catalog_deadline, entry.expires_at, now + entry.max_ttl_seconds)
            if not now < expires_at:
                continue
            source = {"account_receipt": account[2], "account_ref": self.account_issuer.account_ref,
                      "catalog": {"source": "reviewed-catalog", "receipt": review[2]} if reviewed else
                                 {"source": "opencode-models", "observation": _reference(observation)},
                      "selector": selector, "observed_at": now, "expires_at": expires_at}
            payload = {"schema": FACT_SCHEMA, "installation_id": self.installation_id, "issuer_id": entry.issuer_id,
                       "role": "entitlement", "scope_digest": scope, "generation": proof.generation,
                       "observed_at": now, "expires_at": expires_at, "route": route,
                       "fact": {"account_entitled": True, "model_available": True, "evidence_ref": _reference(source)}}
            facts.append(_signed(self._key, payload))
            evidence.append(source)
        return {"schema": COLLECTION_SCHEMA, "mode": "reviewed-catalog" if reviewed else "opencode-models",
                "state": "catalog_checked" if eligible else "no_authorized_receipts",
                "facts": facts, "evidence": evidence, "observation": observation}


def _entry(value, cls):
    if (not _closed(value, {field.name for field in fields(cls)})
            or type(value["grant_ids"]) is not list or type(value["public_key"]) is not str):
        raise CatalogError("invalid_catalog_enrollment")
    return cls(**{**value, "grant_ids": tuple(value["grant_ids"]),
                  "public_key": serialization.load_pem_public_key(value["public_key"].encode("ascii"))})


def _collector(enrollment, key):
    if (not _closed(enrollment, {"schema", "installation_id", "fact_issuer", "account_issuer", "catalog"})
            or enrollment["schema"] != ENROLLMENT_SCHEMA):
        raise CatalogError("invalid_catalog_enrollment")
    catalog = enrollment["catalog"]
    if _closed(catalog, {"kind", "installation"}) and catalog["kind"] == "opencode-models":
        installation = catalog["installation"]
        if not _closed(installation, {field.name for field in fields(OpenCodeInventory)}):
            raise CatalogError("invalid_catalog_installation")
        source = OpenCodeInventory(**installation)
    elif _closed(catalog, {"kind", "issuer"}) and catalog["kind"] == "reviewed-catalog":
        source = _entry(catalog["issuer"], CatalogSourceEnrollment)
    else:
        raise CatalogError("invalid_catalog_installation")
    return OpenCodeEntitlementCollector(installation_id=enrollment["installation_id"], private_key=key,
        fact_issuer=_entry(enrollment["fact_issuer"], RouteFactIssuer),
        account_issuer=_entry(enrollment["account_issuer"], CatalogSourceEnrollment), catalog=source)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Independent OpenCode entitlement and catalog collector")
    for option in ("enrollment", "private-key", "bundle", "request", "output"):
        parser.add_argument("--" + option, required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        collector = _collector(_json_file(args.enrollment, 512 * 1024), _private_file(args.private_key))
        request = _json_file(args.request, 8 * 1024 * 1024)
        if (not _closed(request, {"schema", "proof_kind", "proof", "input_class", "receipts", "selected_grant_id"})
                or request["schema"] != REQUEST_SCHEMA or request["proof_kind"] not in ("occurrence", "run")):
            raise CatalogError("invalid_catalog_request")
        cls = OwnerOccurrenceProof if request["proof_kind"] == "occurrence" else OwnerRunProof
        if not _closed(request["proof"], {field.name for field in fields(cls)}):
            raise CatalogError("invalid_catalog_request")
        bundle, _ = load_bundle(args.bundle)
        result = collector.collect(proof=cls(**request["proof"]), input_class=request["input_class"],
                                   bundle=bundle, receipts=request["receipts"], selected_grant_id=request["selected_grant_id"])
        fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(canonical(result))
    except CatalogError as error:
        parser.exit(1, f"Catalog collection refused ({error}).\n")
    except (OSError, ValueError, TypeError, PlatformError, RecursionError):
        parser.exit(1, "Catalog collection refused (invalid_input).\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
