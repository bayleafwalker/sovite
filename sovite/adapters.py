"""Explicit runtime adapters. A failed model is never replaced by another model."""
from __future__ import annotations

import asyncio
import contextlib
import contextvars
import copy
import fcntl
import hashlib
import json
import logging
import os
import signal
import stat
import ssl
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote, urlparse

import httpx

from .native_event_receipt import CLI_VERSION, NativeEventProtocolError, invalid_constant, parse_receipt, unique_object
from .native_permit import PROOF_HEADER, attempt_proof, fenced_harness, pinned_harness_urls
from .model_peer import (PROTOCOL as OPERATOR_PEER, OWNER_ASSURANCE, PEER_ASSURANCE, OperatorPeerWitnessResolver,
                         PeerIdentityError, catalog_identity, peer_urls, same_runtime, witness_binding, witness_identity)
from .policy import GO_ENDPOINT, go_endpoint_matches, native_codex_responses_external, native_harness_kind


class RuntimeFailure(Exception):
    def __init__(self, code: str, retryable: bool = False):
        super().__init__(code)
        self.code, self.retryable = code, retryable


@dataclass
class NativeDispatchWitness:
    """Task-local in-memory evidence that admission cannot be disproved."""
    job_id: str
    dispatched: bool = False


# Worker assigns a distinct witness to the context of one created task. Direct
# callers get their own witness, so concurrent calls cannot reset one another.
native_dispatch_scope: contextvars.ContextVar[NativeDispatchWitness | None] = contextvars.ContextVar(
    "native_dispatch_scope", default=None)


def endpoint_url(endpoint: str, suffix: str) -> str:
    return endpoint.rstrip("/") if endpoint.rstrip("/").endswith(suffix) else endpoint.rstrip("/") + suffix


def native_codex_catalog(model: dict, home: Path) -> Path:
    """Install the exact, owner-declared Codex 0.163 ModelInfo for one binding."""
    metadata = model.get("native_codex_catalog")
    if not isinstance(metadata, dict) or metadata.get("slug") != model.get("model"):
        raise RuntimeFailure("native_runtime_unavailable")
    effort = model.get("parameters", {}).get("reasoning_effort")
    levels = {item.get("effort") for item in metadata.get("supported_reasoning_levels", [])}
    if effort is not None and effort not in levels:
        raise RuntimeFailure("native_runtime_unavailable")
    catalog_model = {
        "slug": metadata["slug"], "display_name": metadata["display_name"],
        "description": metadata["display_name"], "supported_reasoning_levels": metadata["supported_reasoning_levels"],
        "shell_type": metadata["shell_type"], "visibility": metadata["visibility"],
        "supported_in_api": metadata["supported_in_api"], "priority": 1,
        "availability_nux": None, "upgrade": None,
        "model_messages": {"instructions_template": metadata["instructions_template"]},
        "include_skills_usage_instructions": False, "include_plugin_usage_instructions": False,
        "include_apps_usage_instructions": False,
        "supports_reasoning_summary_parameter": metadata["supports_reasoning_summary_parameter"],
        "default_reasoning_summary": "none", "support_verbosity": metadata["support_verbosity"],
        "default_verbosity": metadata.get("default_verbosity"),
        "apply_patch_tool_type": metadata.get("apply_patch_tool_type"),
        "web_search_tool_type": "text", "truncation_policy": metadata["truncation_policy"],
        "supports_image_detail_original": False,
        "effective_context_window_percent": 95, "experimental_supported_tools": [],
        "input_modalities": metadata["input_modalities"], "supports_search_tool": False,
        "supports_experimental_context": False, "use_responses_lite": False,
        "supports_reasoning_effort_updates": False,
    }
    if "default_reasoning_level" in metadata:
        catalog_model["default_reasoning_level"] = metadata["default_reasoning_level"]
    for field in ("context_window", "max_context_window"):
        if field in metadata:
            catalog_model[field] = metadata[field]
    catalog = home / "native-model-catalog.json"
    catalog.write_text(json.dumps({"models": [catalog_model]}, separators=(",", ":")))
    os.chmod(catalog, 0o600)
    return catalog


def require_model_adapter(model: dict) -> None:
    # EXACT_BINDING, PIN_BEFORE_PROMPT: no direct fallback while the gateway is unavailable.
    if model.get("connection", {}).get("kind") == "model-gateway":
        raise RuntimeFailure("model_gateway_adapter_unavailable")


def model_trust_path(model: dict) -> Path | None:
    name = model.get("tls_trust")
    if not name:
        return None
    path = Path(os.environ.get("SOVITE_MODEL_TRUST_DIR", "/model-trust")) / f"{name}.pem"
    if not path.is_file():
        raise RuntimeFailure("model_trust_missing")
    return path


def model_verify(model: dict) -> ssl.SSLContext | bool:
    # A pinned anchor replaces, not extends, the system roots for this model.
    path = model_trust_path(model)
    if path is None:
        return True
    try:
        return ssl.create_default_context(cafile=str(path))
    except (OSError, ssl.SSLError):
        raise RuntimeFailure("model_trust_missing") from None


def operator_peer_trust(model: dict) -> tuple[ssl.SSLContext, str]:
    """Use only the configured PEM bytes; bind the witness to those same bytes."""
    path = model_trust_path(model)
    if path is None:
        raise RuntimeFailure("model_trust_missing")
    try:
        with path.open("rb") as source:
            pem = source.read(256 * 1024 + 1)
        if not pem or len(pem) > 256 * 1024:
            raise ValueError
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.load_verify_locations(cadata=pem.decode("ascii"))
        return context, "sha256:" + hashlib.sha256(pem).hexdigest()
    except (OSError, ValueError, UnicodeError, ssl.SSLError):
        raise RuntimeFailure("model_trust_missing") from None


def harness_verify(harness: dict) -> ssl.SSLContext | bool:
    name = harness.get("tls_trust")
    if not name:
        return True
    path = Path(os.environ.get("SOVITE_HARNESS_TRUST_DIR", "/harness-trust")) / f"{name}.pem"
    if not path.is_file():
        raise RuntimeFailure("model_trust_missing")
    try:
        # A harness pin is the complete trust store for this peer. Do not add
        # operating-system roots or consult proxy-provided TLS settings.
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_verify_locations(cafile=str(path))
        return context
    except (OSError, ssl.SSLError):
        raise RuntimeFailure("model_trust_missing") from None


def token_headers(config: dict) -> dict[str, str]:
    env_name = config.get("api_key_env")
    if not env_name:
        return {}
    value = os.environ.get(env_name)
    if not value:
        raise RuntimeFailure("adapter_credential_missing")
    return {"Authorization": f"Bearer {value}"}


def subscription_token(harness: dict) -> str:
    auth = harness.get("authentication", {})
    name = auth.get("credential_env")
    value = os.environ.get(name, "").strip() if isinstance(name, str) else ""
    if auth.get("mode") != "subscription" or not value:
        raise RuntimeFailure("subscription_credential_missing")
    return value


def _chatgpt_auth(raw: bytes) -> dict:
    try:
        auth = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        raise RuntimeFailure("subscription_credential_invalid") from None
    tokens = auth.get("tokens") if isinstance(auth, dict) else None
    if not isinstance(auth, dict) or auth.get("auth_mode") != "chatgpt" or auth.get("OPENAI_API_KEY") or not isinstance(tokens, dict):
        raise RuntimeFailure("subscription_credential_invalid")
    if any(not isinstance(tokens.get(key), str) or not tokens[key].strip() for key in ("access_token", "refresh_token")):
        raise RuntimeFailure("subscription_credential_invalid")
    return auth


def _credential_bytes(path: Path) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
            raise RuntimeFailure("subscription_credential_invalid")
        raw = stream.read(65537)
    if len(raw) > 65536:
        raise RuntimeFailure("subscription_credential_invalid")
    return raw


@contextlib.contextmanager
def codex_subscription_auth(harness: dict, native_home: Path, *, disposable=False):
    """Persist refreshes only for the answer-only profile."""
    auth = harness.get("authentication", {})
    name = auth.get("credential_file_env")
    value = os.environ.get(name, "") if isinstance(name, str) else ""
    if auth.get("mode") != "subscription" or not value or not Path(value).is_absolute():
        raise RuntimeFailure("subscription_credential_missing")
    source = Path(value)
    lock_fd = None
    temporary = None
    try:
        lock_fd = os.open(source.with_name(source.name + ".lock"), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        if not stat.S_ISREG(os.fstat(lock_fd).st_mode):
            raise RuntimeFailure("subscription_credential_invalid")
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeFailure("subscription_profile_busy", True) from None
        original = _credential_bytes(source)
        _chatgpt_auth(original)
        if disposable:
            yield original.decode()
            return
        native_home.mkdir(parents=True, exist_ok=True)
        target = native_home / "auth.json"
        target.write_bytes(original)
        target.chmod(0o600)
        try:
            yield
        finally:
            refreshed = _credential_bytes(target)
            _chatgpt_auth(refreshed)
            if refreshed != original:
                if _credential_bytes(source) != original:
                    raise RuntimeFailure("subscription_credential_changed")
                fd, temporary = tempfile.mkstemp(prefix="." + source.name + ".", dir=source.parent)
                with os.fdopen(fd, "wb") as stream:
                    stream.write(refreshed)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.chmod(temporary, 0o600)
                os.replace(temporary, source)
                temporary = None
    except OSError:
        raise RuntimeFailure("subscription_credential_unavailable") from None
    finally:
        if temporary is not None:
            with contextlib.suppress(OSError):
                os.unlink(temporary)
        if lock_fd is not None:
            os.close(lock_fd)


def require_authorization(check):
    # Existing raise-on-denial callbacks return None on success. A boolean
    # callback must never be able to decline and still enter the transport.
    if check is not None and check() is False:
        raise RuntimeFailure("authorization_revoked")


class AdapterRunner:
    def __init__(self, transport: httpx.AsyncBaseTransport | None = None, *,
                 operator_peer_witness_resolver: OperatorPeerWitnessResolver | None = None):
        self.transport = transport
        self.operator_peer_witness_resolver = operator_peer_witness_resolver
        self.authorization_check = None
        self.close_native_group = False
        self._gateway_inference = None

    def require_model_adapter(self, model: dict) -> None:
        if model.get("connection", {}).get("kind") == "model-gateway":
            if self._gateway_inference is None:
                raise RuntimeFailure("model_gateway_adapter_unavailable")
        elif self._gateway_inference is not None:
            raise RuntimeFailure("model_gateway_adapter_unavailable")

    def client(self, *, timeout=60, verify=True) -> httpx.AsyncClient:
        return httpx.AsyncClient(timeout=httpx.Timeout(timeout), follow_redirects=False, trust_env=False, transport=self.transport, verify=verify)

    async def request_json(self, method: str, url: str, *, payload=None, headers=None, timeout=60, verify=True,
                           native_dispatch: NativeDispatchWitness | None = None, strict_peer: bool = False,
                           peer_digest: str | None = None, peer_valid_until: float | None = None) -> dict:
        require_authorization(self.authorization_check)
        try:
            async with self.client(timeout=timeout, verify=verify) as client:
                if peer_valid_until is not None and time.time() >= peer_valid_until:
                    raise RuntimeFailure("model_identity_unpinned")
                # Mark before entering the transport: from here, admission
                # cannot be disproved if the response is lost or malformed.
                if native_dispatch is not None:
                    native_dispatch.dispatched = True
                async with client.stream(method, url, json=payload, headers=headers or {}) as response:
                    if response.status_code in {408, 425, 429, 502, 503, 504}:
                        raise RuntimeFailure("upstream_unavailable", True)
                    if response.status_code >= 300:
                        raise RuntimeFailure("upstream_rejected")
                    if strict_peer and (response.status_code != 200 or
                            response.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/json"):
                        raise RuntimeFailure("model_protocol_error")
                    if peer_digest is not None and (
                            response.headers.get_list("x-model-artifact-sha256") != [peer_digest.removeprefix("sha256:")]
                            or response.headers.get_list("x-model-identity-assurance") != [PEER_ASSURANCE]):
                        raise RuntimeFailure("model_identity_mismatch")
                    data = bytearray()
                    async for chunk in response.aiter_bytes():
                        data.extend(chunk)
                        if len(data) > 4 * 1024 * 1024:
                            raise RuntimeFailure("upstream_response_too_large")
                    # Only the fixed native response profile imposes strict
                    # UTF-8, duplicate-key and non-JSON-constant rejection.
                    if strict_peer:
                        try:
                            result = json.loads(data.decode("utf-8"), object_pairs_hook=unique_object,
                                                parse_constant=invalid_constant)
                        except (ValueError, RecursionError):
                            raise RuntimeFailure("model_protocol_error") from None
                    elif native_dispatch is not None:
                        result = json.loads(data.decode("utf-8"), object_pairs_hook=unique_object,
                                            parse_constant=invalid_constant)
                    else:
                        result = json.loads(data)
                    if not isinstance(result, dict):
                        raise RuntimeFailure("upstream_protocol_error")
                    return result
        except (httpx.ConnectError, httpx.TimeoutException, httpx.NetworkError, httpx.RemoteProtocolError):
            # A peer that disconnects mid-response (a crashed or killed service) is an outage too;
            # callers with external effects turn it into execution_uncertain.
            raise RuntimeFailure("upstream_unavailable", True) from None
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise RuntimeFailure("upstream_protocol_error") from None

    async def run(self, recipe: dict, task: str, job_id: str, *,
                  execution: dict | None = None, deadline: float | None = None,
                  fence: str | None = None) -> dict:
        harness, model = recipe["harness"], recipe["model"]
        self._gateway_inference = None
        gateway_model = model.get("connection", {}).get("kind") == "model-gateway"
        try:
            if gateway_model:
                if (harness.get("kind") != "tool-agent"
                        or model.get("adapter") != "openai-compatible"
                        or model.get("wire_api", "chat") != "chat"):
                    raise RuntimeFailure("unsupported_model_adapter")
                if execution is None or deadline is None or fence is None:
                    raise RuntimeFailure("model_gateway_adapter_unavailable")
                from .model_gateway_client import ModelGatewayInference

                self._gateway_inference = ModelGatewayInference.from_environment(
                    model=model, generation=recipe.get("generation", ""),
                    job_id=job_id, fence=fence, deadline=deadline,
                    execution=execution,
                )
            elif execution is not None:
                raise RuntimeFailure("model_gateway_adapter_unavailable")
            self.require_model_adapter(model)
            kind = harness["kind"]
            if model.get("identity_protocol") == OPERATOR_PEER:
                if kind != "tool-agent" or gateway_model:
                    raise RuntimeFailure("model_identity_protocol_unsupported")
                return await self.tool_agent(recipe, task, job_id, fence=fence)
            if kind == "demo":
                if model["adapter"] != "demo":
                    raise RuntimeFailure("incompatible_demo_configuration")
                # Deliberately synthetic; useful to assess the console and release mechanism.
                # This is neither a production diagnostic nor an implicit fallback.
                await asyncio.sleep(float(model.get("parameters", {}).get("delay_seconds", 0.1)))
                return {"kind": "synthetic-assessment", "synthetic": True, "task": task, "answer": "Synthetic assessment. No production system or model was contacted.", "agent_id": recipe["agent"]["id"], "model_id": model["id"], "generation": recipe["generation"], "observations": ["Result access is governed by the installed " + recipe["grant"].get("return_contract", "reference") + " contract, output class and current reader authority."]}
            if kind in {"native-codex", "native-claude", "native-opencode"}:
                return await self.run_native(recipe, task, job_id)
            if kind == "agent-http":
                if fenced_harness(harness):
                    return await self.agent_http(recipe, task, job_id, fence=fence)
                return await self.agent_http(recipe, task, job_id)
            if kind != "tool-agent":
                raise RuntimeFailure("unsupported_harness")
            if not gateway_model:
                await self.verify_model_identity(model, recipe.get("mode") == "enforced")
            return await self.tool_agent(recipe, task, job_id)
        finally:
            self._gateway_inference = None

    async def verify_model_identity(self, model: dict, enforced: bool = False) -> dict:
        self.require_model_adapter(model)
        if model.get("identity_protocol") == OPERATOR_PEER:
            # This protocol's admission requires a resolved Job scope, not a
            # model-only identity check (even when a trusted witness is installed).
            raise RuntimeFailure("model_identity_unpinned" if enforced else "model_identity_protocol_unsupported")
        if model["adapter"] in {"codex-subscription", "claude-subscription"}:
            if model.get("identity_protocol") != "native-subscription" or model.get("digest"):
                raise RuntimeFailure("model_identity_protocol_unsupported")
            return {"status": "native-provider-selection", "provider": model["adapter"],
                    "model": model["model"], "immutable_weights_verified": False}
        if model["adapter"] == "opencode-go":
            if model.get("identity_protocol") != "provider-service" or model.get("digest") or not go_endpoint_matches(model):
                raise RuntimeFailure("model_identity_protocol_unsupported")
            return {"status": "declared-provider-service", "provider": "opencode-go",
                    "model": model["model"], "endpoint": GO_ENDPOINT, "immutable_weights_verified": False}
        expected = model.get("digest")
        if not expected:
            if enforced:
                raise RuntimeFailure("model_identity_unpinned")
            return {"status": "unpinned-development"}
        protocol = model.get("identity_protocol", "ollama" if model["adapter"] == "ollama" else None)
        if protocol != "ollama":
            raise RuntimeFailure("model_identity_protocol_unsupported")
        base = model.get("identity_endpoint", model.get("endpoint", "").removesuffix("/v1"))
        result = await self.request_json("GET", endpoint_url(base, "/api/tags"), headers=token_headers(model), timeout=15, verify=model_verify(model))
        models = result.get("models", [])
        for candidate in models if isinstance(models, list) else []:
            if candidate.get("name") in {model["model"], model["model"] + ":latest"}:
                actual = candidate.get("digest", "")
                actual = actual if actual.startswith("sha256:") else "sha256:" + actual
                if actual != expected:
                    raise RuntimeFailure("model_identity_mismatch")
                return {"status": "verified", "digest": actual}
        raise RuntimeFailure("model_identity_missing")

    async def agent_http(self, recipe: dict, task: str, job_id: str, *, fence: str | None = None) -> dict:
        self.require_model_adapter(recipe.get("model", {}))
        if recipe.get("model", {}).get("identity_protocol") == OPERATOR_PEER:
            raise RuntimeFailure("model_identity_protocol_unsupported")
        harness = recipe["harness"]
        native_external = native_codex_responses_external(recipe)
        guarded = fenced_harness(harness)
        witness = native_dispatch_scope.get() if native_external or guarded else None
        if (native_external or guarded) and (witness is None or witness.job_id != job_id):
            witness = NativeDispatchWitness(job_id)
        endpoint = harness.get("endpoint")
        if not endpoint:
            raise RuntimeFailure("agent_endpoint_missing")
        if harness.get("tls_trust") and not pinned_harness_urls(harness):
            raise RuntimeFailure("upstream_protocol_error")
        verify = harness_verify(harness)
        payload = {"task_id": job_id, "agent_id": recipe["agent"]["id"],
                   "configuration_revision": recipe["generation"], "input": {"task": task}}
        headers = {**token_headers(harness), "Idempotency-Key": job_id}
        if guarded:
            try:
                headers[PROOF_HEADER] = attempt_proof(fence, payload)
            except ValueError:
                raise RuntimeFailure("authorization_revoked") from None
        try:
            result = await self.request_json("POST", endpoint, payload=payload, headers=headers,
                timeout=int(recipe["grant"].get("timeout_seconds", 300)),
                verify=verify, native_dispatch=witness)
            if native_external:
                # Preserve the exact fixed Responses harness result contract;
                # an arbitrary successful HTTP dictionary is not a completion.
                expected = {"kind", "answer", "agent_id", "model_id", "generation", "isolation"}
                if (set(result) != expected or result["kind"] != "native-codex-result"
                        or result["agent_id"] != recipe["agent"]["id"]
                        or result["model_id"] != recipe["model"]["id"]
                        or result["generation"] != recipe["generation"]
                        or result["isolation"] != "separate harness service"
                        or not isinstance(result["answer"], str) or not result["answer"].strip()
                        or len(result["answer"].encode("utf-8")) > 4 * 1024 * 1024):
                    raise RuntimeFailure("native_result_invalid")
        except RuntimeFailure as exc:
            if (witness is not None and witness.dispatched
                    or exc.retryable and not harness.get("idempotent", False)):
                raise RuntimeFailure("external_execution_uncertain", False) from None
            raise
        except asyncio.CancelledError:
            cancel_endpoint = harness.get("cancel_endpoint")
            dispatched = witness is not None and witness.dispatched
            if cancel_endpoint and (witness is None or dispatched):
                # This is best-effort remote cancellation. Release authorization is
                # checked locally even when a disconnected runtime cannot be stopped.
                try:
                    async with self.client(timeout=5, verify=verify) as client:
                        await client.post(cancel_endpoint, json={"task_id": job_id, "agent_id": recipe["agent"]["id"], "configuration_revision": recipe["generation"]}, headers=token_headers(harness))
                except Exception:
                    pass
            if dispatched:
                raise RuntimeFailure("external_execution_uncertain") from None
            raise
        except Exception:
            if witness is not None and witness.dispatched:
                raise RuntimeFailure("external_execution_uncertain") from None
            raise
        return {"kind": "external-agent-result", "agent_id": recipe["agent"]["id"], "generation": recipe["generation"], "result": result}

    def tool_schema(self, tool: dict) -> dict:
        operations = tool.get("allowed_operations", [])
        # Advertise exactly what execution accepts: Kubernetes reads take no arguments
        # because configuration fixes the namespace and resource paths.
        arguments = {"type": "object", "maxProperties": 0, "description": "Must be empty; the namespace is fixed by configuration."} if tool["kind"] == "kubernetes-read" else {"type": "object", "additionalProperties": True}
        return {"type": "function", "function": {"name": tool["id"], "description": tool.get("description", "Read scoped operational information using an approved operation."), "parameters": {"type": "object", "properties": {"operation": {"type": "string", "enum": operations}, "arguments": arguments}, "required": ["operation"], "additionalProperties": False}}}

    async def _peer_witness(self, binding: dict) -> dict:
        require_authorization(self.authorization_check)
        if self.operator_peer_witness_resolver is None:
            raise RuntimeFailure("model_identity_unpinned")
        try:
            observation = await self.operator_peer_witness_resolver.resolve(copy.deepcopy(binding))
        except Exception:
            raise RuntimeFailure("model_identity_unpinned") from None
        require_authorization(self.authorization_check)
        try:
            return witness_identity(binding, observation, time.time())
        except PeerIdentityError as exc:
            raise RuntimeFailure(exc.code) from None

    async def operator_peer_chat(self, recipe: dict, job_id: str, fence: str | None,
                                 payload: dict, previous_identity: dict | None) -> tuple[dict, dict]:
        model = recipe["model"]
        try:
            destinations = [item for item in recipe["destinations"] if item["id"] == model.get("destination")]
            if (len(destinations) != 1 or recipe["harness"]["kind"] != "tool-agent"
                    or recipe["mode"] not in {"development", "enforced"}
                    or not isinstance(recipe.get("input_class"), str) or not recipe["input_class"]
                    or payload.get("model") != model.get("model") or payload.get("stream") is not False):
                raise PeerIdentityError("model_identity_protocol_unsupported")
            destination = destinations[0]
            catalog_url, chat_url = peer_urls(model, destination)
        except (PeerIdentityError, KeyError, TypeError) as exc:
            raise RuntimeFailure(getattr(exc, "code", "model_identity_protocol_unsupported")) from None
        verify, pin = operator_peer_trust(model)
        if previous_identity is not None and previous_identity["tls_anchor_sha256"] != pin:
            raise RuntimeFailure("model_identity_mismatch")
        enforced = recipe["mode"] == "enforced"
        binding = None
        if enforced:
            if self.operator_peer_witness_resolver is None or self.authorization_check is None:
                raise RuntimeFailure("model_identity_unpinned")
            try:
                binding = witness_binding(recipe, destination, job_id, fence, pin)
            except PeerIdentityError as exc:
                raise RuntimeFailure(exc.code) from None
        headers = {**token_headers(model), "User-Agent": "sovite-platform/tool-agent"}
        if enforced:
            # The signed HTTP witness transport has its own credential. A
            # generic trusted resolver may use a different auth mechanism.
            distinct = getattr(self.operator_peer_witness_resolver, "require_distinct_peer_token", None)
            if distinct is not None:
                try:
                    distinct(headers["Authorization"].removeprefix("Bearer "))
                except Exception:
                    raise RuntimeFailure("model_identity_unpinned") from None
        catalog = await self.request_json("GET", catalog_url, headers=headers, timeout=15, verify=verify, strict_peer=True)
        try:
            identity = {**catalog_identity(model, catalog), "tls_anchor_sha256": pin}
        except PeerIdentityError as exc:
            raise RuntimeFailure(exc.code) from None
        before = None
        if enforced:
            before = await self._peer_witness(binding)
            if previous_identity is not None and not same_runtime(previous_identity["owner_runtime_witness"], before):
                raise RuntimeFailure("model_identity_mismatch")
        result = await self.request_json("POST", chat_url, payload=payload, headers=headers,
                                         timeout=int(model.get("timeout_seconds", 120)), verify=verify, strict_peer=True,
                                         peer_digest=model["digest"], peer_valid_until=before["expires_at"] if before else None)
        if result.get("model") != model["model"]:
            raise RuntimeFailure("model_identity_mismatch")
        if enforced:
            after = await self._peer_witness(binding)
            if not same_runtime(before, after):
                raise RuntimeFailure("model_identity_mismatch")
            identity.update(status=OWNER_ASSURANCE, owner_runtime_witness=after, artifact_digest_attested=True)
        require_authorization(self.authorization_check)
        if enforced and time.time() >= identity["owner_runtime_witness"]["expires_at"]:
            raise RuntimeFailure("model_identity_unpinned")
        return result, identity

    async def tool_agent(self, recipe: dict, task: str, job_id: str, *, fence: str | None = None) -> dict:
        agent, model = recipe["agent"], recipe["model"]
        self.require_model_adapter(model)
        tools = {tool["id"]: tool for tool in recipe.get("tools", [])}
        messages: list[dict] = [{"role": "system", "content": agent.get("instructions", "Complete the task using only approved tools. Report uncertainty and cite observed evidence.")}, {"role": "user", "content": task}]
        trace: list[dict] = []
        peer_identity = None
        for step in range(min(int(agent.get("max_steps", 8)), 20)):
            payload: dict = {"model": model["model"], "messages": messages, "stream": False}
            if tools:
                payload["tools"] = [self.tool_schema(tool) for tool in tools.values()]
            parameters = model.get("parameters", {})
            finish_reason = None
            if model["adapter"] == "ollama":
                payload["options"] = {k: v for k, v in parameters.items() if k in {"temperature", "num_ctx", "num_predict", "seed", "top_p", "top_k"}}
                if "think" in parameters:
                    payload["think"] = parameters["think"]
                result = await self.request_json("POST", endpoint_url(model["endpoint"], "/api/chat"), payload=payload, headers=token_headers(model), timeout=int(model.get("timeout_seconds", 120)), verify=model_verify(model))
                message = result.get("message")
                finish_reason = result.get("done_reason")
            elif model["adapter"] in {"openai-compatible", "opencode-go"}:
                if model.get("wire_api", "chat") != "chat":
                    raise RuntimeFailure("tool_agent_requires_chat_api")
                if self._gateway_inference is not None and "reasoning_effort" in parameters:
                    raise RuntimeFailure("unsupported_model_adapter")
                payload.update({k: v for k, v in parameters.items() if k in {"temperature", "max_tokens", "top_p", "seed", "reasoning_effort"}})
                headers = {**token_headers(model), "User-Agent": "sovite-platform/tool-agent"}
                if model["adapter"] == "opencode-go":
                    await self.verify_model_identity(model, recipe.get("mode") == "enforced")
                    headers.update({"x-opencode-session": job_id, "User-Agent": "sovite-platform/opencode-go"})
                    payload["store"] = False
                if self._gateway_inference is not None:
                    result = await self._gateway_inference.chat(
                        model, payload, authorization_check=self.authorization_check,
                    )
                elif model.get("identity_protocol") == OPERATOR_PEER:
                    result, peer_identity = await self.operator_peer_chat(recipe, job_id, fence, payload, peer_identity)
                else:
                    result = await self.request_json("POST", endpoint_url(model["endpoint"], "/chat/completions"), payload=payload, headers=headers, timeout=int(model.get("timeout_seconds", 120)), verify=model_verify(model))
                if model["adapter"] == "opencode-go" and result.get("model") != model["model"]:
                    raise RuntimeFailure("model_identity_mismatch")
                choices = result.get("choices", [])
                message = choices[0].get("message") if choices and isinstance(choices[0], dict) else None
                finish_reason = choices[0].get("finish_reason") if choices and isinstance(choices[0], dict) else None
            else:
                raise RuntimeFailure("unsupported_model_adapter")
            if not isinstance(message, dict):
                raise RuntimeFailure("model_protocol_error")
            if finish_reason == "length":
                raise RuntimeFailure("model_output_truncated")
            if finish_reason == "content_filter":
                raise RuntimeFailure("model_output_filtered")
            calls = message.get("tool_calls", [])
            if not isinstance(calls, list) or len(calls) > 8:
                raise RuntimeFailure("invalid_tool_calls")
            if not calls:
                content = message.get("content")
                if not isinstance(content, str):
                    raise RuntimeFailure("model_protocol_error")
                if not content.strip():
                    raise RuntimeFailure("model_empty_result")
                response = {"kind": "agent-result", "finish_reason": finish_reason, "answer": content, "trace": trace, "model_id": model["id"], "agent_id": agent["id"], "generation": recipe["generation"], "steps": step + 1}
                if peer_identity is not None:
                    response["model_identity"] = {**peer_identity, "verified_requests": step + 1}
                return response
            messages.append({"role": "assistant", "content": message.get("content", ""), "tool_calls": calls})
            for index, call in enumerate(calls):
                function = call.get("function", {}) if isinstance(call, dict) else {}
                name = function.get("name")
                if name not in tools:
                    raise RuntimeFailure("undeclared_tool_requested")
                arguments = function.get("arguments", {})
                if isinstance(arguments, str):
                    try:
                        arguments = json.loads(arguments)
                    except json.JSONDecodeError:
                        arguments = None
                if not isinstance(arguments, dict) or set(arguments) - {"operation", "arguments"} or (tools[name]["kind"] == "kubernetes-read" and arguments.get("arguments")):
                    # Malformed calls are never executed; the model sees the expected shape and may
                    # correct itself within the step limit. Undeclared tools and denied operations stay fatal.
                    output = {"error": "invalid_tool_arguments", "expected": {"operation": tools[name].get("allowed_operations", []), "arguments": {}}}
                    if tools[name]["kind"] == "kubernetes-read":
                        output["hint"] = "Pass no arguments; the namespace is fixed by configuration."
                    trace.append({"tool": name, "operation": None, "result": output})
                else:
                    output = await self.execute_tool(tools[name], arguments, f"{job_id}:{step}:{index}")
                    trace.append({"tool": name, "operation": arguments.get("operation"), "result": output})
                tool_message: dict = {"role": "tool", "content": json.dumps(output, ensure_ascii=False), "name": name}
                if call.get("id"):
                    tool_message["tool_call_id"] = call["id"]
                messages.append(tool_message)
        raise RuntimeFailure("step_limit_reached")

    async def execute_tool(self, tool: dict, call: dict, invocation_id: str) -> dict:
        operation, arguments = call.get("operation"), call.get("arguments", {})
        if operation not in tool.get("allowed_operations", []) or not isinstance(arguments, dict):
            raise RuntimeFailure("tool_operation_denied")
        if tool["kind"] == "http-json":
            return await self.request_json("POST", tool["endpoint"], payload={"operation": operation, "arguments": arguments}, headers={**token_headers(tool), "Idempotency-Key": invocation_id}, timeout=int(tool.get("timeout_seconds", 30)))
        if tool["kind"] != "kubernetes-read":
            raise RuntimeFailure("unsupported_tool")
        # These paths are selected by trusted configuration. The model cannot choose
        # an arbitrary URL, API resource, namespace, HTTP verb, or service-account token.
        namespace = tool.get("namespace", "default")
        ns = quote(namespace, safe="")
        paths = {"list-pods": f"/api/v1/namespaces/{ns}/pods", "list-events": f"/api/v1/namespaces/{ns}/events", "list-services": f"/api/v1/namespaces/{ns}/services", "list-deployments": f"/apis/apps/v1/namespaces/{ns}/deployments"}
        if operation not in paths or arguments:
            raise RuntimeFailure("tool_operation_denied")
        token = os.environ.get(tool.get("api_key_env", "SOVITE_KUBERNETES_TOKEN"))
        if not token:
            try:
                token = Path(tool.get("token_file", "/var/run/secrets/kubernetes.io/serviceaccount/token")).read_text().strip()
            except OSError:
                raise RuntimeFailure("tool_credential_missing") from None
        ca = tool.get("ca_file", "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt")
        verify = ssl.create_default_context(cafile=ca) if Path(ca).exists() else True
        return await self.request_json("GET", tool.get("endpoint", "https://kubernetes.default.svc").rstrip("/") + paths[operation], headers={"Authorization": "Bearer " + token}, timeout=int(tool.get("timeout_seconds", 30)), verify=verify)


    @staticmethod
    def native_environment(work: Path, native_home: Path) -> dict[str, str]:
        native_home.mkdir(parents=True, exist_ok=True)
        env = {"PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
               "HOME": str(native_home), "LANG": "C.UTF-8", "TMPDIR": str(work)}
        for name, leaf in (("XDG_CONFIG_HOME", "config"), ("XDG_DATA_HOME", "data"),
                           ("XDG_STATE_HOME", "state"), ("XDG_CACHE_HOME", "cache")):
            path = native_home / leaf
            path.mkdir(parents=True, exist_ok=True)
            env[name] = str(path)
        return env

    async def native_process(self, command: list[str], *, cwd: str | Path,
                             env: dict[str, str], prompt: str, capture: bool = True) -> bytes:
        require_authorization(self.authorization_check)
        try:
            process = await asyncio.create_subprocess_exec(
                *command, cwd=cwd, env=env, stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE if capture else asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL, start_new_session=True)
        except (OSError, ValueError):
            raise RuntimeFailure("native_runtime_unavailable") from None

        async def terminate():
            # A leader exit is not evidence that its owned process group is empty.
            with contextlib.suppress(ProcessLookupError):
                os.killpg(process.pid, signal.SIGTERM)
            try:
                await asyncio.wait_for(process.wait(), 3)
            except asyncio.TimeoutError:
                pass
            finally:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(process.pid, signal.SIGKILL)
            await process.wait()

        async def send():
            try:
                process.stdin.write(prompt.encode())
                await process.stdin.drain()
            except (BrokenPipeError, ConnectionResetError):
                pass
            finally:
                process.stdin.close()

        async def receive():
            if not capture:
                return b""
            output = bytearray()
            while chunk := await process.stdout.read(65536):
                output.extend(chunk)
                if len(output) > 4 * 1024 * 1024:
                    raise RuntimeFailure("native_result_too_large")
            return bytes(output)

        streams = [asyncio.create_task(send()), asyncio.create_task(receive())]
        try:
            _, output = await asyncio.gather(*streams)
            await process.wait()
            if process.returncode:
                raise RuntimeFailure("native_runtime_failed")
            if self.close_native_group:
                # The leader can exit successfully after launching a child
                # with detached stdio. No member may outlive this invocation.
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(process.pid, signal.SIGKILL)
            return output
        except BaseException:
            for stream in streams:
                stream.cancel()
            await asyncio.gather(*streams, return_exceptions=True)
            await terminate()
            raise

    @staticmethod
    def native_result(recipe: dict, answer: str, kind: str, identity: dict, isolated: bool) -> dict:
        if not isinstance(answer, str) or not answer.strip():
            raise RuntimeFailure("native_empty_result")
        return {"kind": kind + "-result", "answer": answer, "agent_id": recipe["agent"]["id"],
                "model_id": recipe["model"]["id"], "generation": recipe["generation"],
                "model_identity": identity,
                "isolation": "separate harness service" if isolated else "development process boundary; not a production security isolation claim"}

    async def run_native(self, recipe: dict, task: str, job_id: str, *, isolated: bool = False) -> dict:
        kind = native_harness_kind(recipe["harness"])
        if kind == "native-codex":
            if recipe["model"]["adapter"] == "codex-subscription":
                return await self.native_codex_subscription(recipe, task, job_id, isolated=isolated)
            return await self.native_codex(recipe, task, job_id, isolated=isolated)
        if kind == "native-claude":
            return await self.native_claude(recipe, task, job_id, isolated=isolated)
        if kind == "native-opencode":
            return await self.native_opencode(recipe, task, job_id, isolated=isolated)
        raise RuntimeFailure("unsupported_harness")

    def native_subscription_guard(self, recipe: dict, adapter: str, isolated: bool):
        if recipe["model"]["adapter"] != adapter:
            raise RuntimeFailure("native_provider_mismatch")
        self.require_model_adapter(recipe["model"])
        if recipe.get("tools"):
            raise RuntimeFailure("native_tools_unsupported")
        if recipe.get("mode", "development") == "enforced" and not isolated:
            raise RuntimeFailure("native_process_requires_external_isolation")

    async def launch_coordinator(self, recipe, task, work, prefix, credential):
        """Run one tool-enabled subscription CLI inside the supplied attempt boundary."""
        from .policy import COORDINATORS, check_coordinator
        harness, model = recipe["harness"], recipe["model"]
        check_coordinator(recipe.get("mode"), harness)
        kind = COORDINATORS[harness["kind"]]
        self.native_subscription_guard(recipe, kind.removeprefix("native-") + "-subscription", False)
        await self.verify_model_identity(model)
        env = dict(HOME="/home/session", TMPDIR="/tmp", LANG="C.UTF-8",
                   PATH="/runtime:/usr/local/bin:/usr/bin:/bin", GIT_CONFIG_NOSYSTEM="1",
                   GIT_CONFIG_GLOBAL="/dev/null", GIT_TERMINAL_PROMPT="0", GIT_ALLOW_PROTOCOL="",
                   GIT_AUTHOR_NAME="Sovite", GIT_COMMITTER_NAME="Sovite",
                   GIT_AUTHOR_EMAIL="session@example.invalid", GIT_COMMITTER_EMAIL="session@example.invalid")
        instructions = (recipe["agent"].get("instructions", "") +
                        "\nCommit on the current session branch. Do not push or contact a forge. "
                        "Allowed paths: " + json.dumps(harness["repository"]["allowed_areas"]))
        env.update(HTTPS_PROXY="http://127.0.0.1:18080", https_proxy="http://127.0.0.1:18080")
        command = [*prefix, "/runtime/python3", "-IS", "/runtime/proxy.py", "/runtime/cli"]
        if kind == "native-codex":
            env["CODEX_HOME"] = "/home/session/.codex"
            command += ["exec", "--json", "--sandbox", "workspace-write", "--add-dir", "/work/.git",
                        "--model", model["model"], "-c", 'model_provider="openai"',
                        "-c", 'forced_login_method="chatgpt"', "-c", 'cli_auth_credentials_store="file"',
                        "-c", "features.shell_tool=true", "-c", 'web_search="disabled"',
                        "-c", "features.hooks=false", "-c", "features.apps=false"]
            effort = model.get("parameters", {}).get("reasoning_effort")
            if effort is not None:
                command += ["-c", "model_reasoning_effort=" + json.dumps(effort)]
            await self.native_process([*command, "-"], cwd=work, env=env,
                                      prompt=instructions + "\n\n" + task, capture=False)
            return
        env.update(CLAUDE_CODE_OAUTH_TOKEN=credential,
                   CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1", CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST="1")
        tools = "Read,Glob,Grep,Edit,Write,Bash"
        command += ["--print", "--output-format", "json", "--model", model["model"],
                    "--tools", tools, "--allowedTools", tools, "--permission-mode", "dontAsk",
                    "--strict-mcp-config", "--mcp-config", '{"mcpServers":{}}',
                    "--setting-sources", "", "--no-session-persistence", "--append-system-prompt", instructions]
        raw = await self.native_process(command, cwd=work, env=env, prompt=task)
        try:
            result = json.loads(raw)
        except (ValueError, UnicodeDecodeError):
            raise RuntimeFailure("native_protocol_error") from None
        if not isinstance(result, dict) or result.get("is_error") or result.get("subtype") != "success":
            raise RuntimeFailure("native_runtime_failed")

    async def native_codex_subscription(self, recipe: dict, task: str, job_id: str, *, isolated: bool = False) -> dict:
        self.native_subscription_guard(recipe, "codex-subscription", isolated)
        harness, model = recipe["harness"], recipe["model"]
        identity = await self.verify_model_identity(model, recipe.get("mode") == "enforced")
        home_root = os.environ.get("SOVITE_NATIVE_HOME_ROOT")
        with tempfile.TemporaryDirectory(prefix="sovite-native-") as directory, \
                tempfile.TemporaryDirectory(prefix="sovite-native-home-", dir=home_root) if home_root else contextlib.nullcontext(None) as separate_home:
            work = Path(directory)
            home = Path(separate_home) if separate_home else work / "home"
            env = self.native_environment(work, home)
            codex_home = home / ".codex"
            codex_home.mkdir()
            env["CODEX_HOME"] = str(codex_home)
            result_path = work / "result.txt"
            command = [harness.get("executable", "codex"), "exec", "--json", "--skip-git-repo-check",
                       "--sandbox", "read-only", "--output-last-message", str(result_path), "--model", model["model"]]
            settings = {
                "model_provider": "openai", "forced_login_method": "chatgpt", "cli_auth_credentials_store": "file",
                "history.persistence": "none", "web_search": "disabled", "features.shell_tool": False,
                "tools.view_image": False, "features.apps": False, "apps._default.enabled": False,
                "agents.enabled": False, "features.multi_agent": False, "features.hooks": False,
                "features.remote_plugin": False, "features.skill_mcp_dependency_install": False,
                "features.memories": False, "project_doc_max_bytes": 0, "analytics.enabled": False,
                "check_for_update_on_startup": False, "feedback.enabled": False}
            effort = model.get("parameters", {}).get("reasoning_effort")
            if effort is not None:
                settings["model_reasoning_effort"] = effort
            for key, value in settings.items():
                command += ["-c", key + "=" + json.dumps(value)]
            command.append("-")
            with codex_subscription_auth(harness, codex_home):
                await self.native_process(command, cwd=work, env=env,
                    prompt=recipe["agent"].get("instructions", "") + "\n\n" + task, capture=False)
            try:
                if result_path.stat().st_size > 4 * 1024 * 1024:
                    raise RuntimeFailure("native_result_too_large")
                answer = result_path.read_text()
            except (OSError, UnicodeDecodeError):
                raise RuntimeFailure("native_result_missing") from None
            return self.native_result(recipe, answer, "native-codex", identity, isolated)

    async def native_claude(self, recipe: dict, task: str, job_id: str, *, isolated: bool = False) -> dict:
        self.native_subscription_guard(recipe, "claude-subscription", isolated)
        harness, model = recipe["harness"], recipe["model"]
        identity = await self.verify_model_identity(model, recipe.get("mode") == "enforced")
        token = subscription_token(harness)
        with tempfile.TemporaryDirectory(prefix="sovite-native-") as directory:
            work = Path(directory)
            env = self.native_environment(work, work / "home")
            # --bare (CLAUDE_CODE_SIMPLE) ignores subscription OAuth. Safe mode
            # disables customizations while restricted mode also blocks plugin LSP.
            env.update(CLAUDE_CODE_OAUTH_TOKEN=token, CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1",
                       CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST="1", CLAUDE_CODE_DISABLE_AUTO_MEMORY="1",
                       GIT_CEILING_DIRECTORIES=str(work.parent),
                       CLAUDE_CODE_TMPDIR=str(work), CLAUDE_CONFIG_DIR=str(work / "claude-config"))
            command = [harness.get("executable", "claude"), "--print", "--safe-mode", "--restricted",
                       "--disable-slash-commands", "--output-format", "json",
                       "--model", model["model"], "--tools", "", "--disallowedTools", "mcp__*",
                       "--strict-mcp-config", "--mcp-config", '{"mcpServers":{}}',
                       "--setting-sources", "", "--no-session-persistence", "--system-prompt-snapshot", "off",
                       "--system-prompt", recipe["agent"].get("instructions", "")]
            raw = await self.native_process(command, cwd=work, env=env, prompt=task)
            try:
                result = json.loads(raw)
            except (ValueError, UnicodeDecodeError):
                raise RuntimeFailure("native_protocol_error") from None
            if not isinstance(result, dict) or result.get("is_error") or result.get("subtype") != "success":
                raise RuntimeFailure("native_runtime_failed")
            return self.native_result(recipe, result.get("result"), "native-claude", identity, isolated)

    async def native_opencode(self, recipe: dict, task: str, job_id: str, *, isolated: bool = False) -> dict:
        self.native_subscription_guard(recipe, "opencode-go", isolated)
        harness, model = recipe["harness"], recipe["model"]
        identity = await self.verify_model_identity(model, recipe.get("mode") == "enforced")
        credential = token_headers(model)["Authorization"].removeprefix("Bearer ")
        selection = "opencode-go/" + model["model"]
        deny = [{"action": "*", "resource": "*", "effect": "deny"}]
        config = {
            "model": selection,
            "providers": {"opencode-go": {
                "settings": {"baseURL": GO_ENDPOINT, "apiKey": "{env:SOVITE_GO_CREDENTIAL}"},
                "headers": {"x-opencode-session": job_id, "User-Agent": "sovite-platform/opencode-go"},
                "models": {model["model"]: {"modelID": model["model"], "name": model["model"]}}}},
            "agents": {"sovite": {"mode": "primary", "model": selection,
                                    "system": recipe["agent"].get("instructions", ""), "permissions": deny},
                       **{name: {"model": selection, "permissions": deny}
                          for name in ("title", "summary", "compaction")}},
            "policies": [{"action": "provider.use", "resource": "*", "effect": "deny"},
                         {"action": "provider.use", "resource": "opencode-go", "effect": "allow"},
                         {"action": "tool.use", "resource": "*", "effect": "deny"},
                         {"action": "integration.use", "resource": "*", "effect": "deny"}],
            "default_agent": "sovite", "permissions": deny, "mcp": {"servers": {}},
            "plugins": [], "instructions": [], "skills": [], "update": "disable",
            "snapshots": False, "share": "disabled", "warming": False, "compaction": {"auto": False}}
        with tempfile.TemporaryDirectory(prefix="sovite-native-") as directory:
            work = Path(directory)
            env = self.native_environment(work, work / "home")
            env.update(SOVITE_GO_CREDENTIAL=credential, OPENCODE_CONFIG_CONTENT=json.dumps(config),
                       OPENCODE_DISABLE_DEFAULT_PLUGINS="1", OPENCODE_DISABLE_LSP_DOWNLOAD="1",
                       OPENCODE_DISABLE_CLAUDE_CODE="1", OPENCODE_DISABLE_PROJECT_CONFIG="1",
                       OPENCODE_DISABLE_MODELS_FETCH="1", OPENCODE_DISABLE_AUTOCOMPACT="1")
            command = [harness.get("executable", "opencode"), "run", "--standalone", "--format", "json",
                       "--model", selection, "--agent", "sovite"]
            raw = await self.native_process(command, cwd=work, env=env, prompt=task)
            pieces, finished = [], False
            try:
                for line in raw.splitlines():
                    event = json.loads(line)
                    if not isinstance(event, dict) or event.get("type") == "error":
                        raise RuntimeFailure("native_runtime_failed")
                    if event.get("type") == "text":
                        part = event.get("part", {})
                        if not isinstance(part, dict) or not isinstance(part.get("text"), str):
                            raise RuntimeFailure("native_protocol_error")
                        pieces.append(part["text"])
                    elif event.get("type") == "step_finish":
                        part = event.get("part", {})
                        if not isinstance(part, dict) or part.get("reason") != "stop":
                            raise RuntimeFailure("native_incomplete_result")
                        finished = True
            except (ValueError, UnicodeDecodeError):
                raise RuntimeFailure("native_protocol_error") from None
            if not finished:
                raise RuntimeFailure("native_incomplete_result")
            return self.native_result(recipe, "".join(pieces), "native-opencode", identity, isolated)


    async def native_codex(self, recipe: dict, task: str, job_id: str, *, isolated: bool = False) -> dict:
        if recipe['model']['adapter']=='opencode-go':
            # The operated Go path is the fixed, per-call-budgeted native VM
            # bridge. This older direct CLI adapter cannot supply that owner
            # context and must not create a bypass around it.
            raise RuntimeFailure('native_go_requires_repository_runtime')
        harness, model = recipe["harness"], recipe["model"]
        self.require_model_adapter(model)
        if model["adapter"] != "openai-compatible" or model.get("wire_api") != "responses":
            raise RuntimeFailure("codex_requires_responses_provider")
        # Inline native execution is supported only in the explicit development
        # profile. Production native runtimes belong in separately provisioned pods.
        if recipe.get("mode", "development") == "enforced" and not isolated:
            raise RuntimeFailure("native_process_requires_external_isolation")
        await self.verify_model_identity(model, recipe.get("mode") == "enforced")
        source_workspace = os.environ.get("SOVITE_NATIVE_WORKSPACE") if isolated else None
        if source_workspace and not Path(source_workspace).is_dir():
            raise RuntimeFailure("native_workspace_missing")
        # Codex refuses to install its sandbox helpers under the temporary directory, so
        # its home can live under a separate root; without one, its sandbox cannot start.
        home_root = os.environ.get("SOVITE_NATIVE_HOME_ROOT")
        with tempfile.TemporaryDirectory(prefix="sovite-native-") as work, \
                tempfile.TemporaryDirectory(prefix="sovite-native-home-", dir=home_root) if home_root else contextlib.nullcontext(None) as separate_home:
            result_path = str(Path(work) / "result.txt")
            native_home = Path(separate_home) if separate_home else Path(work) / "home"
            native_home.mkdir(exist_ok=True)
            catalog_path = native_codex_catalog(model, native_home)
            env = {"PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"), "HOME": str(native_home), "LANG": "C.UTF-8", "TMPDIR": work}
            trust = model_trust_path(model)
            if trust:
                env["CODEX_CA_CERTIFICATE"] = str(trust)
            executable = harness.get("executable", "codex")
            # Check the stream protocol version before introducing any provider
            # credential into the subprocess environment. This is a version
            # compatibility guard, not binary attestation.
            version = await self.native_process([executable, "--version"], cwd=work, env=env, prompt="")
            if version.strip() != CLI_VERSION.encode("ascii"):
                raise RuntimeFailure("native_event_version_mismatch")
            auth_env = model.get("api_key_env")
            if auth_env:
                token_headers(model)  # Validate presence before launching.
                env[auth_env] = os.environ[auth_env]
            command = [executable, "exec", "--json", "--skip-git-repo-check", "--sandbox", "read-only", "--output-last-message", result_path,
                "-c", 'model_provider="sovite"', "-c", "model=" + json.dumps(model["model"]),
                "-c", 'model_providers.sovite.name="Sovite configured provider"',
                "-c", "model_providers.sovite.base_url=" + json.dumps(model["endpoint"]),
                "-c", 'model_providers.sovite.wire_api="responses"',
                "-c", "model_catalog_json=" + json.dumps(str(catalog_path)),
                # The native service has no Internet path; an offered search tool only costs model turns.
                "-c", 'web_search="disabled"']
            if auth_env:
                command += ["-c", "model_providers.sovite.env_key=" + json.dumps(auth_env)]
            reasoning_effort = model.get("parameters", {}).get("reasoning_effort")
            if reasoning_effort is not None:
                command += ["-c", "model_reasoning_effort=" + json.dumps(reasoning_effort)]
            command.append("-")
            try:
                raw = await self.native_process(command, cwd=source_workspace or work, env=env,
                    prompt=recipe["agent"].get("instructions", "") + "\n\n" + task)
                # Upstream writes exact message bytes, not a newline-framed
                # record. Do not normalize CR/LF before comparing it to JSONL.
                fd = os.open(result_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                with os.fdopen(fd, "rb") as result_file:
                    st = os.fstat(result_file.fileno())
                    if not stat.S_ISREG(st.st_mode) or st.st_size > 4 * 1024 * 1024:
                        raise RuntimeFailure("native_result_invalid")
                    result_bytes = result_file.read(4 * 1024 * 1024 + 1)
                if len(result_bytes) > 4 * 1024 * 1024:
                    raise RuntimeFailure("native_result_too_large")
                answer = result_bytes.decode("utf-8")
                if not answer.strip():
                    raise RuntimeFailure("native_empty_result")
                receipt = parse_receipt(raw, answer)
            except (RuntimeFailure, NativeEventProtocolError, OSError, UnicodeDecodeError, asyncio.CancelledError):
                # A launched subprocess may have had an effect even if its
                # capture/result/cancellation cannot establish a valid receipt.
                # A conservative terminal uncertainty is non-replayable; no
                # raw parser, runtime or subprocess diagnostics leave this path.
                raise RuntimeFailure("external_execution_uncertain") from None
            # Existing service log transport; never attach events, commands,
            # stdout, task IDs or content-bearing hashes to the public result.
            # This supplies evidence of observed events, not a proof of effects.
            receipt["configuration_digest"] = hashlib.sha256(recipe["generation"].encode()).hexdigest()
            logging.getLogger("uvicorn.error.sovite.native_event_receipt").info(
                "native_event_receipt %s", json.dumps(receipt, sort_keys=True))
            return {"kind": "native-codex-result", "answer": answer, "agent_id": recipe["agent"]["id"], "model_id": model["id"], "generation": recipe["generation"], "isolation": "separate harness service" if isolated else "development process boundary; not a production security isolation claim"}
