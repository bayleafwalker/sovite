"""Disposable exact Garage 2.5 tests, real owner DB, and bounded wire faults."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from dataclasses import replace
import asyncio
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import subprocess
import tempfile
import time

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError
from fastapi.testclient import TestClient
import httpx
import pytest
from sqlalchemy import select

from sovite.api import create_app
from sovite.castle_client import CastleOwnerPermitClient, CastleSupervisorClient
from sovite.castle_recipient import create_recipient_app
from sovite.db import Job, MetadataRow
from sovite.interactive_sessions import InteractiveSessionOwner, SessionOwnerError, _session_key
from sovite.keep_owner import KeepScopeOwner, KeepOwnerError, MAX_MATERIAL, _receipt_key
from sovite.keep_s3 import KeepS3ArtifactStore, KeepS3Unavailable, IO_SECONDS
from sovite.service import Platform
from sovite.worker import Worker
from test_castle_recipient import RECIPIENT, OWNER, RecipientTransport, OwnerTransport, post_recipient, wait_for
from test_interactive_sessions import opened, transition
from test_keep_owner import enroll, open_args, issue, CheckpointFixtureBackend, keep_job, castle_keep  # noqa: F401
from test_operator_recipes import installed  # noqa: F401

IMAGE = "dxflrs/garage:v2.5.0@sha256:677e5b758e4425a325b811c425c026bf35a4bf42f7ddbaa773de3f4fd779a5a5"


def docker(*args, check=True, timeout=30):
    try:
        result = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        if check:
            raise RuntimeError(f"Garage fixture Docker {args[0]} timed out") from None
        return None
    if result.returncode:
        if check:
            # Fixture CLI output can contain generated credentials, so never
            # echo its stdout/stderr or arbitrary command arguments.
            raise RuntimeError(f"Garage fixture Docker {args[0]} failed ({result.returncode})")
        return None
    return result.stdout


class GarageFixture:
    def __init__(self, directory):
        self.directory = Path(directory)
        self.container = "sovite-keep-garage-" + secrets.token_hex(6)
        self.network = self.container + "-net"
        self.credentials = {}

    def cli(self, *args, check=True):
        return docker("exec", self.container, "/garage", *args, check=check)

    def start(self):
        config = self.directory / "garage.toml"
        config.write_text(f'''metadata_dir = "/var/lib/garage/meta"
data_dir = "/var/lib/garage/data"
db_engine = "sqlite"
replication_factor = 1
consistency_mode = "consistent"
metadata_fsync = true
data_fsync = true
rpc_bind_addr = "0.0.0.0:3901"
rpc_public_addr = "127.0.0.1:3901"
rpc_secret = "{secrets.token_hex(32)}"
[s3_api]
s3_region = "garage"
api_bind_addr = "0.0.0.0:3900"
root_domain = ".s3.garage.internal"
[admin]
api_bind_addr = "127.0.0.1:3903"
''')
        config.chmod(0o600)
        docker("network", "create", self.network)
        docker("run", "--pull=never", "-d", "--name", self.container, "--network", self.network,
               "--publish", "127.0.0.1::3900", "--mount", f"type=bind,src={config},dst=/etc/garage.toml,readonly",
               "--tmpfs", "/var/lib/garage/meta:rw,nosuid,size=64m", "--tmpfs", "/var/lib/garage/data:rw,nosuid,size=128m", IMAGE)
        assert self.cli("--version").startswith("garage v2.5.0 ")
        for _ in range(50):
            status = self.cli("status", check=False)
            if status and (match := re.search(r"(?m)^([a-f0-9]{16})\s+", status)):
                self.cli("layout", "assign", "-z", "fixture", "-c", "1G", match.group(1))
                self.cli("layout", "apply", "--version", "1")
                break
            time.sleep(0.2)
        else:
            raise RuntimeError("Garage fixture layout unavailable")
        port = docker("port", self.container, "3900/tcp").strip()
        assert re.fullmatch(r"127\.0\.0\.1:[0-9]+", port)
        self.origin = "http://" + port
        for bucket in ("keep-fixture", "keep-other", "result-fixture", "probe-fixture"):
            text = self.cli("key", "create", bucket)
            access = re.search(r"GK[a-f0-9]{24}", text)
            secret = re.search(r"(?im)^Secret key:\s*([a-f0-9]{64})\s*$", text)
            if not access or not secret:
                raise RuntimeError("Unexpected generated Garage key shape")
            secret_file = self.directory / f"{bucket}.json"
            secret_file.write_text(json.dumps({"access_key_id": access.group(), "secret_access_key": secret.group(1)}))
            secret_file.chmod(0o600)
            self.credentials[bucket] = secret_file
            self.cli("bucket", "create", bucket)
            self.cli("bucket", "allow", "--read", "--write", bucket, "--key", bucket)

    def close(self):
        # A Docker CLI timeout can leave the daemon completing removal. Always
        # retry the exact fixture and require successful list observations,
        # rather than interpreting a timed-out inspect as resource absence.
        try:
            for _ in range(3):
                docker("rm", "-f", self.container, check=False, timeout=45)
                names = docker("ps", "-a", "--filter", f"name=^/{self.container}$", "--format", "{{.Names}}")
                if not names.strip():
                    break
            else:
                raise RuntimeError("Failed to remove disposable Garage container")
        finally:
            for _ in range(3):
                docker("network", "rm", self.network, check=False, timeout=30)
                names = docker("network", "ls", "--filter", f"name=^{self.network}$", "--format", "{{.Name}}")
                if not names.strip():
                    break
            else:
                raise RuntimeError("Failed to remove disposable Garage network")

    def client(self, bucket):
        data = json.loads(self.credentials[bucket].read_text())
        return boto3.client("s3", endpoint_url=self.origin, region_name="garage", aws_access_key_id=data["access_key_id"],
                            aws_secret_access_key=data["secret_access_key"], config=Config(signature_version="s3v4",
                            s3={"addressing_style": "path"}, connect_timeout=1, read_timeout=1, retries={"max_attempts": 0}, proxies={}))

    def store(self, bucket="keep-fixture", key=None, **extra):
        return KeepS3ArtifactStore(owner_id="keep-fixture", target_id="target-a", endpoint=self.origin, bucket=bucket,
                                  region="garage", credential_file=self.credentials[key or bucket], loopback_fixture=True, exclusive_writer=True, **extra)


@pytest.fixture(scope="module")
def garage():
    if os.getenv("SOVITE_TEST_KEEP_GARAGE") != "1":
        pytest.skip("Set SOVITE_TEST_KEEP_GARAGE=1 with the exact cached Garage image and disposable Docker access")
    with tempfile.TemporaryDirectory(prefix="sovite-keep-garage-") as directory:
        fixture = GarageFixture(directory)
        try:
            fixture.start()
            yield fixture
        finally:
            fixture.close()


def checksum(body):
    return base64.b64encode(hashlib.sha256(body).digest()).decode()


def key_for(ref):
    return f"keep/{ref['id']}/{ref['sha256'][7:]}.json"


def read_object(client, bucket, key):
    obj = client.get_object(Bucket=bucket, Key=key, ChecksumMode="ENABLED")
    try:
        return obj["Body"].read(), obj["Metadata"], obj.get("ChecksumSHA256")
    finally:
        obj["Body"].close()


def test_exact_garage_conditional_limit_and_key_permissions(garage):
    # Garage 2.5 advertises the header in the S3 request but does not enforce
    # it. Retain the actual limitation; the owner uses verified absence and
    # its exclusive serialized write credential instead.
    probe = garage.client("probe-fixture")
    for value in (b"first", b"second"):
        result = probe.put_object(Bucket="probe-fixture", Key="conditional-probe", Body=value, IfNoneMatch="*",
                                  ChecksumSHA256=checksum(value))
        assert result["ResponseMetadata"]["HTTPStatusCode"] == 200
    assert read_object(probe, "probe-fixture", "conditional-probe")[0] == b"second"
    for source, target in (("keep-fixture", "result-fixture"), ("result-fixture", "keep-fixture")):
        with pytest.raises(ClientError) as err:
            garage.client(source).head_bucket(Bucket=target)
        assert err.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403


def test_garage_exact_checksum_readonly_replay_and_refuse_tamper(garage, monkeypatch):
    store = garage.store()
    client = garage.client("keep-fixture")
    rid = "kr_" + secrets.token_hex(32)
    requests = []
    original = store._request
    def observed(method, *args, **kwargs):
        requests.append(method)
        return original(method, *args, **kwargs)
    monkeypatch.setattr(store, "_request", observed)
    started = time.monotonic()
    sha = store.put_keep(rid, {"fixture": "keep-store"}, max_bytes=4096)
    first_duration = time.monotonic() - started
    key = f"keep/{rid}/{sha}.json"
    body, metadata, evidence = read_object(client, "keep-fixture", key)
    assert metadata == {"sha256": sha} and evidence == checksum(body)
    assert body == store.get_keep(rid, sha, max_bytes=4096)
    assert requests == ["GET", "PUT", "GET", "GET"]
    requests.clear()
    started = time.monotonic()
    assert store.put_keep(rid, {"fixture": "keep-store"}, max_bytes=4096) == sha
    replay_duration = time.monotonic() - started
    assert requests == ["GET"]
    print(f"Garage exact creation + readback {first_duration:.3f}s; read-only replay {replay_duration:.3f}s")
    tampered = b'{"fixture":"tampered"}'
    client.put_object(Bucket="keep-fixture", Key=key, Body=tampered, ContentType="application/json", Metadata={"sha256": sha},
                      ChecksumSHA256=checksum(tampered))
    requests.clear()
    with pytest.raises(KeepS3Unavailable):
        store.put_keep(rid, {"fixture": "keep-store"}, max_bytes=4096)
    assert requests == ["GET"] and read_object(client, "keep-fixture", key)[0] == tampered
    with pytest.raises(KeepS3Unavailable):
        store.get_keep(rid, sha, max_bytes=4096)
    oversized = b"x" * 4097
    oversized_sha = hashlib.sha256(oversized).hexdigest()
    client.put_object(Bucket="keep-fixture", Key=f"keep/{rid}/{oversized_sha}.json", Body=oversized,
                      ContentType="application/json", Metadata={"sha256": oversized_sha}, ChecksumSHA256=checksum(oversized))
    with pytest.raises(KeepS3Unavailable):
        store.get_keep(rid, oversized_sha, max_bytes=4096)
    with pytest.raises(ValueError):
        store.get_keep("../results", sha, max_bytes=4096)
    with pytest.raises(KeepS3Unavailable):
        store.get_keep("kr_" + secrets.token_hex(32), sha, max_bytes=4096)


@pytest.fixture
def s3_owner(installed, garage, monkeypatch):
    source, bundle, _ = installed
    result_credentials = json.loads(garage.credentials["result-fixture"].read_text())
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", result_credentials["access_key_id"])
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", result_credentials["secret_access_key"])
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    monkeypatch.delenv("AWS_SESSION_TOKEN", raising=False)
    monkeypatch.delenv("AWS_SECURITY_TOKEN", raising=False)
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    settings = replace(source.settings, artifact_backend="s3", s3_endpoint=garage.origin, s3_region="garage", s3_bucket="result-fixture")
    platform = Platform(settings)
    try:
        grant = deepcopy(next(g for g in bundle["grants"] if g["id"] == "change-assessment"))
        grant.update(id="keep-c0", input_class="C0", output_class="C0", telemetry_class="C0", receipt_class="C0")
        bundle["grants"].append(grant)
        platform.activate(platform.compile(bundle))
        platform.submit("keep-c0", "C0-job-canary", "operator", "keep-s3-job", is_operator=True, input_class="C0")
        job = Worker(platform).claim()
        assert job is not None
        store = garage.store()
        keep = KeepScopeOwner(platform, owner_id="keep-fixture", target_id="target-a", material_store=store)
        yield platform, job, keep, store
    finally:
        platform.db.engine.dispose()


@pytest.fixture
def garage_castle(s3_owner, monkeypatch, tmp_path):
    platform, job, keep, store = s3_owner
    monkeypatch.setenv("SOVITE_CASTLE_OWNER_TOKEN", OWNER)
    monkeypatch.setenv("SOVITE_CASTLE_RECIPIENT_TOKEN", RECIPIENT)
    rt, ot = RecipientTransport(), OwnerTransport()
    verify = ssl.create_default_context()
    supervisor = CastleSupervisorClient("https://castle.test", RECIPIENT, verify=verify, transport=rt)
    owner = InteractiveSessionOwner(supervisor, keep)
    control = create_app(platform.settings, platform, interactive_session_owner=owner)
    ot.app = control
    permits = CastleOwnerPermitClient("https://owner.test", OWNER, verify=verify, transport=ot)
    recipient = create_recipient_app(directory=tmp_path / "s3-castle-journal", recipient_token=RECIPIENT, owner=permits)
    with TestClient(recipient) as peer, TestClient(control) as api:
        rt.client = peer
        yield platform, job, keep, store, owner, api, rt, ot


def test_actual_s3_keep_castle_and_ordinary_result_isolation(garage_castle, garage, monkeypatch):
    platform, job, keep, store, owner, api, rt, ot = garage_castle
    scope = enroll(keep, job)
    assert scope["material_store_revision"] == store.revision
    for variable, value in {"SOVITE_KEEP_MATERIAL_BACKEND": "s3", "SOVITE_KEEP_OWNER_ID": "keep-fixture",
            "SOVITE_KEEP_TARGET_ID": "target-a", "SOVITE_KEEP_S3_ENDPOINT": garage.origin,
            "SOVITE_KEEP_S3_BUCKET": "keep-fixture", "SOVITE_KEEP_S3_REGION": "garage",
            "SOVITE_KEEP_S3_CREDENTIAL_FILE": str(garage.credentials["keep-fixture"]),
            "SOVITE_KEEP_S3_LOOPBACK_FIXTURE": "1", "SOVITE_KEEP_S3_EXCLUSIVE_WRITER": "1"}.items():
        monkeypatch.setenv(variable, value)
    assert enroll(KeepScopeOwner.from_env(platform), job) == scope
    with monkeypatch.context() as patch:
        patch.delenv("SOVITE_KEEP_S3_EXCLUSIVE_WRITER")
        with pytest.raises(KeepS3Unavailable):
            KeepScopeOwner.from_env(platform)
    # Same bucket/key/CA/origin and owner identity recompose the exact enrollment.
    reopened = KeepScopeOwner(platform, owner_id="keep-fixture", target_id="target-a", material_store=garage.store())
    assert enroll(reopened, job) == scope
    changed = KeepScopeOwner(platform, owner_id="keep-fixture", target_id="target-a", material_store=garage.store("keep-other"))
    with pytest.raises(KeepOwnerError):
        enroll(changed, job)
    with pytest.raises(ValueError):
        KeepScopeOwner(platform, owner_id="keep-fixture", target_id="target-a", material_store=garage.store("result-fixture"))
    with pytest.raises(ValueError):
        KeepScopeOwner(platform, owner_id="keep-fixture", target_id="target-a", material_store=garage.store("keep-fixture", key="result-fixture"))
    active = transition(owner, platform, opened(owner, platform, open_args(job, scope)), "attach")
    assert active["state"] == "active"
    with ThreadPoolExecutor(3) as pool:
        refs = list(pool.map(lambda _: issue(keep, active, "s3-input"), range(3)))
    assert refs[0] == refs[1] == refs[2] == issue(reopened, active, "s3-input")
    ref = refs[0]
    material = json.loads(store.get_keep(ref["id"], ref["sha256"][7:], max_bytes=MAX_MATERIAL))
    assert material["receipt"]["job_attempt"] == job.attempts and material["receipt"]["runtime_attempt_id"] == active["attempt_id"]
    turned = transition(owner, platform, active, "turn", input_receipt=ref)
    assert turned["state"] == "active" and material["body"]["text"] not in json.dumps(turned)
    assert all(material["body"]["text"].encode() not in request for request in ot.checks)
    # Normal result store still publishes and verifies its existing namespace,
    # under its distinct result credential on the exact same Garage service.
    platform.submit("keep-c0", "C0-ordinary-job", "operator", "ordinary-result", is_operator=True, input_class="C0")
    worker = Worker(platform)
    ordinary = worker.claim()
    assert ordinary is not None
    result_key, result_sha = platform.store.put(ordinary.id, {"result": "ordinary-result-fixture"})
    worker.finish(ordinary.id, artifact=(result_key, result_sha), fence=ordinary.execution_fence)
    with platform.db.sessions() as db:
        finished = db.get(Job, ordinary.id)
        assert finished.status == "completed" and finished.artifact_key == result_key
    assert json.loads(platform.store.get(result_key, result_sha))["result"] == "ordinary-result-fixture"
    with pytest.raises(ValueError):
        platform.store.get(key_for(ref), ref["sha256"][7:])
    with pytest.raises(ClientError):
        garage.client("result-fixture").get_object(Bucket="keep-fixture", Key=key_for(ref))
    assert platform.db.verify_audit()["valid"]
    healthy = [entry[1] for entry in ot.observations if entry[0] == 200]
    print(f"Garage + owner permit round trips: {len(healthy)} samples, max={max(healthy):.3f}s")


def test_uncertain_s3_write_intent_exact_retry_and_active_missing_hold(garage_castle, garage, monkeypatch):
    platform, job, keep, store, owner, api, rt, ot = garage_castle
    active = transition(owner, platform, opened(owner, platform, open_args(job, enroll(keep, job))), "attach")
    original = store.put_keep
    attempts = []
    def lost(*args, **kwargs):
        attempts.append("write")
        original(*args, **kwargs)
        raise KeepS3Unavailable("simulated unobserved reply")
    with monkeypatch.context() as patch:
        patch.setattr(store, "put_keep", lost)
        with pytest.raises(KeepOwnerError) as err:
            issue(keep, active, "uncertain")
        assert err.value.code == "keep_receipt_unavailable"
    with platform.db.sessions.begin() as db:
        platform.db.authority_lock(db)
        rows = db.scalars(select(MetadataRow).where(MetadataRow.key.startswith("keep_r_"))).all()
        assert len(rows) == 1 and rows[0].value["state"] == "intent"
        receipt = rows[0].value["receipt"]
        actual = db.get(MetadataRow, _session_key("operator", active["id"])).value
        assert keep.receipt(session=db, scope=actual["binding"]["scope"], receipt_id=receipt["id"]) is None
    requests = []
    original_request = store._request
    def observed(method, *args, **kwargs):
        requests.append(method)
        return original_request(method, *args, **kwargs)
    monkeypatch.setattr(store, "_request", observed)
    ref = issue(keep, active, "uncertain")
    assert ref == {"id": receipt["id"], "sha256": receipt["sha256"]} and "PUT" not in requests
    client = garage.client("keep-fixture")
    client.delete_object(Bucket="keep-fixture", Key=key_for(ref))
    requests.clear()
    with pytest.raises(KeepOwnerError):
        issue(keep, active, "uncertain")
    with pytest.raises(SessionOwnerError):
        transition(owner, platform, active, "turn", input_receipt=ref)
    assert "PUT" not in requests and len(rt.operations) == 1


def test_uncertain_checkpoint_cannot_change_material(s3_owner, monkeypatch):
    platform, job, keep, store = s3_owner
    backend = CheckpointFixtureBackend(keep)
    owner = InteractiveSessionOwner(backend, keep)
    active = transition(owner, platform, opened(owner, platform, open_args(job, enroll(keep, job))), "attach")
    _, intent = owner._intent(platform, "operator", active["id"], active["revision"], "suspend", "suspend", None)
    original = store.put_keep
    def lost(*args, **kwargs):
        original(*args, **kwargs)
        raise KeepS3Unavailable("simulated unobserved reply")
    with monkeypatch.context() as patch:
        patch.setattr(store, "put_keep", lost)
        with pytest.raises(KeepOwnerError):
            keep.issue_fixture_checkpoint(session_id=active["id"], operation_id=intent["operation_id"], counter=1)
    with pytest.raises(KeepOwnerError) as err:
        keep.issue_fixture_checkpoint(session_id=active["id"], operation_id=intent["operation_id"], counter=2)
    assert err.value.code == "keep_receipt_conflict"
    ref = keep.issue_fixture_checkpoint(session_id=active["id"], operation_id=intent["operation_id"], counter=1)
    assert json.loads(store.get_keep(ref["id"], ref["sha256"][7:], max_bytes=MAX_MATERIAL))["body"]["counter"] == 1


class SlowBody(httpx.AsyncByteStream):
    async def __aiter__(self):
        await asyncio.sleep(2)
        yield b"{}"


def fixture_credentials(tmp_path):
    path = tmp_path / "generated-key.json"
    path.write_text(json.dumps({"access_key_id": "GK" + "a" * 24, "secret_access_key": "b" * 64}))
    path.chmod(0o600)
    return path


def test_total_remote_deadline_and_wrong_response_fail_closed(tmp_path):
    credential = fixture_credentials(tmp_path)
    raw = b"{}"
    sha = hashlib.sha256(raw).hexdigest()
    async def slow(request):
        return httpx.Response(200, headers={"Content-Type": "application/json", "Content-Length": "2",
             "x-amz-meta-sha256": sha, "x-amz-checksum-sha256": checksum(raw)}, stream=SlowBody())
    def build(transport, **kwargs):
        config = dict(owner_id="keep-fixture", target_id="target-a", endpoint="http://127.0.0.1:32123", bucket="keep-fixture",
                      region="garage", credential_file=credential, loopback_fixture=True, exclusive_writer=True, transport=transport)
        return KeepS3ArtifactStore(**(config | kwargs))
    store = build(httpx.MockTransport(slow))
    start = time.monotonic()
    with pytest.raises(KeepS3Unavailable):
        store.get_keep("kr_" + "a" * 64, sha, max_bytes=4096)
    elapsed = time.monotonic() - start
    assert IO_SECONDS * 0.9 <= elapsed < 1.0
    print(f"Garage bounded slow body denied after {elapsed:.3f}s")
    for headers in ({"content-length": "9000"}, {"content-length": "2", "x-amz-meta-sha256": "0" * 64},
                    {"content-length": "2", "x-amz-checksum-sha256": "bad"}):
        def malformed(request):
            return httpx.Response(200, content=raw, headers={"Content-Type": "application/json", "x-amz-meta-sha256": sha,
                     "x-amz-checksum-sha256": checksum(raw), **headers})
        store = build(httpx.MockTransport(malformed))
        with pytest.raises(KeepS3Unavailable):
            store.get_keep("kr_" + "a" * 64, sha, max_bytes=4096)
    for configuration in ({"endpoint": "http://garage.private:3900"}, {"endpoint": "https://garage.private", "loopback_fixture": False},
                          {"endpoint": "http://127.0.0.1:32123/path"}, {"loopback_fixture": False}, {"exclusive_writer": False}):
        with pytest.raises(KeepS3Unavailable):
            build(None, **configuration)
    credential.chmod(0o644)
    with pytest.raises(KeepS3Unavailable):
        build(None)


class BytesBody(httpx.AsyncByteStream):
    def __init__(self, value):
        self.value = value

    async def __aiter__(self):
        yield self.value


def test_total_creation_deadline_and_authoritative_absence(tmp_path):
    credential = fixture_credentials(tmp_path)
    methods = []
    missing = b"<Error><Code>NoSuchKey</Code></Error>"
    async def delay_each(request):
        methods.append(request.method)
        await asyncio.sleep(0.25)
        return httpx.Response(404, headers={"Content-Length": str(len(missing))}, stream=BytesBody(missing))
    def build(transport):
        return KeepS3ArtifactStore(owner_id="keep-fixture", target_id="target-a", endpoint="http://127.0.0.1:32123",
               bucket="keep-fixture", region="garage", credential_file=credential, loopback_fixture=True,
               exclusive_writer=True, transport=httpx.MockTransport(transport))
    store = build(delay_each)
    start = time.monotonic()
    with pytest.raises(KeepS3Unavailable):
        store.put_keep("kr_" + "b" * 64, {"fixture": "slow"}, max_bytes=4096)
    elapsed = time.monotonic() - start
    assert methods == ["GET", "PUT"] and IO_SECONDS * 0.9 <= elapsed < 1.0
    print(f"Garage combined absence + upload wall deadline denied after {elapsed:.3f}s")
    for status, body, extra in ((404, b"<Error><Code>NoSuchBucket</Code></Error>", {}),
                               (307, b"", {"Location": "https://untrusted.invalid"}),
                               (403, b"", {})):
        methods.clear()
        async def refuse(request):
            methods.append(request.method)
            return httpx.Response(status, headers={"Content-Length": str(len(body)), **extra}, stream=BytesBody(body))
        with pytest.raises(KeepS3Unavailable):
            build(refuse).put_keep("kr_" + "b" * 64, {"fixture": "refused"}, max_bytes=4096)
        assert methods == ["GET"]


def test_storage_partition_revokes_resident_and_local_withdrawal_survives(garage_castle, monkeypatch):
    platform, job, keep, store, owner, api, rt, ot = garage_castle
    scope = enroll(keep, job)
    active = transition(owner, platform, opened(owner, platform, open_args(job, scope)), "attach")
    with platform.db.sessions() as db:
        record = db.get(MetadataRow, _session_key("operator", active["id"])).value
    subject = {"principal_id": "operator", "session_id": active["id"], "binding_digest": record["binding_digest"], "attempt_id": active["attempt_id"]}
    async def lost(request):
        await asyncio.sleep(10)
        return httpx.Response(503)
    monkeypatch.setattr(store, "transport", httpx.MockTransport(lost))
    began = time.monotonic()
    wait_for(lambda: post_recipient(rt.client, "resident", subject).json()["status"] == "absent", seconds=3)
    print(f"Garage simulated storage partition removed C0 resident after {time.monotonic()-began:.3f}s")
    withdrawn = keep.withdraw_scope(scope["scope_id"], revoke=True)
    assert withdrawn["state"] == "revoked"
    monkeypatch.setattr(store, "transport", None)
    assert post_recipient(rt.client, "resident", subject).json()["status"] == "absent"


def test_legacy_filesystem_receipt_v1_remains_usable(castle_keep, monkeypatch):
    platform, job, keep, owner, api, recipient, transport, owner_transport = castle_keep
    scope = enroll(keep, job)
    assert "material_store_revision" not in scope
    active = transition(owner, platform, opened(owner, platform, open_args(job, scope)), "attach")
    ref = issue(keep, active, "legacy")
    # Model actual pre-change persisted v1 active receipt metadata, with the
    # same protected filesystem object still present.
    with platform.db.sessions.begin() as db:
        platform.db.authority_lock(db)
        row = db.get(MetadataRow, _receipt_key(ref["id"]))
        row.value = {"schema_version": "sovite.keep-receipt/v1", "receipt": row.value["receipt"],
                     "state": "active", "issued_at_ms": row.value["issued_at_ms"]}
    def no_write(*args, **kwargs):
        pytest.fail("replay of legacy receipt must be observation only")
    monkeypatch.setattr(platform.store, "put_keep", no_write)
    assert issue(keep, active, "legacy") == ref
    assert transition(owner, platform, active, "turn", input_receipt=ref)["state"] == "active"
