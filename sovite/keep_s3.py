"""Keep-only, explicitly enrolled C0 Garage material transport.

The caller is the serialized Keep owner. This store has no result API, ambient
credential lookup, arbitrary object keys, or general S3 capability.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import os
import re
import ssl
import stat
import time
from urllib.parse import urlsplit

from botocore.auth import S3SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
import httpx

from .db import canonical, digest
from .hosting import bounded_json
from .storage import ArtifactStore

# A remote material operation must leave time for the owner permit's one-second
# deadline. This hard total deadline includes connections, signed PUT and readback.
IO_SECONDS = 0.4
MAX_ERROR = 2048
MAX_MATERIAL_BYTES = 4096
PROFILE = "keep-garage-c0-v1"


class KeepS3Unavailable(ValueError):
    pass


def _deny():
    raise KeepS3Unavailable("protected Keep storage unavailable") from None


def _read_credential(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            _deny()
        value = bounded_json(stream.read(4097), 4096)
    if (type(value) is not dict or set(value) != {"access_key_id", "secret_access_key"}
            or type(value["access_key_id"]) is not str or not re.fullmatch(r"GK[a-f0-9]{24}", value["access_key_id"])
            or type(value["secret_access_key"]) is not str or not re.fullmatch(r"[a-f0-9]{64}", value["secret_access_key"])):
        _deny()
    return Credentials(value["access_key_id"], value["secret_access_key"])


def _origin(endpoint, ca_file, loopback_fixture):
    if type(endpoint) is not str or not re.fullmatch(r"https?://[A-Za-z0-9.-]+(?::[0-9]{1,5})?", endpoint):
        _deny()
    parsed = urlsplit(endpoint)
    if not parsed.hostname or parsed.port == 0:
        _deny()
    if parsed.scheme == "http":
        if loopback_fixture is not True or parsed.hostname != "127.0.0.1" or parsed.port is None or ca_file:
            _deny()
        return True, "loopback-fixture"
    if loopback_fixture is not False or not ca_file:
        _deny()
    with open(ca_file, "rb") as stream:
        pem = stream.read(262145)
    if not pem or len(pem) > 262144:
        _deny()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cadata=pem.decode("ascii"))
    return context, "sha256:" + hashlib.sha256(pem).hexdigest()


def _checksum(sha):
    return base64.b64encode(bytes.fromhex(sha)).decode("ascii")


def _one(response, name):
    values = response.headers.get_list(name)
    if len(values) != 1:
        _deny()
    return values[0]


def _content_length(response, maximum):
    length = _one(response, "content-length")
    if not re.fullmatch(r"[0-9]{1,10}", length) or int(length) > maximum:
        _deny()
    return int(length)


async def _body(response, maximum):
    if (response.headers.get("content-encoding", "identity") != "identity"
            or "transfer-encoding" in response.headers):
        _deny()
    size = _content_length(response, maximum)
    data = bytearray()
    async for part in response.aiter_raw():
        if len(data) + len(part) > size:
            _deny()
        data.extend(part)
    if len(data) != size:
        _deny()
    return bytes(data)


class KeepS3ArtifactStore:
    """Dedicated owner-only material store scoped to one bucket and origin.

    Garage 2.5 does not enforce conditional PUT; the canonical serialized Keep
    owner must be the exclusive writer. A positive exact absence observation
    precedes upload, and existing bytes are verified without a rewrite.
    """
    def __init__(self, *, owner_id, target_id, endpoint, bucket, region, credential_file,
                 ca_file=None, loopback_fixture=False, exclusive_writer=False, transport=None):
        if (exclusive_writer is not True or not all(type(v) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,159}", v) for v in (owner_id, target_id))
                or type(bucket) is not str or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{1,61})[a-z0-9]", bucket)
                or type(region) is not str or not re.fullmatch(r"[a-z0-9-]{1,32}", region)):
            _deny()
        self.owner_id, self.target_id, self.bucket, self.region = owner_id, target_id, bucket, region
        self.endpoint, self.transport = endpoint, transport
        try:
            self.verify, trust = _origin(endpoint, ca_file, loopback_fixture)
            self._credentials = _read_credential(credential_file)
        except (OSError, ValueError, UnicodeError, ssl.SSLError):
            _deny()
        self.access_key_fingerprint = hashlib.sha256(self._credentials.access_key.encode("ascii")).hexdigest()
        self.revision = "sha256:" + digest({"profile": PROFILE, "owner_id": owner_id, "target_id": target_id,
            "origin": endpoint, "bucket": bucket, "region": region, "trust": trust, "exclusive_writer": True,
            "access_key_fingerprint": self.access_key_fingerprint})

    @classmethod
    def from_env(cls, *, owner_id, target_id):
        fixture = os.getenv("SOVITE_KEEP_S3_LOOPBACK_FIXTURE", "0")
        if fixture not in {"0", "1"} or os.getenv("SOVITE_KEEP_S3_EXCLUSIVE_WRITER") != "1":
            _deny()
        return cls(owner_id=owner_id, target_id=target_id, endpoint=os.environ["SOVITE_KEEP_S3_ENDPOINT"],
                   bucket=os.environ["SOVITE_KEEP_S3_BUCKET"], region=os.environ["SOVITE_KEEP_S3_REGION"],
                   credential_file=os.environ["SOVITE_KEEP_S3_CREDENTIAL_FILE"], ca_file=os.getenv("SOVITE_KEEP_S3_CA_FILE"),
                   loopback_fixture=fixture == "1", exclusive_writer=True)

    def _client(self):
        return httpx.AsyncClient(verify=self.verify, transport=self.transport, trust_env=False,
                                 follow_redirects=False, timeout=IO_SECONDS)

    def _request(self, method, key=None, *, content=None, headers=None):
        url = f"{self.endpoint}/{self.bucket}" + ("/" + key if key is not None else "")
        request = AWSRequest(method=method, url=url, data=content,
                             headers={"Accept-Encoding": "identity", **(headers or {})})
        S3SigV4Auth(self._credentials, "s3", self.region).add_auth(request)
        return url, dict(request.headers.items())

    @staticmethod
    def _run(coro):
        # ScopeResolver and its local writer are synchronous owner operations.
        # Async HTTP provides a wall deadline across the whole exchange, not
        # merely a per-read socket timeout. Never surface signing or server data.
        started = time.monotonic()
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            pass
        else:
            coro.close()
            _deny()
        try:
            result = asyncio.run(coro)
        except Exception:
            _deny()
        if time.monotonic() - started >= IO_SECONDS:
            _deny()
        return result

    async def _health(self):
        async with asyncio.timeout(IO_SECONDS), self._client() as client:
            url, headers = self._request("HEAD")
            async with client.stream("HEAD", url, headers=headers) as response:
                if response.status_code != 200 or response.headers.get("content-encoding", "identity") != "identity":
                    _deny()

    def check_keep_root(self):
        self._run(self._health())

    async def _get(self, client, key, sha, maximum, *, allow_missing=False):
        url, headers = self._request("GET", key, headers={"x-amz-checksum-mode": "ENABLED"})
        async with client.stream("GET", url, headers=headers) as response:
            if response.status_code == 404 and allow_missing:
                error = await _body(response, MAX_ERROR)
                if re.findall(rb"<Code>([A-Za-z]+)</Code>", error) == [b"NoSuchKey"]:
                    return None
                _deny()
            if (response.status_code != 200 or _one(response, "x-amz-meta-sha256") != sha
                    or _one(response, "x-amz-checksum-sha256") != _checksum(sha)
                    or _one(response, "content-type") != "application/json"):
                _deny()
            body = await _body(response, maximum)
            if hashlib.sha256(body).hexdigest() != sha:
                _deny()
            return body

    async def _read(self, key, sha, maximum):
        async with asyncio.timeout(IO_SECONDS), self._client() as client:
            return await self._get(client, key, sha, maximum)

    def get_keep(self, receipt_id, sha, *, max_bytes):
        if type(max_bytes) is not int or not 1 <= max_bytes <= MAX_MATERIAL_BYTES:
            _deny()
        return self._run(self._read(ArtifactStore._keep_key(receipt_id, sha), sha, max_bytes))

    async def _put(self, key, sha, body, maximum):
        async with asyncio.timeout(IO_SECONDS), self._client() as client:
            existing = await self._get(client, key, sha, maximum, allow_missing=True)
            if existing is not None:
                if existing != body:
                    _deny()
                return sha
            # The positive NoSuchKey was observed while holding the canonical
            # owner lock with exclusive bucket write authority. Keep the
            # conditional header as an additional guard where supported.
            url, headers = self._request("PUT", key, content=body, headers={"Content-Type": "application/json",
                "Content-Length": str(len(body)), "If-None-Match": "*", "x-amz-meta-sha256": sha,
                "x-amz-checksum-sha256": _checksum(sha)})
            async with client.stream("PUT", url, headers=headers, content=body) as response:
                if response.status_code == 200:
                    if (_one(response, "x-amz-checksum-sha256") != _checksum(sha)
                            or await _body(response, 0) != b""):
                        _deny()
                elif response.status_code not in {409, 412}:
                    _deny()
            observed = await self._get(client, key, sha, maximum)
            if observed != body:
                _deny()
            return sha

    def put_keep(self, receipt_id, value, *, max_bytes):
        if type(max_bytes) is not int or not 1 <= max_bytes <= MAX_MATERIAL_BYTES:
            _deny()
        body = canonical(value)
        if len(body) > max_bytes:
            _deny()
        sha = hashlib.sha256(body).hexdigest()
        return self._run(self._put(ArtifactStore._keep_key(receipt_id, sha), sha, body, max_bytes))
