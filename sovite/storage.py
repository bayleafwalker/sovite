from __future__ import annotations

import hashlib
import os
import re
import stat
import tempfile
from pathlib import Path

from .db import canonical
from .settings import Settings


class ArtifactStore:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.root = Path(settings.artifact_path)
        self.s3 = None
        if settings.artifact_backend == "filesystem":
            self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        else:
            import boto3
            self.s3 = boto3.client("s3", endpoint_url=settings.s3_endpoint, region_name=settings.s3_region)

    @staticmethod
    def check_key(key: str):
        if not re.fullmatch(r"results/[a-zA-Z0-9_-]+/[a-f0-9]{64}\.json", key):
            raise ValueError("invalid private artifact key")

    def put(self, job_id: str, value: dict) -> tuple[str, str]:
        body = canonical(value)
        sha = hashlib.sha256(body).hexdigest()
        key = f"results/{job_id}/{sha}.json"
        self.check_key(key)
        self._write(key, body, sha)
        return key, sha

    def _write(self, key: str, body: bytes, sha: str):
        if self.s3:
            self.s3.put_object(Bucket=self.settings.s3_bucket, Key=key, Body=body, ContentType="application/json", Metadata={"sha256": sha})
        else:
            path = self.root / key
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".pending-")
            try:
                with os.fdopen(fd, "wb") as stream:
                    stream.write(body)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.replace(tmp, path)
                directory = os.open(path.parent, os.O_RDONLY)
                try:
                    os.fsync(directory)
                finally:
                    os.close(directory)
            finally:
                if os.path.exists(tmp):
                    os.unlink(tmp)

    @staticmethod
    def _keep_key(receipt_id: str, sha: str) -> str:
        if not re.fullmatch(r"kr_[a-f0-9]{64}", receipt_id) or not re.fullmatch(r"[a-f0-9]{64}", sha):
            raise ValueError("invalid protected receipt artifact identity")
        return f"keep/{receipt_id}/{sha}.json"

    def check_keep_root(self):
        if self.s3 is not None:
            raise ValueError("Keep C0 material requires the local owner store")
        info = self.root.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077
                or not os.access(self.root, os.R_OK | os.W_OK | os.X_OK)):
            raise ValueError("Keep requires an available owner-only artifact root")

    def _keep_path(self, receipt_id: str, sha: str, *, create=False) -> Path:
        self.check_keep_root()
        path = self.root / self._keep_key(receipt_id, sha)
        for directory in (self.root / "keep", path.parent):
            if create:
                directory.mkdir(mode=0o700, exist_ok=True)
            info = directory.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                raise ValueError("Keep requires an owner-only artifact directory")
            if create:
                # Persist the new namespace/receipt-directory entries before
                # the database can commit a reference to their material.
                parent = os.open(directory.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                try:
                    os.fsync(parent)
                finally:
                    os.close(parent)
        return path

    def put_keep(self, receipt_id: str, value: dict, *, max_bytes: int) -> str:
        """Store bounded owner-issued Keep material outside result release paths."""
        body = canonical(value)
        if len(body) > max_bytes:
            raise ValueError("protected receipt material exceeds limit")
        sha = hashlib.sha256(body).hexdigest()
        path = self._keep_path(receipt_id, sha, create=True)
        if path.exists() or path.is_symlink():
            if self.get_keep(receipt_id, sha, max_bytes=max_bytes) != body:
                raise ValueError("protected receipt material mismatch")
        else:
            self._write(self._keep_key(receipt_id, sha), body, sha)
        return sha

    def get_keep(self, receipt_id: str, sha: str, *, max_bytes: int) -> bytes:
        path = self._keep_path(receipt_id, sha)
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                raise ValueError("Keep requires an owner-only material file")
            body = stream.read(max_bytes + 1)
        if len(body) > max_bytes or hashlib.sha256(body).hexdigest() != sha:
            raise ValueError("protected receipt material digest or size mismatch")
        return body

    def get(self, key: str, expected_sha: str) -> bytes:
        self.check_key(key)
        if self.s3:
            body = self.s3.get_object(Bucket=self.settings.s3_bucket, Key=key)["Body"].read()
        else:
            body = (self.root / key).read_bytes()
        if hashlib.sha256(body).hexdigest() != expected_sha:
            raise ValueError("artifact digest mismatch")
        return body

    def s3_access_key_fingerprint(self) -> str:
        """Compare dedicated Keep identity to the existing static result key.

        Only called by the opt-in Keep profile. Do not fetch or expose secrets.
        Garage uses static SigV4 keys for its owner bucket.
        """
        from botocore.credentials import Credentials

        credential = self.s3._request_signer._credentials if self.s3 is not None else None
        if type(credential) is not Credentials or not credential.access_key:
            raise ValueError("Keep requires an independently identifiable static result key")
        return hashlib.sha256(credential.access_key.encode("ascii")).hexdigest()

    def health(self) -> bool:
        if self.s3:
            self.s3.head_bucket(Bucket=self.settings.s3_bucket)
        else:
            if not self.root.is_dir() or not os.access(self.root, os.W_OK):
                raise OSError("artifact directory not writable")
        return True
