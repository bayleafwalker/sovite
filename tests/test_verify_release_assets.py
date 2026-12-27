import base64
import copy
import csv
import hashlib
import io
import json
import shutil
from pathlib import Path
from zipfile import ZipFile

import pytest

from scripts.verify_release_assets import (
    CI_JOBS, bind_assets, sha256, verify_ci, verify_published_release,
    verify_remote_tag, verify_source, verify_wheel,
)


VERSION = "0.1.29"
COMMIT = "a" * 40
TREE = "b" * 40
SOURCE = f"sovite-platform-{VERSION}.zip"
WHEEL = f"sovite_platform-{VERSION}-py3-none-any.whl"
INFO = f"sovite_platform-{VERSION}.dist-info/"


def ci():
    return {"headSha": COMMIT, "headBranch": "main", "event": "push", "status": "completed",
            "conclusion": "success", "databaseId": 123,
            "jobs": [{"name": name, "conclusion": "success"} for name in sorted(CI_JOBS)]}


def source(path, *, corrupt=False, extra=None):
    body = b"fixed source"
    manifest = {"format": "sovite-source-release/v1", "version": VERSION,
                "files": {"file.txt": {"sha256": sha256(body), "bytes": len(body) + int(corrupt)}}}
    with ZipFile(path, "w") as archive:
        archive.writestr("sovite/file.txt", body)
        archive.writestr("sovite/RELEASE-MANIFEST.json", json.dumps(manifest))
        if extra is not None:
            archive.writestr(extra, b"unexpected")


def wheel(path, *, corrupt=False):
    files = {INFO + "METADATA": f"Name: sovite-platform\nVersion: {VERSION}\n\n".encode(),
             "sovite/__init__.py": b"# fixed"}
    record = io.StringIO()
    writer = csv.writer(record)
    for name, body in files.items():
        expected = "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(body).digest()).decode().rstrip("=")
        writer.writerow([name, expected, len(body) + int(corrupt)])
    writer.writerow([INFO + "RECORD", "", ""])
    with ZipFile(path, "w") as archive:
        for name, body in files.items():
            archive.writestr(name, body)
        archive.writestr(INFO + "RECORD", record.getvalue())


def test_exact_release_binding(tmp_path):
    first, second = tmp_path / "first", tmp_path / "second"
    first.mkdir()
    (tmp_path / "pyproject.toml").write_text(f'[project]\nversion = "{VERSION}"\n')
    source(first / SOURCE)
    wheel(first / WHEEL)
    shutil.copytree(first, second)
    data = bind_assets("v" + VERSION, COMMIT, TREE, 123, ci(), first, second, tmp_path)
    assert data["verification"]["source_files"] == 1
    assert data["verification"]["wheel_records"] == 3
    assert data["verification"]["canonical_ci"]["head_sha"] == COMMIT
    original = (first / "release-provenance.json").read_bytes()
    bind_assets("v" + VERSION, COMMIT, TREE, 123, ci(), first, second, tmp_path)
    assert (first / "release-provenance.json").read_bytes() == original
    for line in (first / "SHA256SUMS").read_text().splitlines():
        digest, name = line.split("  ", 1)
        assert sha256((first / name).read_bytes()) == digest
    with pytest.raises(ValueError, match="release tag"):
        bind_assets("v1.0.0", COMMIT, TREE, 123, ci(), first, second, tmp_path)
    (second / WHEEL).write_bytes(b"not equal")
    with pytest.raises(ValueError, match="byte-identical"):
        bind_assets("v" + VERSION, COMMIT, TREE, 123, ci(), first, second, tmp_path)


@pytest.mark.parametrize("field,value", [("headSha", "f" * 40), ("headBranch", "release"),
                                        ("event", "pull_request"), ("conclusion", "failure")])
def test_canonical_ci_rejects_wrong_authority(field, value):
    record = copy.deepcopy(ci())
    record[field] = value
    with pytest.raises(ValueError, match="canonical main CI"):
        verify_ci(record, COMMIT)


def test_missing_or_failed_ci_job_rejected():
    record = ci()
    record["jobs"].pop()
    with pytest.raises(ValueError, match="canonical main CI"):
        verify_ci(record, COMMIT)
    record = ci()
    record["jobs"][0]["conclusion"] = "cancelled"
    with pytest.raises(ValueError, match="canonical main CI"):
        verify_ci(record, COMMIT)


def test_rejects_manifest_size_mismatch_and_unexpected_member(tmp_path):
    path = tmp_path / SOURCE
    source(path, corrupt=True)
    with pytest.raises(ValueError, match="source member integrity"):
        verify_source(path, VERSION)
    source(path, extra="sovite/unlisted.txt")
    with pytest.raises(ValueError, match="source manifest inventory"):
        verify_source(path, VERSION)
    source(path, extra="sovite/../unexpected")
    with pytest.raises(ValueError, match="unsafe ZIP member"):
        verify_source(path, VERSION)


def test_rejects_wrong_wheel_record(tmp_path):
    path = tmp_path / WHEEL
    wheel(path, corrupt=True)
    with pytest.raises(ValueError, match="wheel member integrity"):
        verify_wheel(path, VERSION)


def test_release_gate_matches_every_declared_canonical_ci_job():
    import yaml
    workflow = Path(__file__).resolve().parents[1] / ".github/workflows/ci.yaml"
    declared = yaml.safe_load(workflow.read_text())["jobs"]
    assert CI_JOBS == {definition.get("name", key) for key, definition in declared.items()}


MARKER = "Automated Sovite immutable release for " + COMMIT
ASSETS = {SOURCE, WHEEL, "SHA256SUMS", "release-provenance.json"}
TAG = "v" + VERSION


def published_release():
    return {"tagName": TAG, "isDraft": False, "isImmutable": True, "body": MARKER + "\nnotes",
            "assets": [{"name": name} for name in sorted(ASSETS)]}


def test_published_release_requires_immutable_exact_identity_and_inventory():
    verify_published_release(published_release(), TAG, MARKER, ASSETS)
    for value in (False, None, "true", 1):
        release = published_release()
        release["isImmutable"] = value
        with pytest.raises(ValueError, match="immutability"):
            verify_published_release(release, TAG, MARKER, ASSETS)
    release = published_release()
    del release["isImmutable"]
    with pytest.raises(ValueError, match="immutability"):
        verify_published_release(release, TAG, MARKER, ASSETS)


@pytest.mark.parametrize("field,value", [("tagName", "v1.0.0"), ("isDraft", True), ("isDraft", None),
                                        ("body", "other publisher"), ("assets", []),
                                        ("assets", [{"name": SOURCE}] * 4)])
def test_published_release_rejects_changed_fields(field, value):
    release = published_release()
    release[field] = value
    with pytest.raises(ValueError, match="published release"):
        verify_published_release(release, TAG, MARKER, ASSETS)


def test_public_remote_tag_accepts_lightweight_and_annotated_tag():
    ref = f"refs/tags/{TAG}"
    verify_remote_tag(f"{COMMIT}\t{ref}\n", TAG, COMMIT)
    verify_remote_tag(f"{TREE}\t{ref}\n{COMMIT}\t{ref}^{{}}\n", TAG, COMMIT)


@pytest.mark.parametrize("output", ["", f"{TREE}\trefs/tags/{TAG}\n",
                                     f"{COMMIT}\trefs/tags/{TAG}^{{}}\n",
                                     f"{COMMIT}\trefs/tags/{TAG}\n{TREE}\trefs/tags/{TAG}^{{}}\n",
                                     f"{COMMIT}\trefs/tags/{TAG}\n{COMMIT}\trefs/tags/{TAG}\n",
                                     f"{COMMIT}\trefs/tags/v1.0.0\n"])
def test_public_remote_tag_rejects_moved_missing_or_ambiguous_ref(output):
    with pytest.raises(ValueError, match="remote"):
        verify_remote_tag(output, TAG, COMMIT)
