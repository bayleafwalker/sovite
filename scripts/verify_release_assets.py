#!/usr/bin/env python3
"""Verify two independent package builds and bind their release provenance."""
from __future__ import annotations

import argparse
import base64
import csv
from email.parser import BytesParser
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import stat
import tomllib
from zipfile import ZipFile


CI_JOBS = {"test", "candidate-retention", "work-projection-postgresql", "resource-targets",
           "execution-owner-postgresql", "contract-support"}
TAG = re.compile(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\Z")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def zip_members(archive: ZipFile) -> set[str]:
    names = archive.namelist()
    require(len(names) == len(set(names)) and archive.testzip() is None, "invalid ZIP or duplicate member")
    for entry in archive.infolist():
        name = entry.filename
        path = PurePosixPath(name)
        require(bool(name) and str(path) == name and not path.is_absolute() and ".." not in path.parts
                and "\\" not in name and not name.endswith("/")
                and not stat.S_ISLNK(entry.external_attr >> 16), "unsafe ZIP member")
    return set(names)


def verify_source(path: Path, version: str) -> int:
    with ZipFile(path) as archive:
        names = zip_members(archive)
        manifest_path = "sovite/RELEASE-MANIFEST.json"
        manifest = json.loads(archive.read(manifest_path))
        require(manifest.get("format") == "sovite-source-release/v1"
                and manifest.get("version") == version, "source manifest identity mismatch")
        files = manifest["files"]
        require(len(names) == len(files) + 1 and names == {manifest_path, *("sovite/" + name for name in files)},
                "source manifest inventory mismatch")
        for name, descriptor in files.items():
            body = archive.read("sovite/" + name)
            require(descriptor["sha256"] == sha256(body) and descriptor["bytes"] == len(body),
                    "source member integrity mismatch")
        return len(files)


def verify_wheel(path: Path, version: str) -> int:
    with ZipFile(path) as archive:
        names = zip_members(archive)
        info = f"sovite_platform-{version}.dist-info/"
        metadata = BytesParser().parsebytes(archive.read(info + "METADATA"))
        require(metadata["Name"] == "sovite-platform" and metadata["Version"] == version,
                "wheel distribution identity mismatch")
        record = info + "RECORD"
        rows = list(csv.reader(io.StringIO(archive.read(record).decode("utf-8"))))
        require(all(len(row) == 3 for row in rows), "invalid wheel RECORD row")
        require(len(rows) == len(names) and {row[0] for row in rows} == names,
                "wheel RECORD inventory mismatch")
        for name, digest, size in rows:
            if name == record:
                require(digest == size == "", "RECORD must have no self-hash")
                continue
            body = archive.read(name)
            expected = "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(body).digest()).decode().rstrip("=")
            require(digest == expected and size == str(len(body)), "wheel member integrity mismatch")
        return len(rows)


def verify_ci(ci: dict, commit: str) -> dict:
    jobs = ci.get("jobs", [])
    require(ci.get("headSha") == commit and ci.get("headBranch") == "main" and ci.get("event") == "push"
            and ci.get("status") == "completed" and ci.get("conclusion") == "success"
            and len(jobs) == len(CI_JOBS) and {job["name"] for job in jobs} == CI_JOBS
            and all(job.get("conclusion") == "success" for job in jobs),
            "exact canonical main CI has not passed")
    return {"run_id": ci["databaseId"], "head_sha": commit,
            "jobs": {job["name"]: job["conclusion"] for job in jobs}}


def verify_remote_tag(output: str, tag: str, commit: str) -> None:
    """The public remote tag must still resolve to the exact release commit."""
    require(TAG.fullmatch(tag) is not None, "unsupported release tag")
    ref = f"refs/tags/{tag}"
    refs = {}
    for line in output.splitlines():
        parts = line.split("\t")
        require(len(parts) == 2, "invalid remote tag response")
        sha, name = parts
        require(re.fullmatch(r"[0-9a-f]{40}", sha) is not None and name in (ref, ref + "^{}")
                and name not in refs, "invalid remote tag response")
        refs[name] = sha
    require(ref in refs and refs.get(ref + "^{}", refs[ref]) == commit, "remote release tag changed")


def verify_published_release(release: dict, tag: str, marker: str, assets: set[str]) -> None:
    """Confirm GitHub actually made the exact published release immutable."""
    require(release.get("isImmutable") is True, "published release immutability was not confirmed")
    require(release.get("isDraft") is False and release.get("tagName") == tag,
            "published release identity changed")
    body = release.get("body")
    require(isinstance(body, str) and body.splitlines()[:1] == [marker], "published release marker changed")
    inventory = release.get("assets")
    require(isinstance(inventory, list) and all(isinstance(asset, dict) and isinstance(asset.get("name"), str)
                                                for asset in inventory), "invalid published release inventory")
    names = [asset["name"] for asset in inventory]
    require(len(names) == len(assets) and set(names) == assets, "published release inventory changed")


def package_version(tag: str, root: Path) -> str:
    require(TAG.fullmatch(tag) is not None, "unsupported release tag")
    version = tomllib.loads((root / "pyproject.toml").read_text())["project"]["version"]
    require(tag == "v" + version, "release tag does not match package version")
    return version


def bind_assets(tag: str, commit: str, tree: str, epoch: int, ci: dict,
                first: Path, second: Path, root: Path) -> dict:
    version = package_version(tag, root)
    checked_ci = verify_ci(ci, commit)
    source_name = f"sovite-platform-{version}.zip"
    wheel_name = f"sovite_platform-{version}-py3-none-any.whl"
    source, wheel = first / source_name, first / wheel_name
    require({path.name for path in first.iterdir() if path.suffix in {".zip", ".whl"}} == {source_name, wheel_name}
            and {path.name for path in second.iterdir() if path.suffix in {".zip", ".whl"}} == {source_name, wheel_name},
            "unexpected release archives")
    for path in (source, wheel):
        require(path.is_file() and (second / path.name).read_bytes() == path.read_bytes(),
                "independent builds are not byte-identical")
    source_files = verify_source(source, version)
    wheel_records = verify_wheel(wheel, version)
    assets = {path.name: {"sha256": sha256(path.read_bytes()), "bytes": path.stat().st_size}
              for path in (source, wheel)}
    provenance = {
        "format": "sovite-release-provenance/v1", "version": version,
        "source": {"repository": "https://github.com/bayleafwalker/sovite", "tag": tag,
                   "canonical_commit": commit, "git_tree_oid": "sha1:" + tree,
                   "source_date_epoch": epoch},
        "verification": {"canonical_ci": checked_ci, "source_files": source_files,
                         "wheel_records": wheel_records, "reproducibility": "two byte-identical tracked source builds",
                         "archive_integrity": "source manifest and wheel RECORD verified"},
        "build": {"workflow": ".github/workflows/publish-release.yaml"},
        "assets": assets,
    }
    prov = first / "release-provenance.json"
    prov.write_text(json.dumps(provenance, indent=2, sort_keys=True) + "\n")
    checksums = {name: details["sha256"] for name, details in assets.items()}
    checksums[prov.name] = sha256(prov.read_bytes())
    (first / "SHA256SUMS").write_text("".join(f"{value}  {name}\n" for name, value in sorted(checksums.items())))
    return provenance


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--ci", type=Path, required=True)
    parser.add_argument("--first", type=Path, required=True)
    parser.add_argument("--second", type=Path, required=True)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    package_version(args.tag, root)
    def git(*args: str) -> str:
        return subprocess.check_output(["git", "-C", str(root), *args], text=True).strip()
    commit = git("rev-parse", f"refs/tags/{args.tag}^{{commit}}")
    require(commit == git("rev-parse", "HEAD"), "release tag differs from checked out source")
    require(subprocess.run(["git", "-C", str(root), "merge-base", "--is-ancestor", commit, "origin/main"],
                           check=False).returncode == 0, "release tag is outside canonical main")
    tree = git("rev-parse", commit + "^{tree}")
    epoch = int(git("show", "-s", "--format=%ct", commit))
    result = bind_assets(args.tag, commit, tree, epoch, json.loads(args.ci.read_text()),
                         args.first, args.second, root)
    print(json.dumps(result["assets"], sort_keys=True))


if __name__ == "__main__":
    main()
