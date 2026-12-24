"""Verify and install an independently reviewed, digest-pinned native tool image."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import stat
import subprocess
import tempfile
from pathlib import Path, PurePosixPath

SCHEMA = "sovite.native-tool-supply/v1"
COMMANDS = {"native-claude": "claude", "native-opencode": "opencode"}
MANIFEST = Path("share/sovite/native-tool-supply.json")
MAX_MANIFEST = 8192
SHA256 = re.compile(r"[0-9a-f]{64}")
STORE_ROOT = re.compile(
    r"/nix/store/[0-9abcdfghijklmnpqrsvwxyz]{32}-[A-Za-z0-9][A-Za-z0-9+._?=-]{0,211}"
)
IMAGE = re.compile(
    r"(?:[a-z0-9][a-z0-9.-]*(?::[0-9]{1,5})?/)?"
    r"[a-z0-9]+(?:[._-]+[a-z0-9]+)*(?:/[a-z0-9]+(?:[._-]+[a-z0-9]+)*)*"
    r"(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?@sha256:[0-9a-f]{64}"
)
VERSION = re.compile(r"[0-9][A-Za-z0-9.+-]{0,79}")
FIELDS = {
    "schema",
    "kind",
    "version",
    "executable",
    "executable_sha256",
    "payload",
    "payload_sha256",
    "nix_package",
    "closure_registration_sha256",
}


def require_image(value: str) -> None:
    if not isinstance(value, str) or len(value) > 512 or not IMAGE.fullmatch(value):
        raise ValueError(
            "native tool image must be an immutable repository@sha256 reference"
        )


def _unique(pairs):
    value = {}
    for key, entry in pairs:
        if key in value:
            raise ValueError("duplicate native tool supply field")
        value[key] = entry
    return value


def _store_path(value: str) -> PurePosixPath:
    path = PurePosixPath(value)
    if (
        len(value) > 1024
        or path.as_posix() != value
        or len(path.parts) < 4
        or not STORE_ROOT.fullmatch(str(PurePosixPath(*path.parts[:4])))
        or any(
            part in {".", ".."} or not re.fullmatch(r"[A-Za-z0-9._+?=-]+", part)
            for part in path.parts[4:]
        )
    ):
        raise ValueError("native tool supply path must be a canonical Nix store path")
    return path


def _regular_file(path: Path) -> None:
    observed = path.lstat()
    if (
        not stat.S_ISREG(observed.st_mode)
        or observed.st_mode & 0o222
        or path.resolve(strict=True) != path
    ):
        raise ValueError("native tool supply must use an immutable regular file")


def _read_manifest(source_root: Path, installed_root: Path) -> bytes:
    # dockerTools exposes the root derivation's manifest via an absolute Nix
    # store symlink. Resolve that reference inside the copied closure, never
    # against the build host's store.
    source = source_root / MANIFEST
    if source.parent.resolve(strict=True) != source.parent:
        raise ValueError("native tool manifest directory must be direct")
    if source.is_symlink():
        target = _store_path(str(source.readlink()))
        if target.parts[4:] != MANIFEST.parts:
            raise ValueError(
                "native tool manifest link must name its Nix store manifest"
            )
        source = installed_root / target.relative_to("/")
    _regular_file(source)
    with source.open("rb") as stream:
        raw = stream.read(MAX_MANIFEST + 1)
    if len(raw) > MAX_MANIFEST:
        raise ValueError("native tool supply manifest exceeds its size limit")
    return raw


def install(
    image: str,
    kind: str,
    version: str,
    source_root: Path,
    installed_root: Path = Path("/"),
) -> None:
    require_image(image)
    if (
        kind not in COMMANDS
        or not isinstance(version, str)
        or not VERSION.fullmatch(version)
    ):
        raise ValueError(
            "native tool requires an explicit supported kind and exact version"
        )
    raw = _read_manifest(source_root, installed_root)
    document = json.loads(raw, object_pairs_hook=_unique)
    if (
        not isinstance(document, dict)
        or set(document) != FIELDS
        or any(type(entry) is not str for entry in document.values())
        or document["schema"] != SCHEMA
        or document["kind"] != kind
        or document["version"] != version
        or not all(
            SHA256.fullmatch(document[field])
            for field in (
                "executable_sha256",
                "payload_sha256",
                "closure_registration_sha256",
            )
        )
        or not STORE_ROOT.fullmatch(document["nix_package"])
    ):
        raise ValueError(
            "native tool supply manifest does not match the reviewed kind and version"
        )
    package = PurePosixPath(document["nix_package"])
    executable = package / "bin" / COMMANDS[kind]
    payload = (
        package / "bin" / ".opencode-wrapped"
        if kind == "native-opencode"
        else executable
    )
    if document["executable"] != str(executable) or document["payload"] != str(payload):
        raise ValueError(
            "native tool executable and payload must match the reviewed Nix package layout"
        )
    source_link = source_root / "bin/sovite-native-tool"
    if (
        source_link.parent.resolve(strict=True) != source_link.parent
        or not source_link.is_symlink()
    ):
        raise ValueError("native tool supply must expose its exact executable link")
    if str(source_link.readlink()) != document["executable"]:
        raise ValueError(
            "native tool supply executable link does not match its manifest"
        )
    for name in ("executable", "payload"):
        reference = _store_path(document[name])
        if reference == package or not reference.is_relative_to(package):
            raise ValueError(
                "native tool executable and payload must be within the reviewed Nix package"
            )
        path = installed_root / reference.relative_to("/")
        _regular_file(path)
        if path.stat().st_mode & 0o111 != 0o111:
            raise ValueError("native tool file is not executable")
        with path.open("rb") as stream:
            if name == "payload" and stream.read(4) != b"\x7fELF":
                raise ValueError("native tool payload must be an ELF binary")
            stream.seek(0)
            observed = hashlib.file_digest(stream, "sha256").hexdigest()
        if observed != document[f"{name}_sha256"]:
            raise ValueError(f"native tool {name} digest does not match its manifest")
    alias = installed_root / "usr/local/bin" / COMMANDS[kind]
    receipt = installed_root / "usr/local" / MANIFEST
    receipt.parent.mkdir(parents=True, exist_ok=True)
    if alias.exists() or alias.is_symlink() or receipt.exists() or receipt.is_symlink():
        raise ValueError("native tool target is already installed")
    receipt.write_bytes(raw)
    receipt.chmod(0o444)
    alias.symlink_to(document["executable"])


def probe(kind: str, version: str) -> None:
    if (
        kind not in COMMANDS
        or not isinstance(version, str)
        or not VERSION.fullmatch(version)
    ):
        raise ValueError(
            "native tool requires an explicit supported kind and exact version"
        )
    with tempfile.TemporaryDirectory(prefix="sovite-native-tool-probe-") as home:
        # Only version discovery. No account configuration or provider variables
        # are inherited. The Dockerfile also denies network access for this step.
        environment = {
            "HOME": home,
            "TMPDIR": home,
            "XDG_CONFIG_HOME": home,
            "XDG_DATA_HOME": home,
            "XDG_CACHE_HOME": home,
            "XDG_STATE_HOME": home,
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "CI": "true",
            "NO_COLOR": "1",
        }
        result = subprocess.run(
            [f"/usr/local/bin/{COMMANDS[kind]}", "--version"],
            cwd=home,
            env=environment,
            capture_output=True,
            timeout=30,
            check=False,
        )
        expected = version.encode("ascii")
        accepted = (
            {expected, expected + b" (Claude Code)"}
            if kind == "native-claude"
            else {expected, b"opencode v" + expected}
        )
        if result.returncode or result.stdout.strip() not in accepted:
            raise ValueError("installed native tool failed its exact version probe")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="operation", required=True)
    validate = commands.add_parser("validate-image")
    validate.add_argument("image")
    for operation in ("install", "probe"):
        command = commands.add_parser(operation)
        command.add_argument("--kind", choices=sorted(COMMANDS), required=True)
        command.add_argument("--version", required=True)
        if operation == "install":
            command.add_argument("--image", required=True)
            command.add_argument("--source-root", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.operation == "validate-image":
            require_image(args.image)
        elif args.operation == "install":
            install(args.image, args.kind, args.version, args.source_root)
        else:
            probe(args.kind, args.version)
    except (ValueError, OSError, subprocess.SubprocessError, RecursionError) as error:
        parser.error(str(error))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
