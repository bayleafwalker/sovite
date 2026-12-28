"""Optional native OCI tool supply verification, without provider calls."""

import hashlib
import json
import subprocess
from pathlib import Path

import pytest

from deploy import native_tool_supply as supply

ROOT = Path(__file__).resolve().parents[1]
IMAGE = "registry.example:5000/native-tool@sha256:" + "a" * 64
VERSION = "1.2.3"


def fixture_supply(tmp_path, kind="native-opencode"):
    source = tmp_path / "source"
    installed = tmp_path / "installed"
    name = supply.COMMANDS[kind]
    package = "/nix/store/" + "a" * 32 + f"-{name}-{VERSION}"
    executable = f"{package}/bin/{name}"
    payload = (
        f"{package}/bin/.opencode-wrapped" if kind == "native-opencode" else executable
    )
    executable_file = installed / executable.lstrip("/")
    payload_file = installed / payload.lstrip("/")
    executable_file.parent.mkdir(parents=True)
    executable_file.write_bytes(
        b"#!/bin/sh\n" if payload != executable else b"\x7fELFfixture"
    )
    payload_file.write_bytes(b"\x7fELFfixture")
    executable_file.chmod(0o555)
    payload_file.chmod(0o555)
    document = {
        "schema": supply.SCHEMA,
        "kind": kind,
        "version": VERSION,
        "nix_package": package,
        "executable": executable,
        "executable_sha256": hashlib.sha256(executable_file.read_bytes()).hexdigest(),
        "payload": payload,
        "payload_sha256": hashlib.sha256(payload_file.read_bytes()).hexdigest(),
        "closure_registration_sha256": "b" * 64,
    }
    # Model actual dockerTools root symlinks, with the manifest file inside the
    # copied store closure and the tool link supplied by the source image.
    manifest_path = "/nix/store/" + "b" * 32 + "-supply-root/" + str(supply.MANIFEST)
    manifest_file = installed / manifest_path.lstrip("/")
    manifest_file.parent.mkdir(parents=True)
    (source / supply.MANIFEST.parent).mkdir(parents=True)
    (source / supply.MANIFEST).symlink_to(manifest_path)
    (source / "bin").mkdir()
    (source / "bin/sovite-native-tool").symlink_to(executable)
    (installed / "usr/local/bin").mkdir(parents=True)
    return source, installed, manifest_file, document


def write_manifest(path, document):
    path.write_text(json.dumps(document))
    path.chmod(0o444)


@pytest.mark.parametrize("kind", supply.COMMANDS)
def test_exact_supply_installs_only_its_command(tmp_path, kind):
    source, installed, manifest, document = fixture_supply(tmp_path, kind)
    write_manifest(manifest, document)
    supply.install(IMAGE, kind, VERSION, source, installed)
    links = list((installed / "usr/local/bin").iterdir())
    assert len(links) == 1 and links[0].name == supply.COMMANDS[kind]
    assert str(links[0].readlink()) == document["executable"]
    copied = installed / "usr/local" / supply.MANIFEST
    assert copied.read_bytes() == manifest.read_bytes()
    assert copied.stat().st_mode & 0o777 == 0o444
    with pytest.raises(ValueError, match="already installed"):
        supply.install(IMAGE, kind, VERSION, source, installed)


@pytest.mark.parametrize(
    "image",
    [
        "scratch",
        "registry.example/tool:latest",
        "tool@sha256:abc",
        "https://example/tool@sha256:" + "a" * 64,
        "registry.example/tool@sha256:" + "A" * 64,
        IMAGE + "@latest",
        IMAGE + "\n",
    ],
)
def test_mutable_or_invalid_image_refused_before_manifest_read(image, tmp_path):
    with pytest.raises(ValueError, match="immutable repository@sha256"):
        supply.install(image, "native-claude", VERSION, tmp_path)


@pytest.mark.parametrize(
    "change",
    [
        {"kind": "native-claude"},
        {"version": "9.9.9"},
        {"schema": "future"},
        {"executable_sha256": "0" * 64},
        {"payload_sha256": "0" * 64},
        {"closure_registration_sha256": "bad"},
        {"other": "unexpected"},
        {"payload": "/etc/passwd"},
        {"executable": "/nix/store/" + "a" * 32 + "-fake/bin/opencode"},
        {"nix_package": "/nix/store/../foreign"},
        {"payload": None},
    ],
)
def test_invalid_manifest_cannot_install(tmp_path, change):
    source, installed, manifest, document = fixture_supply(tmp_path)
    write_manifest(manifest, document | change)
    with pytest.raises(ValueError):
        supply.install(IMAGE, "native-opencode", VERSION, source, installed)
    assert not list((installed / "usr/local/bin").iterdir())


def test_duplicate_field_refused(tmp_path):
    source, installed, manifest, document = fixture_supply(tmp_path)
    manifest.write_text('{"kind":"native-opencode",' + json.dumps(document)[1:])
    manifest.chmod(0o444)
    with pytest.raises(ValueError, match="duplicate"):
        supply.install(IMAGE, "native-opencode", VERSION, source, installed)


def test_wrong_link_refused(tmp_path):
    source, installed, manifest, document = fixture_supply(tmp_path)
    write_manifest(manifest, document)
    link = source / "bin/sovite-native-tool"
    link.unlink()
    link.symlink_to(document["payload"])
    with pytest.raises(ValueError, match="executable link"):
        supply.install(IMAGE, "native-opencode", VERSION, source, installed)


@pytest.mark.parametrize("field", ["executable", "payload"])
def test_symlink_or_writable_store_file_refused(tmp_path, field):
    source, installed, manifest, document = fixture_supply(tmp_path)
    write_manifest(manifest, document)
    path = installed / document[field].lstrip("/")
    path.chmod(0o755)
    with pytest.raises(ValueError, match="immutable regular file"):
        supply.install(IMAGE, "native-opencode", VERSION, source, installed)
    other = path.with_name(path.name + "-other")
    path.rename(other)
    other.chmod(0o555)
    path.symlink_to(other.name)
    with pytest.raises(ValueError, match="immutable regular file"):
        supply.install(IMAGE, "native-opencode", VERSION, source, installed)


def test_payload_must_be_elf_even_with_matching_hash(tmp_path):
    source, installed, manifest, document = fixture_supply(tmp_path)
    payload = installed / document["payload"].lstrip("/")
    payload.chmod(0o755)
    payload.write_bytes(b"#!/bin/sh\n")
    payload.chmod(0o555)
    document["payload_sha256"] = hashlib.sha256(payload.read_bytes()).hexdigest()
    write_manifest(manifest, document)
    with pytest.raises(ValueError, match="ELF"):
        supply.install(IMAGE, "native-opencode", VERSION, source, installed)


@pytest.mark.parametrize(
    ("kind", "reported"),
    [
        ("native-claude", b"1.2.3 (Claude Code)\n"),
        ("native-opencode", b"opencode v1.2.3\n"),
    ],
)
def test_probe_uses_exact_version_and_fresh_environment(monkeypatch, kind, reported):
    monkeypatch.setenv("CLAUDE_CODE_OAUTH_TOKEN", "must-not-pass")
    calls = []

    def run(args, **kwargs):
        calls.append(args)
        assert args == [f"/usr/local/bin/{supply.COMMANDS[kind]}", "--version"]
        assert "CLAUDE_CODE_OAUTH_TOKEN" not in kwargs["env"]
        assert kwargs["cwd"] == kwargs["env"]["HOME"]
        assert kwargs["env"]["XDG_CONFIG_HOME"] == kwargs["env"]["HOME"]
        return subprocess.CompletedProcess(args, 0, stdout=reported, stderr=b"")

    monkeypatch.setattr(supply.subprocess, "run", run)
    supply.probe(kind, VERSION)
    assert len(calls) == 1
    with pytest.raises(ValueError, match="exact version probe"):
        supply.probe(kind, "9.9.9")


def test_optional_docker_targets_preserve_default_codex_target():
    text = (ROOT / "Dockerfile").read_text()
    assert "ARG NATIVE_TOOL_IMAGE=scratch" in text
    assert text.rsplit("FROM ", 1)[1].startswith("runtime AS native-codex\n")
    assert "FROM ${NATIVE_TOOL_IMAGE} AS native-tool-supply" in text
    for kind in supply.COMMANDS:
        stage = text.split(f"FROM native-tool-runtime AS {kind}\n", 1)[1].split(
            "\nFROM ", 1
        )[0]
        assert f'install --image "$NATIVE_TOOL_IMAGE" --kind {kind}' in stage
        assert f"probe --kind {kind}" in stage
        assert "USER 10001:10001\nRUN --network=none" in stage
