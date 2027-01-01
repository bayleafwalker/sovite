import asyncio
import base64
import hashlib
import json
import shutil
import socket
import subprocess

import pytest

from sovite import policy
from sovite.worker import Worker
from test_result_access import installed, configure
from test_subscription_providers import auth_bytes, provider_bundle, provision_auth
from test_workflow_admission import request as api_request


def bundle_for(mirror, cli="codex"):
    bundle = provider_bundle(cli + "-subscription")
    bundle["harnesses"][0].update(kind="coordinator-" + cli, repository={
        "id": "fixture", "mirror_root": str(mirror), "branch": "main", "synthetic": True,
        "allowed_areas": ["src"]})
    return bundle


@pytest.mark.parametrize("synthetic", [False, None])
def test_synthetic_required(synthetic):
    bundle = bundle_for("/mirror")
    repo = bundle["harnesses"][0]["repository"]
    if synthetic is None:
        del repo["synthetic"]
    else:
        repo["synthetic"] = synthetic
    with pytest.raises(policy.PolicyError, match="declared synthetic") as error:
        policy.validate_bundle(bundle)
    assert error.value.code == "coordinator_synthetic_only"


def test_development_required():
    bundle = bundle_for("/mirror")
    bundle["mode"] = "enforced"
    with pytest.raises(policy.PolicyError, match="development mode") as error:
        policy.validate_bundle(bundle)
    assert error.value.code == "coordinator_development_only"


def git(path, *args):
    return subprocess.check_output(["git", "-c", "core.hooksPath=/dev/null", "-c", "user.name=Test", "-c", "user.email=t@example.invalid",
                                    "-C", str(path), *args], text=True).strip()


def access_token(exp):
    payload = base64.urlsafe_b64encode(json.dumps({"exp": exp}).encode()).rstrip(b"=")
    return "header." + payload.decode() + ".signature"


@pytest.mark.skipif(not shutil.which("bwrap"), reason="requires Bubblewrap")
@pytest.mark.parametrize("cli,extra,error", [
    ("codex", "", None),
    ("codex", """python3 - <<'PY'
import os, pathlib
p = pathlib.Path(os.environ['CODEX_HOME']) / 'auth.json'
import json, subprocess
original = p.read_bytes()
auth = json.loads(original)
auth['tokens'].update(access_token='new-access', refresh_token='new-refresh')
p.write_text(json.dumps(auth))
pathlib.Path('src/change').write_text(auth['tokens']['access_token'])
subprocess.run(['git', 'commit', '-qam', 'rotated'], check=True)
p.write_bytes(original)
PY""", "native_runtime_failed"),
    ("codex", """python3 - <<'PY'
import os, pathlib
p = pathlib.Path(os.environ['CODEX_HOME']) / 'auth.json'
p.unlink()
os.mkfifo(p)
PY""", "native_runtime_failed"),
    ("codex", """python3 - <<'PY'
import os, pathlib, json, socket
auth = json.loads((pathlib.Path(os.environ['CODEX_HOME']) / 'auth.json').read_text())
assert auth['tokens']['refresh_token'] == 'sovite-refresh-disabled'
with socket.create_connection(('127.0.0.1', 18080), 2) as sock:
    sock.sendall(b'CONNECT auth.openai.com:443 HTTP/1.1\\r\\n\\r\\n')
    assert b'403' in sock.recv(256)
PY""", None),
    ("codex", "expired", "coordinator_access_token_lifetime"),
    ("claude", """python3 - <<'PY'
import pathlib
blob = pathlib.Path('src/blob')
blob.write_bytes(bytes(1024 * 1024))
for i in range(32):
    (blob.parent / str(i)).hardlink_to(blob)
PY
git add src
git commit -qm expanded""", "coordinator_checkout_too_large"),
    ("claude", 'echo "$CLAUDE_CODE_OAUTH_TOKEN" > src/change; git commit -qam secret',
     "coordinator_credential_in_result"),
    ("codex", 'echo refresh > src/change; git commit -qam secret; git revert --no-edit HEAD',
     "coordinator_credential_in_result"),
    ("claude", 'git commit --allow-empty -qm "$CLAUDE_CODE_OAUTH_TOKEN"',
     "coordinator_credential_in_result"),
    ("claude", r'printf " \t%s\n" "$CLAUDE_CODE_OAUTH_TOKEN" > src/change; git commit -qam padded',
     "coordinator_credential_in_result"),
    ("claude", "bundle-header", "coordinator_credential_in_result"),
    ("claude", "limit-refusal", "coordinator_limits_unavailable"),
    ("claude", "network", None), ("claude", "", None),
    ("claude", "echo dirty > src/dirty", "coordinator_dirty_candidate"),
    ("codex", "git switch -qc other", "coordinator_branch_changed"),
    ("codex", "echo outside > other; git add other; git commit -qm outside", "coordinator_candidate_ineligible"),
])
def test_coordinator_session(installed, tmp_path, cli, extra, error, monkeypatch, request):
    platform, _ = installed
    src = tmp_path / "source"
    src.mkdir()
    git(src, "init", "-b", "main")
    (src / "src").mkdir()
    (src / "src/base").write_text("initial")
    git(src, "add", ".")
    git(src, "commit", "-m", "initial")
    base = git(src, "rev-parse", "HEAD")
    mirror = tmp_path / "mirror.git"
    git(src, "clone", "--bare", ".", str(mirror))
    bundle = bundle_for(mirror, cli)
    executable = tmp_path / "lib/node_modules/@fixture" / cli / "bin/cli"
    executable.parent.mkdir(parents=True)
    (executable.parent / "support.py").write_text("installed = True")
    alias = tmp_path / cli
    alias.symlink_to(executable)
    monkeypatch.setenv("SOVITE_COORDINATOR_SCRATCH_MIB", "32")
    token = "test-token"
    if extra == "bundle-header":
        # PACK occurs in the decoded bundle header, outside the Git objects.
        token, extra = "PACK", ""
    if extra == "limit-refusal":
        monkeypatch.setenv("SOVITE_COORDINATOR_CONTAINER", "1")
        monkeypatch.setenv("SOVITE_COORDINATOR_PROCESSES", "1")
    if extra == "network":
        # Stand in for the public TLS peer after the CONNECT allowlist.
        first = True

        async def open_provider(host):
            nonlocal first
            assert host == "api.anthropic.com"
            local, peer = socket.socketpair()
            peer.sendall(b"fixture-peer")
            if first:
                peer.close()
                first = False
            else:
                request.addfinalizer(peer.close)
            return await asyncio.open_connection(sock=local)

        monkeypatch.setattr("sovite.coordinator_proxy._public_connection", open_provider)
        tcp = socket.socket()
        tcp.bind(("127.0.0.1", 0))
        request.addfinalizer(tcp.close)
        tcp.listen()
        abstract = socket.socket(socket.AF_UNIX)
        abstract.bind(b"\0")
        request.addfinalizer(abstract.close)
        abstract.listen()
        extra = f"""python3 - <<'PY'
import socket, errno, os, time
for family, address in [(socket.AF_INET, {tcp.getsockname()!r}), (socket.AF_UNIX, {abstract.getsockname()!r}),
                        (socket.AF_INET, ('192.168.1.1', 12345)), (socket.AF_INET, ('203.0.113.1', 443))]:
    with socket.socket(family) as sock:
        sock.settimeout(1)
        result = sock.connect_ex(address)
        if family == socket.AF_INET and address[0] != '127.0.0.1':
            assert result == errno.ENETUNREACH
        else:
            assert result == errno.ECONNREFUSED
with socket.create_connection(('127.0.0.1', 18080), 2) as sock:
    sock.sendall(b'CONNECT api.anthropic.com:443 HTTP/1.1\\r\\n\\r\\n')
    assert sock.makefile('rb').read() == b'HTTP/1.1 200 Connection established\\r\\n\\r\\nfixture-peer'
for target in ('127.0.0.1:443', 'example.com:443', 'api.anthropic.com:80', 'chatgpt.com:443'):
    with socket.create_connection(('127.0.0.1', 18080), 2) as sock:
        sock.sendall(('CONNECT ' + target + ' HTTP/1.1\\r\\n\\r\\n').encode())
        assert b'403' in sock.recv(256)
# Leave a descendant holding an established tunnel when the CLI exits.
sock = socket.create_connection(('127.0.0.1', 18080), 2)
sock.sendall(b'CONNECT api.anthropic.com:443 HTTP/1.1\\r\\n\\r\\n')
assert b'200' in sock.recv(256)
if os.fork() == 0:
    time.sleep(60)
PY"""
    executable.write_text(f"""#!/bin/sh
set -eu
test "$PWD" = /work
python3 -c 'from pathlib import Path; assert Path("/runtime/cli").resolve().with_name("support.py").is_file()'
python3 - <<'PY'
import os
for path in ('/work', '/tmp', '/home/session'):
    fs = os.statvfs(path)
    assert fs.f_blocks * fs.f_frsize == 32 << 20
PY
test "$(git config --local protocol.allow)" = never
if (echo escaped > /escaped); then exit 1; fi
case "$*" in *--bare*) exit 3 ;; esac
test ! -e '{mirror}'
test -z "$(git remote)"
test -z "${{FJ_TOKEN:-}}"
test "$(git rev-parse HEAD)" = {base}
if (echo escaped > '{tmp_path}/escaped'); then exit 1; fi
case "$*" in
  *workspace-write*features.shell_tool=true*) test -f "$CODEX_HOME/auth.json" ;;
  *--tools*Bash*) test "$CLAUDE_CODE_OAUTH_TOKEN" = {token} ;;
  *) exit 2 ;;
esac
echo changed > src/change
git add src/change
git commit -qm changed
{extra}
echo '{{"subtype":"success","result":"ok"}}'
""")
    executable.chmod(0o700)
    bundle["harnesses"][0]["executable"] = str(alias)
    source = provision_auth(monkeypatch, tmp_path)
    access = access_token(1 if extra == "expired" else 4102444800)
    source.write_bytes(auth_bytes(access).replace(b'"id"', b'"unique-id-token"'))
    original = source.read_bytes()
    monkeypatch.setenv("TEST_CLAUDE_TOKEN", f" \t{token}\n")
    monkeypatch.setenv("FJ_TOKEN", "must-not-inherit")
    configure(platform, bundle, return_contract="class-aware")
    row = platform.submit("incident-forensics", "edit", "cloud-codex", "coordinator-test", "C0")
    assert row.resolved["coordinator_base"] == base
    git(src, "commit", "--allow-empty", "-m", "advance")
    git(mirror, "fetch", str(src), "main:main")
    refs = git(mirror, "show-ref")
    worker = Worker(platform)
    job = worker.claim()

    # No clone or verification Git process may block the lease loop.
    def forbid_sync_git(*args, **kwargs):
        pytest.fail("worker invoked synchronous Git")

    with monkeypatch.context() as patch:
        patch.setattr("sovite.repository_sessions._run_git", forbid_sync_git)
        asyncio.run(asyncio.wait_for(worker.execute(job), 20))
    assert source.read_bytes() == original
    job = platform.get_job(row.id)
    assert git(mirror, "show-ref") == refs
    assert not (tmp_path / "escaped").exists()
    url = "/api/coordinator-sessions/" + row.receipt
    assert api_request(platform, "GET", url, token=platform.settings.caller_tokens["stranger"]).status_code == 404
    record = api_request(platform, "GET", url, token=platform.settings.caller_tokens["cloud-codex"]).json()
    if error:
        assert job.status == record["outcome"] == "failed"
        assert job.error_code == error and not job.artifact_key
        assert record["head"] is None and record["base"] == base
        assert record["start"] <= record["stop"]
        return
    assert job.status == "completed", job.error_code
    response = api_request(platform, "POST", "/mcp", token=platform.settings.caller_tokens["cloud-codex"],
        json={"jsonrpc":"2.0", "id":1, "method":"tools/call",
              "params":{"name":"task_status", "arguments":{"receipt": row.receipt}}})
    result = response.json()["result"]["structuredContent"]["result"]
    session, candidate = result["session"], result["candidate"]
    assert session == record
    assert session["base"] == base and session["head"] == candidate["tip_sha"] != base
    assert session["harness"] == "coordinator-" + cli
    assert session["model"] == bundle["models"][0]["model"]
    assert session["start"] <= session["stop"] and session["outcome"] == "completed"
    assert candidate["receipt_projection"]["changed_paths"] == ["src/change"]
    assert "fence" not in candidate["receipt_projection"]
    data = base64.b64decode(candidate["bundle_base64"])
    assert hashlib.sha256(data).hexdigest() == candidate["bundle_sha256"]
    path = tmp_path / "candidate.bundle"
    path.write_bytes(data)
    git(src, "bundle", "verify", str(path))
    git(src, "fetch", str(path), "refs/heads/" + session["branch"])
    assert git(src, "rev-parse", "FETCH_HEAD^") == base
    assert git(src, "show", "FETCH_HEAD:src/change") == "changed"

    if cli == "claude" and not extra:
        # A token present only in the result envelope must also block release.
        monkeypatch.setenv("TEST_CLAUDE_TOKEN", "coordinator-session\n")
        script = executable.read_text().replace("test-token", "coordinator-session")
        executable.write_text(script.replace(base, git(mirror, "rev-parse", "main")))
        row = platform.submit("incident-forensics", "edit", "cloud-codex", "result-token", "C0")
        asyncio.run(worker.execute(worker.claim()))
        refused = platform.get_job(row.id)
        assert refused.error_code == "coordinator_credential_in_result"
        assert not refused.artifact_key


def test_codex_scans_the_normalized_session_token():
    from sovite.coordinator_session import _session_auth
    token = access_token(4102444800)
    secrets = []
    auth = _session_auth(auth_bytes(f" {token}\n").decode(), "2033-05-18T03:33:20+00:00", secrets)
    assert json.loads(auth)["tokens"]["access_token"] == token
    assert token.encode() in secrets


@pytest.mark.parametrize("token", ["opaque", access_token(None), access_token(2000000000),
                                   access_token(2000000030), access_token(1600000000000),
                                   access_token(1600000000000000)])
def test_codex_requires_expiry_beyond_deadline(token):
    from sovite.coordinator_session import RuntimeFailure, _session_auth
    with pytest.raises(RuntimeFailure, match="coordinator_access_token_lifetime"):
        _session_auth(auth_bytes(token).decode(), "2033-05-18T03:33:20+00:00", [])


def test_coordinator_requires_explicit_selection():
    from sovite.route_policy import installed_binding_exclusion
    bundle = bundle_for("/mirror")
    harness = bundle["harnesses"][0]
    model = bundle["models"][0]
    assert policy.native_harness_kind(harness) is None  # fixed answer-only service cannot launch it
    assert installed_binding_exclusion({"selector": {}}, model, harness, []) == "coordinator_requires_explicit_selection"
    assert installed_binding_exclusion({"harness_kind": "coordinator-codex"}, model, harness, []) is None
    harness["kind"] = "native-codex"
    with pytest.raises(policy.PolicyError, match="Only coordinator"):
        policy.validate_bundle(bundle)


def test_coordinator_missing_branch_refused_at_admission(installed, tmp_path):
    from sovite.service import PlatformError
    platform, _ = installed
    mirror = tmp_path / "empty.git"
    git(tmp_path, "init", "--bare", str(mirror))
    configure(platform, bundle_for(mirror))
    with pytest.raises(PlatformError) as error:
        platform.submit("incident-forensics", "edit", "cloud-codex", "missing-branch", "C0")
    assert error.value.code == "coordinator_base_unavailable"
