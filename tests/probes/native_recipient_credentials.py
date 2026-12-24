"""Disposable Docker process/credential boundary probe using synthetic inputs only.

Uses the rendered opt-in Nginx config, actual Sovite relay/client/recipient,
separate container PID/mount namespaces, and a shared isolated loopback network.
The fixture owner and native subprocess are synthetic and make no provider calls.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import tempfile
import time
import uuid
from pathlib import Path

import yaml

from sovite import policy
from sovite.native_permit import attempt_proof, body_digest

ROOT = Path(__file__).resolve().parents[2]
HARNESS_TOKEN = "synthetic-harness-bearer-000000000000"
PERMIT_TOKEN = "synthetic-permit-token-00000000000000"
PROBE = """import json, os, stat
from pathlib import Path
visible = set()
for process in Path('/proc').iterdir():
    if process.name.isdecimal():
        try:
            visible.update(entry.split(b'=', 1)[0] for entry in (process / 'environ').read_bytes().split(b'\\0'))
        except OSError:
            pass
socket = Path('/recipient-permit/permit.sock')
write_denied = False
try:
    marker = socket.parent / 'guest-write-probe'
    marker.write_text('synthetic')
    marker.unlink()
except OSError:
    write_denied = True
print(json.dumps({
    'harness_bearer_visible': b'SOVITE_HARNESS_TOKEN' in visible,
    'permit_token_visible': b'SOVITE_NATIVE_PERMIT_TOKEN' in visible,
    'tls_key_visible': Path('/harness-tls/tls.key').is_file(),
    'owner_ca_visible': Path('/owner-trust/ca.crt').is_file(),
    'socket_visible': socket.exists() and stat.S_ISSOCK(socket.stat().st_mode),
    'socket_directory_write_denied': write_denied,
}))
"""
RUNNER = """import json, sys, uvicorn
from sovite.adapters import AdapterRunner
from sovite.harness_api import create_app
async def synthetic(self, recipe, task, task_id, *, isolated):
    raw = await self.native_process([sys.executable, '/fixture/probe.py'], cwd='/tmp',
                                    env={'PATH':'/usr/local/bin:/usr/bin:/bin', 'HOME':'/tmp'}, prompt='')
    return {'answer': json.loads(raw)}
AdapterRunner.run_native = synthetic
uvicorn.run(create_app(), host='127.0.0.1', port=8090, access_log=False)
"""
OWNER = """import json, os, uvicorn
from pathlib import Path
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from sovite.native_permit import CHECK_PATH, valid_check_payload
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
expected = json.load(open('/fixture/expected.json'))
@app.post(CHECK_PATH)
async def check(request: Request):
    value = await request.json()
    if (request.headers.get('authorization') != 'Bearer ' + os.environ['FIXTURE_OWNER_TOKEN']
            or not valid_check_payload(value) or any(value[k] != expected[k] for k in expected)
            or Path('/fixture/revoked').exists()):
        return JSONResponse({'code':'permit_denied'}, status_code=403)
    return {'nonce':value['nonce'], 'ttl_ms':3000}
uvicorn.run(app, host='127.0.0.1', port=8444, access_log=False,
            ssl_certfile='/fixture/tls.crt', ssl_keyfile='/fixture/tls.key')
"""
CLIENT = """import json, ssl, sys, httpx
from sovite.native_permit import PROOF_HEADER
fixture = json.load(open('/fixture/request.json'))
context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
context.load_verify_locations('/fixture/public-ingress.crt')
with httpx.Client(base_url='https://127.0.0.1:8443', verify=context, trust_env=False, timeout=5) as client:
    if sys.argv[1] == 'ready':
        assert client.get('/health/live').status_code == 200
        assert client.get('/health/ready').status_code == 200
    else:
        body, headers = fixture['body'], fixture['headers']
        response = client.post('/run-fenced', json=body, headers=headers)
        if sys.argv[1] == 'revoked':
            assert response.status_code == 403, response.status_code
        else:
            assert response.status_code == 200, response.status_code
            result = response.json()['answer']
            assert result == {'harness_bearer_visible': True, 'permit_token_visible': False,
                'tls_key_visible': False, 'owner_ca_visible': False, 'socket_visible': True,
                'socket_directory_write_denied': True}, result
            assert client.post('/run-fenced', json=body, headers=headers).json()['answer'] == result
            assert client.post('/run-fenced', json=body, headers={**headers, PROOF_HEADER:'f'*64}).status_code == 403
            assert client.post('/run-fenced?extra=1', json=body, headers=headers).status_code == 404
            assert client.get('/run-fenced').status_code == 403
            assert client.post('/run', json=body, headers=headers).status_code == 404
            cancel = {k: body[k] for k in ('task_id', 'agent_id', 'configuration_revision')}
            assert client.post('/cancel', json=cancel, headers=headers).json()['status'] == 'not_running'
            print(json.dumps(result, sort_keys=True))
"""


def run(*command, check=True):
    completed = subprocess.run(
        command, capture_output=True, text=True, timeout=45, check=False
    )
    if check and completed.returncode:
        raise RuntimeError(
            f"{command[0]} disposable probe step failed (exit {completed.returncode})"
        )
    return completed


def write(path, content):
    path.write_text(content)
    path.chmod(0o644)


def mount(source, target, *, readonly=True):
    return [
        "--mount",
        f"type=bind,source={source},target={target}"
        + (",readonly" if readonly else ""),
    ]


def cert(directory):
    run(
        "openssl",
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-days",
        "1",
        "-subj",
        "/CN=localhost",
        "-addext",
        "subjectAltName=IP:127.0.0.1,DNS:localhost",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-keyout",
        str(directory / "tls.key"),
        "-out",
        str(directory / "tls.crt"),
    )
    (directory / "tls.key").chmod(0o444)
    (directory / "tls.crt").chmod(0o444)


def probe(runtime_image, nginx_image):
    names = []
    prefix = "sovite-recipient-probe-" + uuid.uuid4().hex[:8]
    options = [
        "--user",
        "10001:10001",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges:true",
        "--tmpfs",
        "/tmp:rw,nosuid,nodev,size=64m",
    ]
    source = mount(ROOT / "sovite", "/app/sovite")
    with tempfile.TemporaryDirectory(prefix="sovite-recipient-boundary-") as temporary:
        lab = Path(temporary)
        runner, owner, ingress, sock = (
            lab / part for part in ("runner", "owner", "ingress", "socket")
        )
        for directory in (runner, owner, ingress, sock):
            directory.mkdir()
        sock.chmod(
            0o777
        )  # Test host bind directory; only the relay mounts it writable.
        cert(owner)
        cert(ingress)
        write(runner / "public-ingress.crt", (ingress / "tls.crt").read_text())
        write(runner / "probe.py", PROBE)
        write(runner / "runner.py", RUNNER)
        write(runner / "client.py", CLIENT)
        write(owner / "owner.py", OWNER)
        bundle, _ = policy.load_bundle(ROOT / "config/platform.ollama.yaml")
        harness = next(h for h in bundle["harnesses"] if h["id"] == "native-codex")
        harness["endpoint"] = "https://native-harness:8443/run-fenced"
        harness["cancel_endpoint"] = "https://native-harness:8443/cancel"
        harness["tls_trust"] = "native-recipient"
        grant = next(g for g in bundle["grants"] if g["id"] == "native-code-review")
        grant.update(input_class="C0", output_class="C0")
        bundle = policy.validate_bundle(bundle)
        write(runner / "bundle.yaml", yaml.safe_dump(bundle))
        recipe = policy.resolve_recipe(bundle, grant["id"])
        body = {
            "task_id": "fixture-probe",
            "agent_id": "code-review",
            "configuration_revision": recipe["generation"],
            "input": {"task": "public synthetic inspection"},
        }
        proof = attempt_proof("b" * 32, body)
        write(
            owner / "expected.json",
            json.dumps(
                {
                    "task_id": body["task_id"],
                    "proof": proof,
                    "body_digest": body_digest(body),
                }
            ),
        )
        write(
            runner / "request.json",
            json.dumps(
                {
                    "body": body,
                    "headers": {
                        "Authorization": "Bearer " + HARNESS_TOKEN,
                        "Idempotency-Key": body["task_id"],
                        "Sovite-Attempt-Proof": proof,
                    },
                }
            ),
        )
        render = run(
            "helm",
            "template",
            "sovite",
            str(ROOT / "deploy/helm/sovite"),
            "--set",
            "nativeHarness.enabled=true",
            "--set",
            "nativePermit.enabled=true",
        )
        config = next(
            row
            for row in yaml.safe_load_all(render.stdout)
            if row
            and row["kind"] == "ConfigMap"
            and row["metadata"]["name"] == "sovite-native-recipient-tls"
        )
        write(ingress / "nginx.conf", config["data"]["nginx.conf"])

        def start(name, network, image, args, mounts=(), env=(), entrypoint="python"):
            full_name = prefix + "-" + name
            completed = run(
                "docker",
                "run",
                "-d",
                "--name",
                full_name,
                "--network",
                network,
                *options,
                *mounts,
                *(flag for pair in env for flag in ("-e", pair)),
                "--entrypoint",
                entrypoint,
                image,
                *args,
            )
            names.append(completed.stdout.strip())
            return full_name

        try:
            # Positive same-UID control, equivalent to the previous secret mounts.
            baseline = run(
                "docker",
                "run",
                "--rm",
                "--network",
                "none",
                *options,
                *mount(runner, "/fixture"),
                *mount(ingress, "/harness-tls"),
                "-e",
                "SOVITE_NATIVE_PERMIT_TOKEN=" + PERMIT_TOKEN,
                "-e",
                "SOVITE_HARNESS_TOKEN=" + HARNESS_TOKEN,
                "--entrypoint",
                "python",
                runtime_image,
                "-c",
                "import subprocess,sys; subprocess.run([sys.executable,'/fixture/probe.py'],env={'PATH':'/usr/local/bin:/usr/bin:/bin'},check=True)",
            )
            prior = json.loads(baseline.stdout)
            assert (
                prior["permit_token_visible"]
                and prior["tls_key_visible"]
                and prior["harness_bearer_visible"]
            )
            guest = start(
                "guest",
                "none",
                runtime_image,
                ["/fixture/runner.py"],
                [
                    *source,
                    *mount(runner, "/fixture"),
                    *mount(sock, "/recipient-permit"),
                ],
                [
                    "PYTHONPATH=/app",
                    "SOVITE_BUNDLE_PATH=/fixture/bundle.yaml",
                    "SOVITE_HARNESS_AGENT_ID=code-review",
                    "SOVITE_HARNESS_TOKEN=" + HARNESS_TOKEN,
                    "SOVITE_NATIVE_QUALIFICATION_ONLY=1",
                    "SOVITE_HARNESS_STATE_PATH=/tmp/harness",
                    "SOVITE_NATIVE_PERMIT_SOCKET=/recipient-permit/permit.sock",
                ],
            )
            network = "container:" + guest
            owner_name = start(
                "owner",
                network,
                runtime_image,
                ["/fixture/owner.py"],
                [*source, *mount(owner, "/fixture")],
                ["PYTHONPATH=/app", "FIXTURE_OWNER_TOKEN=" + PERMIT_TOKEN],
            )
            relay = start(
                "relay",
                network,
                runtime_image,
                ["-m", "sovite.native_permit_relay"],
                [
                    *source,
                    *mount(sock, "/recipient-permit", readonly=False),
                    *mount(owner / "tls.crt", "/owner-trust/ca.crt"),
                ],
                [
                    "PYTHONPATH=/app",
                    "SOVITE_NATIVE_PERMIT_SOCKET=/recipient-permit/permit.sock",
                    "SOVITE_NATIVE_PERMIT_ORIGIN=https://127.0.0.1:8444",
                    "SOVITE_NATIVE_PERMIT_CA=/owner-trust/ca.crt",
                    "SOVITE_NATIVE_PERMIT_TOKEN=" + PERMIT_TOKEN,
                ],
            )
            tls = start(
                "tls",
                network,
                nginx_image,
                ["-c", "/etc/nginx/native-recipient.conf", "-g", "daemon off;"],
                [
                    *mount(ingress / "nginx.conf", "/etc/nginx/native-recipient.conf"),
                    *mount(ingress / "tls.crt", "/harness-tls/tls.crt"),
                    *mount(ingress / "tls.key", "/harness-tls/tls.key"),
                ],
                entrypoint="nginx",
            )
            for _ in range(50):
                if (
                    run(
                        "docker",
                        "exec",
                        guest,
                        "python",
                        "/fixture/client.py",
                        "ready",
                        check=False,
                    ).returncode
                    == 0
                ):
                    break
                time.sleep(0.2)
            else:
                raise RuntimeError("recipient fixture did not become ready")
            run("docker", "exec", tls, "test", "-r", "/harness-tls/tls.key")
            run(
                "docker",
                "exec",
                relay,
                "python",
                "-c",
                "import os; assert os.getenv('SOVITE_NATIVE_PERMIT_TOKEN')",
            )
            namespaces = [
                run(
                    "docker", "exec", name, "readlink", "/proc/self/ns/pid"
                ).stdout.strip()
                for name in (guest, owner_name, relay, tls)
            ]
            assert len(set(namespaces)) == 4
            result = json.loads(
                run(
                    "docker", "exec", guest, "python", "/fixture/client.py", "first"
                ).stdout
            )
            (owner / "revoked").touch()
            run("docker", "exec", guest, "python", "/fixture/client.py", "revoked")
            return {
                "same_uid_positive_control": prior,
                "separated_containers": result,
                "distinct_pid_namespaces": True,
                "cached_read_after_revocation_denied": True,
                "provider_calls": 0,
                "qualified": False,
            }
        finally:
            for name in reversed(names):
                run("docker", "rm", "-f", name, check=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime-image", required=True)
    parser.add_argument("--nginx-image", required=True)
    arguments = parser.parse_args()
    print(
        json.dumps(
            probe(arguments.runtime_image, arguments.nginx_image), sort_keys=True
        )
    )
