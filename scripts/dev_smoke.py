#!/usr/bin/env python3
"""End-to-end development smoke: ./dev smoke.

Installs a throwaway local platform (scripts/local_platform.py), starts the API
and a worker on a free loopback port, runs one job on the synthetic model
adapter, and checks the result against its recorded SHA-256. Needs no GPU,
provider credential or network.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.request
import uuid

ROOT = Path(__file__).resolve().parents[1]
GRANT = "incident-forensics"


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def platform_processes(state):
    """Processes carrying this run's state directory, whoever their parent is now."""
    marker = str(state).encode()
    found = []
    for entry in Path("/proc").iterdir():
        if entry.name.isdigit() and int(entry.name) != os.getpid():
            try:
                if b"SOVITE_ARTIFACT_PATH=" + marker in (entry / "environ").read_bytes():
                    found.append(int(entry.name))
            except OSError:
                continue
    return found


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--keep", action="store_true", help="keep the temporary state and logs")
    args = parser.parse_args()
    started = time.monotonic()
    state = Path(tempfile.mkdtemp(prefix="sovite-smoke-"))
    env = {key: value for key, value in os.environ.items() if not key.startswith("SOVITE_")}
    env["SOVITE_LOCAL_STATE"] = str(state)

    def local(*arguments):
        result = subprocess.run([sys.executable, "scripts/local_platform.py", *arguments], cwd=ROOT, env=env,
                                capture_output=True, text=True, timeout=180)
        if result.returncode:
            raise RuntimeError(f"local_platform.py {arguments[0]} failed:\n{result.stdout[-2000:]}{result.stderr[-2000:]}")

    def interrupted(signum, frame):
        raise KeyboardInterrupt

    for name in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(name, interrupted)
    succeeded = False
    try:
        port = free_port()
        local("init", "--venv", str(Path(sys.prefix)), "--skip-dependencies", "--port", str(port))
        local("start")
        info = json.loads((state / "installation.json").read_text())
        origin = info["environment"]["SOVITE_PUBLIC_ORIGIN"]
        token = info["environment"]["SOVITE_OPERATOR_TOKEN"]
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

        def call(path, body=None):
            headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json"}
            data = None if body is None else json.dumps(body).encode()
            with opener.open(urllib.request.Request(origin + path, data=data, headers=headers), timeout=15) as response:
                return response.read()

        job = json.loads(call("/api/jobs", {"grant_id": GRANT, "task": "synthetic development smoke",
                                           "idempotency_key": "smoke-" + uuid.uuid4().hex}))
        deadline = time.monotonic() + 60
        while job["status"] != "completed":
            if job["status"] in {"failed", "cancelled"} or time.monotonic() > deadline:
                raise RuntimeError(f"job {job['id']} did not complete; last status {job['status']}")
            time.sleep(0.2)
            job = json.loads(call("/api/jobs/" + job["id"]))
        body = call(f"/api/jobs/{job['id']}/artifact")
        database = sqlite3.connect(f"file:{state / 'control.db'}?mode=ro", uri=True)
        try:
            (recorded,) = database.execute("SELECT artifact_sha256 FROM jobs WHERE id = ?", (job["id"],)).fetchone()
        finally:
            database.close()
        actual = hashlib.sha256(body).hexdigest()
        if not recorded or recorded != actual:
            raise RuntimeError(f"result hash mismatch: recorded {recorded}, read {actual}")
        if b"synthetic" not in body.lower():
            raise RuntimeError("result is not identified as synthetic output")
        local("stop")
        succeeded = True
        print(f"smoke passed: job {job['id']} on port {port}, sha256 {actual[:16]}..., "
              f"{time.monotonic() - started:.1f} s")
    except KeyboardInterrupt:
        print("smoke interrupted", file=sys.stderr)
    except Exception as error:
        print(f"smoke failed: {error}", file=sys.stderr)
        for log in sorted(state.glob("*.log")):
            print(f"--- {log.name}\n{log.read_text(errors='replace')[-2000:]}", file=sys.stderr)
    finally:
        for name in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            signal.signal(name, signal.SIG_IGN)
        # After a clean stop nothing remains; otherwise end exactly this run's processes.
        left = platform_processes(state)
        if succeeded and left:
            print(f"smoke failed: processes survived stop: {left}", file=sys.stderr)
            succeeded = False
        for pid in left:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        if args.keep:
            print(f"state kept in {state}")
        else:
            shutil.rmtree(state, ignore_errors=True)
    return 0 if succeeded else 1


if __name__ == "__main__":
    raise SystemExit(main())
