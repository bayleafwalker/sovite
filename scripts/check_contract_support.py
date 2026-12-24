#!/usr/bin/env python3
"""Check the repository-repair contract against the releases Sovite still supports.

Needs a Vuoro checkout with its contract tools installed (tools/contracts/USAGE.md there).
Generates the current contract and requires it to work both ways with every supported
release. Then makes two breaking changes and requires the check to refuse each.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "contracts/repository-repair-v1"
SUPPORT = ROOT / "contracts/support/repository-repair-v1/support.json"
CONTRACT_ID = "sovite.repository-repair.v1"
SUBMISSION = "model RepairSubmission {"
ACTIVATION = '@route("/api/repository-runs/v1/runs/{run_id}/attempts/{attempt_id}/activation") @get'


class Failed(Exception):
    pass


def replace_once(text: str, old: str, new: str) -> str:
    if text.count(old) != 1:
        raise Failed(f"the contract no longer holds exactly one {old!r}; update this check")
    return text.replace(old, new)


def run(vuoro: Path, script: str, *arguments: str) -> subprocess.CompletedProcess[str]:
    environment = {**os.environ,
                   "PYTHONPATH": str(vuoro / "packages/vuoro-contracts/src"),
                   "VUORO_CONTRACT_PYTHON": str(vuoro / "tools/contracts/.venv/bin/python")}
    return subprocess.run(
        [str(vuoro / ".venv/bin/python"), str(vuoro / "scripts/contracts" / script), *arguments],
        cwd=vuoro, env=environment, capture_output=True, text=True, timeout=600)


def compatibility(vuoro: Path, source: Path, output: Path) -> tuple[int, dict]:
    generated = run(vuoro, "generate.py", "--source", str(source), "--output", str(output),
                    "--contract-id", CONTRACT_ID, "--write")
    if generated.returncode:
        raise Failed(f"generation failed: {generated.stdout}{generated.stderr}".strip())
    result = run(vuoro, "compatibility.py", "--support", str(SUPPORT), "--candidate", str(output))
    try:
        return result.returncode, json.loads(result.stdout)
    except ValueError:
        raise Failed(f"no report: {result.stdout}{result.stderr}".strip()) from None


def broken_source(target: Path, name: str) -> Path:
    """A copy of the contract with the next minor version and one breaking change."""
    shutil.copytree(SOURCE, target)
    contract = json.loads((target / "contract.json").read_text())
    major, minor, _ = contract["contractVersion"].split(".")
    contract["contractVersion"] = f"{major}.{int(minor) + 1}.0"
    text = (target / "main.tsp").read_text()
    if name == "required request field":
        text = replace_once(text, SUBMISSION, SUBMISSION + "\n  added_field: string;")
    else:
        text = replace_once(text, ACTIVATION, ACTIVATION.replace("/activation", "/activated"))
    (target / "main.tsp").write_text(text)
    (target / "contract.json").write_text(json.dumps(contract))
    return target


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--vuoro", type=Path, required=True)
    vuoro = parser.parse_args().vuoro.resolve()
    declared = [entry["contractVersion"] for entry in json.loads(SUPPORT.read_text())["releases"]
                if entry["status"] == "supported"]
    try:
        if len(declared) < 2:
            raise Failed("support.json must declare the current and the previous release")
        with tempfile.TemporaryDirectory() as scratch:
            work = Path(scratch)
            code, report = compatibility(vuoro, SOURCE, work / "current")
            checked = [row["release"] for row in report["matrix"]
                       if row["oldClientNewServer"] and row["newClientOldServer"]]
            print(json.dumps(report, indent=2))
            if code or report["problems"] or checked != declared:
                raise Failed("the current contract breaks a supported release")
            for name, word in (("required request field", "repositoryRepairSubmit"),
                               ("moved operation", "repositoryNativeActivationRead")):
                slug = re.sub(r"\W", "-", name)
                code, report = compatibility(
                    vuoro, broken_source(work / f"source-{slug}", name), work / slug)
                if code != 1 or not any(word in problem for problem in report["problems"]):
                    raise Failed(f"a breaking change passed: {name}")
                print(f"refused as expected, {name}: {report['problems'][0]}")
    except Failed as error:
        print(f"contract support check failed: {error}")
        return 1
    print("contract support check passed for " + ", ".join(declared))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
