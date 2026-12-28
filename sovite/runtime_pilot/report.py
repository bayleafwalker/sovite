"""Offline diagnostic report for paired trial streams. Never dispatch or qualify."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path
from statistics import median

from .contract import BACKENDS, DEFAULTS, JOB_UID, POPULATION, Plan, unique_object

CASES = tuple(case for case in DEFAULTS if case != "density-20")
RESUMED = {*POPULATION, "overnight", "worker-loss"}
HEX_ID = re.compile("[0-9a-f]{32}")
EVENT_FIELDS = {"schema", "trial", "backend", "case", "phase", "at", "session", "identity"}
PHASES = {
    "started", "allocating", "ready", "suspending", "suspended", "holding", "revoked",
    "denied", "releasing", "released", "cleanup", "cleaned", "uncertain", "awaiting_disruption",
    "resuming",
}
RESULT_FIELDS = {
    "schema", "trial", "backend", "case", "guest_image", "runner_image", "idle_seconds",
    "started_at", "ended_at", "status", "reason", "cleanup", "samples",
}
SAMPLE_FIELDS = {"session", "start_ms", "resume_ms", "memory", "scratch", "outcome"}
RESOURCE_PAIRS = (("baseline_rss_bytes", "idle_rss_bytes"), ("snapshot_before_bytes", "snapshot_idle_bytes"))


def require(condition, message):
    if not condition:
        raise ValueError(message)


def timestamp(value):
    require(type(value) is str and "T" in value, "expected UTC timestamp")
    try:
        instant = datetime.fromisoformat(value)
    except ValueError:
        raise ValueError("invalid timestamp") from None
    require(instant.utcoffset() == timedelta(0), "expected UTC timestamp")
    return instant


def invalid_number(_):
    raise ValueError("invalid JSON number")


def records(paths, *, allow_empty=False):
    for path in paths:
        with path.open("rb") as stream:
            index = 0
            for index, line in enumerate(iter(lambda: stream.readline(65537), b""), start=1):
                try:
                    require(len(line) <= 65536, "oversized record")
                    row = json.loads(line.decode(), object_pairs_hook=unique_object,
                                     parse_constant=invalid_number)
                    require(type(row) is dict, "expected JSON object")
                    require(HEX_ID.fullmatch(row.get("trial", "")), "invalid trial ID")
                except (TypeError, ValueError, RecursionError):
                    raise ValueError(f"{path}:{index} invalid JSONL or trial ID") from None
                yield row
            require(index or allow_empty, f"{path} empty evidence stream")


def valid_count(value):
    return type(value) is int and 0 <= value < 2**63


def check_result(row, sessions):
    require(row.keys() == RESULT_FIELDS, "invalid result fields")
    case = row["case"]
    Plan(row["backend"], case, row["guest_image"], row["runner_image"], row["idle_seconds"])
    require(timestamp(row["ended_at"]) >= timestamp(row["started_at"]), "invalid trial window")
    status = row["status"]
    require(status in ("completed", "failed", "inconclusive"), "invalid status")
    require(row["cleanup"] in ("unknown", "confirmed"), "invalid cleanup")
    reason = row["reason"]
    require(type(reason) is str and (reason == "") == (status == "completed"), "invalid reason")
    require(case != "worker-loss" or status != "completed", "worker loss requires outside observation")
    success = status == "completed" or (
        case == "worker-loss" and status == "inconclusive" and reason == "external_witness_required"
    )
    samples = row["samples"]
    count = POPULATION.get(case, 1)
    require(type(samples) is list and len(samples) <= count, "invalid sample count")
    if success:
        require(row["cleanup"] == "confirmed" and len(samples) == count, "incomplete result")
    for sample in samples:
        require(type(sample) is dict and sample.keys() == SAMPLE_FIELDS, "invalid sample fields")
        key = sample["session"]
        require(HEX_ID.fullmatch(key) and key not in sessions, "invalid or repeated session ID")
        sessions.add(key)
        for field in ("start_ms", "resume_ms"):
            require(sample[field] is None or valid_count(sample[field]), "invalid latency")
        require(sample["memory"] in ("same", "cold", "unobserved")
                and sample["scratch"] in ("same", "lost", "unobserved")
                and sample["outcome"] in ("ok", "error", "pending"), "invalid sample outcome")
        if success:
            require(sample["start_ms"] is not None and sample["outcome"] == "ok", "failed sample")
            if case in RESUMED:
                require(sample["resume_ms"] is not None and sample["memory"] != "unobserved"
                        and sample["scratch"] != "unobserved", "missing resume observation")
            else:
                require(sample["resume_ms"] is None and sample["memory"] == sample["scratch"]
                        == "unobserved", "unexpected resume observation")


def read_rounds(path, selected):
    """A missing Job or log still occupies its assigned round."""
    with path.open("rb") as stream:
        raw = stream.read(1024 * 1024 + 1)
    require(len(raw) <= 1024 * 1024, "round sheet too large")
    try:
        data = json.loads(raw.decode(), object_pairs_hook=unique_object, parse_constant=invalid_number)
    except (ValueError, RecursionError):
        raise ValueError("invalid round sheet") from None
    require(type(data) is dict and set(data) == {"schema", "rounds"}
            and data["schema"] == "sovite.pilot-rounds/v1"
            and type(data["rounds"]) is list and data["rounds"], "invalid round sheet")
    slots = {}
    for row in data["rounds"]:
        require(type(row) is dict and set(row) == set(selected), "round scope mismatch")
        for case, jobs in row.items():
            require(type(jobs) is dict and set(jobs) == set(BACKENDS), "missing backend slot")
            for backend, uid in jobs.items():
                if uid is not None:
                    require(type(uid) is str and JOB_UID.fullmatch(uid) and uid not in slots,
                            "invalid or repeated Job UID")
                    slots[uid] = (case, backend)
    return data["rounds"], slots, hashlib.sha256(raw).hexdigest()


def read_trials(paths, selected, slots=None):
    results, active, windows = {}, {}, {}
    starts = {}
    sessions, images, idle = set(), set(), {}
    denied = defaultdict(list)
    for row in records(paths, allow_empty=slots is not None):
        trial = row["trial"]
        case, backend = row.get("case"), row.get("backend")
        require(case in selected and backend in BACKENDS, "unexpected case or backend")
        require(trial not in results, "duplicate final receipt or late event")
        if slots is not None:
            if row.get("schema") == "sovite.pilot-event/v1" and row.get("phase") == "started":
                identity = row.get("identity")
                require(trial not in active and row.get("session") is None
                        and type(identity) is str and identity.startswith("job/"), "invalid Job start")
                uid = identity[4:]
                require(slots.get(uid) == (case, backend) and uid not in starts,
                        "unplanned, reassigned or repeated Job")
                starts[uid] = trial
            else:
                require(trial in active, "missing Job start")
        require(active.setdefault(trial, (case, backend)) == (case, backend), "trial changed identity")
        if row.get("schema") == "sovite.pilot-event/v1":
            require(row.keys() == EVENT_FIELDS and row["phase"] in PHASES, "unexpected event")
            require(row["session"] is None or HEX_ID.fullmatch(row["session"]), "bad event session")
            if case == "revocation" and row["phase"] in {"revoked", "denied", "resuming", "released"}:
                denied[trial].append((row["phase"], row["session"]))
            at = timestamp(row.get("at"))
            if case == "worker-loss" and row["phase"] in ("awaiting_disruption", "resuming"):
                window = windows.setdefault(trial, {})
                require(row["phase"] not in window, "duplicate disruption boundary")
                window[row["phase"]] = (at, row["session"])
            continue
        require(row.get("schema") == "sovite.pilot-result/v1", "unknown receipt schema")
        check_result(row, sessions)
        if case == "revocation" and row["status"] == "completed":
            session = row["samples"][0]["session"]
            require(denied[trial] == [("revoked", session), ("denied", session)],
                    "missing or contradictory revocation evidence")
        images.add((row["guest_image"], row["runner_image"]))
        require(len(images) == 1, "mixed images")
        require(idle.setdefault(case, row["idle_seconds"]) == row["idle_seconds"], "mixed case duration")
        results[trial] = row
        del active[trial]
    require(results or active or slots is not None, "no evidence")
    return results, active, windows, starts


def read_observations(path, results, windows):
    observations = {}
    witness = {"worker_loss_at", "original_uid", "replacement_uid"}
    mandatory = {"schema", "trial", "artifact_sha256"}
    for obs in records([path] if path else [], allow_empty=True):
        trial = obs["trial"]
        require(obs["schema"] == "sovite.pilot-observation/v1"
                and re.fullmatch("[0-9a-f]{64}", obs["artifact_sha256"]), "invalid observation")
        require(trial in results and trial not in observations, "unbound or repeated observation")
        row = results[trial]
        keys = set(mandatory)
        for pair in RESOURCE_PAIRS:
            if set(pair).intersection(obs):
                require(all(valid_count(obs.get(f)) for f in pair), "incomplete resource observation")
                keys.update(pair)
        if witness.intersection(obs):
            keys.update(witness)
            bounds = windows.get(trial, {})
            require(row["case"] == "worker-loss" and len(bounds) == 2, "missing disruption window")
            require(row["samples"] and all(v[1] == row["samples"][0]["session"] for v in bounds.values()),
                    "disruption session mismatch")
            require(timestamp(row["started_at"]) <= bounds["awaiting_disruption"][0]
                    < timestamp(obs["worker_loss_at"]) < bounds["resuming"][0] <= timestamp(row["ended_at"]),
                    "worker loss outside disruption window")
            for name in ("original_uid", "replacement_uid"):
                require(re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,127}", obs[name]), "invalid worker UID")
            require(obs["original_uid"] != obs["replacement_uid"], "worker did not change")
        require(keys == obs.keys() and keys != mandatory, "unexpected or empty observation")
        observations[trial] = obs
    return observations


def usable(row, observations):
    return row["status"] == "completed" or (
        row["status"] == "inconclusive" and row["case"] == "worker-loss"
        and row["reason"] == "external_witness_required"
        and "worker_loss_at" in observations.get(row["trial"], {})
    )


def metrics(row, observation):
    samples = row["samples"]
    metrics = {"start_ms": median(s["start_ms"] for s in samples)}
    if row["case"] in RESUMED:
        metrics["resume_ms"] = median(s["resume_ms"] for s in samples)
        metrics["memory_same_fraction"] = sum(s["memory"] == "same" for s in samples) / len(samples)
        metrics["scratch_same_fraction"] = sum(s["scratch"] == "same" for s in samples) / len(samples)
    for (before, after), name in zip(RESOURCE_PAIRS, ("rss_delta_bytes", "snapshot_delta_bytes")):
        if before in observation:
            metrics[before], metrics[after] = observation[before], observation[after]
            metrics[name] = observation[after] - observation[before]
    return metrics


def paired_stats(pairs, observations):
    # A multi-session trial still accounts for one vote.
    measures = defaultdict(list)
    for left, right in pairs:
        a, b = [metrics(r, observations.get(r["trial"], {})) for r in (left, right)]
        for field in a.keys() & b.keys():
            measures[field].append((a[field], b[field]))
    fields = {"start_ms", "rss_delta_bytes", "snapshot_delta_bytes"} | set(measures)
    return {
        key: {
            "pairs": len(values),
            "sig": median(a for a, _ in values) if values else None,
            "substrate": median(b for _, b in values) if values else None,
            "substrate_minus_sig": median(b - a for a, b in values) if values else None,
        }
        for key in sorted(fields)
        for values in [measures[key]]
    }


def compare(paths, selected=CASES, observations=None, *, rounds=None):
    sheet, slots, digest = read_rounds(rounds, selected) if rounds else (None, None, None)
    rows, unfinished, windows, starts = read_trials(paths, selected, slots)
    evidence = read_observations(observations, rows, windows)
    first = next(iter(rows.values()), {})
    report = {
        "schema": "sovite.pilot-report/v1",
        "guest_image": first.get("guest_image"),
        "runner_image": first.get("runner_image"),
        "unfinished_trials": sorted(unfinished),
        "observation_basis": "unsigned_operator_attestation" if evidence else None,
        "observation_digests": {t: o["artifact_sha256"] for t, o in evidence.items()},
        "execution_coverage_complete": not unfinished,
        "cases": {},
    }
    if sheet:
        report["rounds_sha256"] = digest
    for case in selected:
        groups, counts = [], {}
        for backend in BACKENDS:
            group = [r for r in rows.values() if r["case"] == case and r["backend"] == backend]
            group.sort(key=lambda r: (timestamp(r["started_at"]), r["trial"]))
            groups.append(group)
            counts[backend] = {
                "trials": [r["trial"] for r in group],
                "statuses": dict(Counter(r["status"] for r in group)),
                "unknown_cleanup": sum(r["cleanup"] == "unknown" for r in group),
                "operator_witnesses": sum("worker_loss_at" in evidence.get(r["trial"], {}) for r in group),
                "unfinished": sum(v == (case, backend) for v in unfinished.values()),
            }
        assignments = []
        if sheet:
            good = []
            for backend in BACKENDS:
                counts[backend]["missing"] = sum(row[case][backend] not in starts for row in sheet)
            for number, row in enumerate(sheet, 1):
                trials = {b: starts.get(row[case][b]) for b in BACKENDS}
                if None in trials.values():
                    status = "missing"
                elif any(t in unfinished for t in trials.values()):
                    status = "unfinished"
                else:
                    pair = tuple(rows[t] for t in trials.values())
                    status = "excluded"
                    if all(usable(r, evidence) for r in pair):
                        good.append(pair)
                        status = "usable"
                assignments.append({"round": number, "jobs": row[case], "trials": trials, "status": status})
            excluded = sum(a["status"] == "excluded" for a in assignments)
            unpaired = len(sheet) - len(good) - excluded
        else:
            matched = list(zip(*groups))
            good = [pair for pair in matched if all(usable(r, evidence) for r in pair)]
            # A missing final receipt could shift every later chronological pairing.
            if any(c == case for c, _ in unfinished.values()):
                good = []
            unpaired = abs(len(groups[0]) - len(groups[1]))
            excluded = len(matched) - len(good)
        if not good or unpaired or excluded:
            report["execution_coverage_complete"] = False
        report["cases"][case] = {
            "counts": counts,
            "sessions_per_trial": POPULATION.get(case, 1),
            "idle_seconds": next((r["idle_seconds"] for g in groups for r in g), None),
            "unpaired": unpaired,
            "excluded_pairs": excluded,
            "usable_pairs": len(good),
            "medians": paired_stats(good, evidence),
        }
        if assignments:
            report["cases"][case]["rounds"] = assignments
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--case", action="append", choices=DEFAULTS, help="restrict to this case (repeatable)")
    parser.add_argument("--observations", type=Path)
    parser.add_argument("--rounds", type=Path, help="pair by planned Job UIDs, including missing attempts")
    parser.add_argument("streams", nargs="+", type=Path)
    args = parser.parse_args(argv)
    try:
        result = compare(args.streams, args.case or CASES, args.observations, rounds=args.rounds)
    except (ValueError, OSError, TypeError, KeyError) as error:
        parser.error(str(error) if isinstance(error, (ValueError, OSError)) else "invalid evidence shape")
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["execution_coverage_complete"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
