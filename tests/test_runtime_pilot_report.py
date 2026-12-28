"""Synthetic parser and pairing checks. No runtime is contacted."""

import contextlib
import io
import json
import tempfile
import unittest
from itertools import count
from pathlib import Path

from sovite.runtime_pilot.report import BACKENDS, CASES, RESUMED, compare, main

IMAGE = "example.invalid/probe@sha256:" + "1" * 64
T = "2026-12-20T08:00:{:02d}+00:00"


class ReportTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.stream = Path(directory.name) / "stream"
        self.notes = Path(directory.name) / "observation"
        self.ids = count(1)

    def unique(self):
        return f"{next(self.ids):032x}"

    def trial(self, backend, case="repository", start_ms=11):
        resume = case in RESUMED
        return dict(
            schema="sovite.pilot-result/v1", trial=self.unique(), backend=backend, case=case,
            guest_image=IMAGE, runner_image=IMAGE.replace("1", "2"), idle_seconds=0 if case in {"service", "repository"} else 2,
            started_at=T.format(1), ended_at=T.format(20), cleanup="confirmed",
            status="inconclusive" if case == "worker-loss" else "completed",
            reason="external_witness_required" if case == "worker-loss" else "",
            samples=[dict(session=self.unique(), start_ms=start_ms, resume_ms=100 if resume else None,
                          memory="cold" if resume else "unobserved",
                          scratch="lost" if resume else "unobserved", outcome="ok")
                     for _ in range({"density": 5, "density-20": 20}.get(case, 1))])

    @staticmethod
    def event(row, phase="started", at=1):
        return dict(schema="sovite.pilot-event/v1", backend=row["backend"], case=row["case"],
                    trial=row["trial"], phase=phase, at=T.format(at), identity=None, session=row["samples"][0]["session"])

    @staticmethod
    def observation(row, **fields):
        return dict(schema="sovite.pilot-observation/v1", trial=row["trial"],
                    artifact_sha256="b" * 64, **fields)

    def save(self, *rows, observations=()):
        for file, values in ((self.stream, rows), (self.notes, observations)):
            file.write_text("".join(json.dumps(v) + "\n" for v in values))

    def result(self):
        return compare([self.stream], observations=self.notes)

    def test_all_cases_require_timed_outside_disruption(self):
        rows, notes = [], []
        for backend in BACKENDS:
            for case in CASES:
                row = self.trial(backend, case)
                if case == "revocation":
                    rows.extend([self.event(row, "revoked", 5), self.event(row, "denied", 6)])
                if case == "worker-loss":
                    rows.extend([self.event(row, "awaiting_disruption", 5), self.event(row, "resuming", 15)])
                    notes.append(self.observation(row, worker_loss_at=T.format(8),
                                                  original_uid="old", replacement_uid="new"))
                rows.append(row)
        self.save(*rows)
        stats = self.result()
        self.assertFalse(stats["execution_coverage_complete"])
        self.assertEqual(stats["cases"]["worker-loss"]["excluded_pairs"], 1)
        self.save(*rows, observations=notes)
        stats = self.result()
        self.assertTrue(stats["execution_coverage_complete"])
        loss = stats["cases"]["worker-loss"]
        self.assertEqual(loss["counts"]["sig"]["statuses"], {"inconclusive": 1})
        self.assertEqual(loss["usable_pairs"], 1)
        self.assertEqual(stats["cases"]["density"]["medians"]["resume_ms"]["pairs"], 1)
        for field in ({"worker_loss_at": T.format(15)}, {"original_uid": "new"}):
            self.save(*rows, observations=[notes[0] | field])
            with self.assertRaises(ValueError):
                self.result()

    def test_revocation_needs_denial_and_cannot_release(self):
        row = self.trial("sig", "revocation")
        self.save(row)
        with self.assertRaisesRegex(ValueError, "revocation evidence"):
            self.result()
        self.save(self.event(row, "revoked"), self.event(row, "denied"), self.event(row, "released"), row)
        with self.assertRaisesRegex(ValueError, "revocation evidence"):
            self.result()

    def test_paired_median_is_not_difference_of_medians(self):
        pairs = [(5, 6), (50, 100), (55, 10)]
        rows = [self.trial(b, start_ms=n) for pair in pairs for b, n in zip(BACKENDS, pair)]
        self.save(*rows, observations=[
            self.observation(rows[0], baseline_rss_bytes=200, idle_rss_bytes=540),
            self.observation(rows[1], baseline_rss_bytes=100, idle_rss_bytes=200),
            self.observation(rows[2], baseline_rss_bytes=0, idle_rss_bytes=3)])
        m = self.result()["cases"]["repository"]["medians"]
        self.assertEqual(m["start_ms"], dict(pairs=3, sig=50, substrate=10, substrate_minus_sig=1))
        self.assertEqual(m["rss_delta_bytes"], dict(pairs=1, sig=340, substrate=100, substrate_minus_sig=-240))
        self.assertIsNone(m["snapshot_delta_bytes"]["sig"])

    def test_failure_remains_in_denominator(self):
        failed = dict(self.trial("sig"), samples=[], status="failed", cleanup="unknown", reason="lost")
        self.save(failed, self.trial("substrate"), self.trial("sig"))
        r = self.result()["cases"]["repository"]
        self.assertEqual((r["excluded_pairs"], r["unpaired"], r["usable_pairs"]), (1, 1, 0))
        self.assertEqual(r["counts"]["sig"]["unknown_cleanup"], 1)
        self.assertIsNone(r["medians"]["start_ms"]["substrate"])

    def test_incomplete_stream_differs_from_failed_trial(self):
        row = self.trial("sig")
        self.save(self.event(row))
        self.assertEqual(self.result()["unfinished_trials"], [row["trial"]])
        self.save(row, self.event(row))
        with self.assertRaisesRegex(ValueError, "late event"):
            self.result()

    def test_malformed_receipts_refused(self):
        first, second = [self.trial(b, "density") for b in BACKENDS]
        for field in ({"runner_image": IMAGE.replace("1", "3")}, {"idle_seconds": 9}, {"trial": first["trial"]},
                      {"cleanup": "unknown"}, {"samples": first["samples"]}, {"samples": []},
                      {"case": "test"}, {"unknown": "invalid"}, {"started_at": T.format(21)},
                      {"idle_seconds": True}):
            self.save(first, second | field)
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.result()
        second["samples"][3]["resume_ms"] = False
        self.save(first, second)
        with self.assertRaises(ValueError):
            self.result()

    def test_invalid_observations(self):
        row = self.trial("sig", "overnight")
        obs = self.observation(row, baseline_rss_bytes=1, idle_rss_bytes=2)
        for fields in ({"idle_rss_bytes": -1}, {"trial": self.unique()}, {"artifact_sha256": "bad"},
                       {"snapshot_idle_bytes": 100}, {"idle_rss_bytes": None}, {"worker_loss_at": T.format(9)}):
            self.save(row, observations=[obs | fields])
            with self.assertRaises(ValueError):
                self.result()
        self.save(row, observations=[obs, obs])
        with self.assertRaisesRegex(ValueError, "repeated observation"):
            self.result()

    def test_cli_partial_and_invalid(self):
        self.save(self.trial("sig"), self.trial("substrate"))
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main([str(self.stream)]), 1)
            self.assertEqual(main(["--case", "repository", str(self.stream)]), 0)
        self.stream.write_text('{"trial":"a", "trial":"b"}\n')
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as ex:
            main([str(self.stream)])
        self.assertEqual(ex.exception.code, 2)

    def planned(self, *pairs):
        plan = self.stream.with_name("rounds.json")
        plan.write_text(json.dumps({"schema": "sovite.pilot-rounds/v1",
                                    "rounds": [{"repository": dict(zip(BACKENDS, pair))} for pair in pairs]}))
        return plan

    def started(self, row, uid):
        return dict(schema="sovite.pilot-event/v1", backend=row["backend"], case=row["case"],
                    trial=row["trial"], phase="started", at=row["started_at"], identity="job/" + uid, session=None)

    def test_zero_log_job_never_shifts_later_rounds(self):
        a, b, c, d = [f"00000000-0000-0000-0000-{x:012d}" for x in range(1, 5)]
        left, right, lone = self.trial("sig", start_ms=12), self.trial("substrate", start_ms=15), self.trial("substrate", start_ms=500)
        self.save(self.started(lone, b), lone, self.started(left, c), left, self.started(right, d), right)
        plan = self.planned((a, b), (c, d), (None, None))
        result = compare([self.stream], ["repository"], rounds=plan)
        self.assertFalse(result["execution_coverage_complete"])
        case = result["cases"]["repository"]
        self.assertEqual([r["status"] for r in case["rounds"]], ["missing", "usable", "missing"])
        self.assertEqual(case["medians"]["start_ms"]["substrate_minus_sig"], 3)
        self.assertEqual((case["usable_pairs"], case["unpaired"]), (1, 2))
        self.assertEqual(case["counts"]["sig"]["missing"], 2)
        self.assertIsNone(case["rounds"][0]["trials"]["sig"])
        self.assertEqual(case["rounds"][1]["trials"]["sig"], left["trial"])
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(["--case", "repository", "--rounds", str(plan), str(self.stream)]), 1)
        self.save()
        self.assertEqual(compare([self.stream], ["repository"], rounds=plan)["cases"]["repository"]["unpaired"], 3)

    def test_unfinished_round_is_local_and_no_job_can_be_reassigned(self):
        a, b, c, d = [f"00000000-0000-0000-0000-{x:012d}" for x in range(1, 5)]
        left, right, cut = self.trial("sig"), self.trial("substrate"), self.trial("sig")
        self.save(self.started(cut, a), self.started(left, c), left, self.started(right, d), right)
        plan = self.planned((a, b), (c, d))
        case = compare([self.stream], ["repository"], rounds=plan)["cases"]["repository"]
        self.assertEqual((case["usable_pairs"], case["unpaired"]), (1, 1))
        for pairs in ([(a, b), (b, d)], [(a, b), (d, c)], [(None, b), (c, d)], [(a, b), ("bad", d)]):
            with self.assertRaises(ValueError):
                compare([self.stream], ["repository"], rounds=self.planned(*pairs))
        for records in ((left,), (self.started(left, a), self.started(cut, a)),
                        (self.started(left, a), self.started(left, c)), (self.event(left), left)):
            self.save(*records)
            with self.assertRaises(ValueError):
                compare([self.stream], ["repository"], rounds=self.planned((a, b), (c, d)))

    def test_round_sheet_rejects_mixed_scope_and_preserves_a_failed_pair(self):
        a, b = [f"00000000-0000-0000-0000-{x:012d}" for x in range(1, 3)]
        left = dict(self.trial("sig"), samples=[], status="failed", cleanup="unknown", reason="lost")
        right = self.trial("substrate")
        self.save(self.started(left, a), left, self.started(right, b), right)
        plan = self.planned((a, b))
        case = compare([self.stream], ["repository"], rounds=plan)["cases"]["repository"]
        self.assertEqual((case["excluded_pairs"], case["usable_pairs"], case["unpaired"]), (1, 0, 0))
        self.assertEqual(case["rounds"][0]["status"], "excluded")
        with self.assertRaises(ValueError):
            compare([self.stream], rounds=plan)
        raw = plan.read_text()
        for bad in (raw.replace('"rounds":', '"rounds": [], "rounds":'), raw.replace('v1', 'v2'),
                    raw.replace('"sig"', '"wrong"'), " " * (1024 * 1024 + 1)):
            plan.write_text(bad)
            with self.assertRaises(ValueError):
                compare([self.stream], ["repository"], rounds=plan)
