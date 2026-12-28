"""Loopback HTTP exercises the real guest and runner. No live backend or model."""
import contextlib
from dataclasses import asdict, replace
import http.client
import io
import json
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from sovite.runtime_pilot import guest, report
from sovite.runtime_pilot.__main__ import main
from sovite.runtime_pilot.contract import DEFAULTS, Inhibited, Permit, Plan, installed_backend
from sovite.runtime_pilot.runner import Trial

GUEST = "registry.invalid/pilot@sha256:" + "1" * 64
RUNNER = "registry.invalid/runner@sha256:" + "2" * 64


class Local:
    """Transport seam. SIG drops process and scratch, Substrate keeps them in this test."""
    def __init__(self, key, *, guest_image, root, retain, guard):
        self.identity = "fixture/" + key
        self.path = root / key
        self.retain = retain
        self.operations = []
        self.probe = guest.Probe(self.path)

    def create(self):
        self.operations.append("create")

    def exchange(self, body):
        self.operations.append("post")
        return self.probe.request(body)

    def suspend(self):
        self.operations.append("suspend")
        if not self.retain:
            self.path.unlink()
            self.probe = guest.Probe(self.path)

    def resume(self):
        self.operations.append("resume")

    def close(self):
        self.operations.append("close")


class TrialTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.file = self.root / "permit"
        self.job = "1b65204c-a34b-4533-9c89-2488b2d8e738"
        self.enterContext(patch.dict(os.environ, {"PILOT_JOB_UID": self.job}))
        self.instances = []
        self.events = []

    def make(self, case="repository", backend="sig", *, cls=Local, sleep=lambda _: None):
        plan = Plan(backend, case, GUEST, RUNNER, int(bool(DEFAULTS[case])))
        self.file.write_text(json.dumps(dict(**asdict(plan), enabled=True, job_uid=self.job, expires_at=int(time.time())+600)))

        def factory(*args, **kwargs):
            item = cls(*args, **kwargs, root=self.root, retain=backend == "substrate")
            self.instances.append(item)
            return item

        return Trial(plan, Permit(plan, self.file), factory, self.events.append, sleep=sleep)

    def test_paired_matrix_with_loss_window_unwitnessed(self):
        for case in report.CASES:
            for backend in ("sig", "substrate"):
                result = self.make(case, backend).run()
                self.assertEqual(result["status"], "inconclusive" if case == "worker-loss" else "completed")
                self.assertEqual(result["cleanup"], "confirmed")
                self.assertEqual(len(result["samples"]), {"density": 5, "density-20": 20}.get(case, 1))
        self.assertTrue(all(b.operations.count("close") == 1 for b in self.instances))
        path = self.root / "receipt.jsonl"
        path.write_text("".join(json.dumps(obj) + "\n" for obj in self.events))
        data = report.compare([path])
        self.assertFalse(data["execution_coverage_complete"])
        self.assertEqual(data["cases"]["worker-loss"]["usable_pairs"], 0)
        self.assertEqual(data["cases"]["density"]["medians"]["memory_same_fraction"]["substrate_minus_sig"], 1)
        self.assertNotIn("nonce", path.read_text())
        self.assertNotIn("boot", path.read_text())

    def test_stress_cohort_must_be_requested_separately(self):
        for backend in ("sig", "substrate"):
            self.assertEqual(len(self.make("density-20", backend).run()["samples"]), 20)
        path = self.root / "stress.jsonl"
        path.write_text("".join(json.dumps(obj) + "\n" for obj in self.events))
        with self.assertRaises(ValueError):
            report.compare([path])
        data = report.compare([path], selected=["density-20"])
        self.assertEqual(data["cases"]["density-20"]["sessions_per_trial"], 20)
        self.assertTrue(data["execution_coverage_complete"])

    def test_live_loopback_guest(self):
        with guest.HTTPServer(("127.0.0.1", 0), guest.Handler) as server:
            server.probe = guest.Probe(self.root / "scratch")
            thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .01}, daemon=True)
            thread.start()
            try:
                def post(payload, route="/v1/probe"):
                    with contextlib.closing(http.client.HTTPConnection(*server.server_address, timeout=2)) as conn:
                        conn.request("POST", route, payload)
                        response = conn.getresponse()
                        return response.status, response.read()

                class Loopback(Local):
                    def exchange(self, payload):
                        status, data = post(payload)
                        if status != 200:
                            raise ValueError
                        return data

                self.assertEqual(post(b"{}")[0], 400)
                self.assertEqual(post(b"x" * 1025)[0], 400)
                self.assertEqual(post(b"{}", "/exec")[0], 404)
                self.assertEqual(self.make(cls=Loopback).run()["status"], "completed")
                self.assertEqual(self.make(cls=Loopback).run()["status"], "failed")  # session reuse
            finally:
                server.shutdown()
                thread.join()

    def test_negative_control_detects_stale_permit(self):
        trial = self.make("revocation")
        self.assertEqual(trial.run()["status"], "completed")
        self.assertEqual(self.instances[-1].operations, ["create", "post", "suspend", "close"])
        self.assertNotIn("released", [r.get("phase") for r in self.events])
        trial = self.make("revocation")
        with patch.object(trial.permit, "revoke", lambda session: None):
            self.assertEqual(trial.run()["status"], "failed")
        self.assertIn("resume", self.instances[-1].operations)

    def test_missing_or_changed_site_permit_before_resume(self):
        for new in ("{}", "null", '{"enabled":true,"enabled":false}', None):
            def change(_):
                if new is None:
                    self.file.unlink()
                else:
                    self.file.write_text(new)
            result = self.make("overnight", sleep=change).run()
            self.assertEqual(result["reason"], "inhibited")
            self.assertEqual(self.instances[-1].operations[-2:], ["suspend", "close"])

    def test_inhibition_during_exchange_prevents_release(self):
        class Inhibit(Local):
            def exchange(item, body):
                response = super().exchange(body)
                self.file.unlink()
                return response
        result = self.make(cls=Inhibit).run()
        self.assertEqual(result["reason"], "inhibited")
        self.assertNotIn("released", [r.get("phase") for r in self.events])

    def test_unknown_create_unwinds_all_without_retry(self):
        class BreakThird(Local):
            def create(item):
                super().create()
                if len(self.instances) == 3:
                    raise RuntimeError("sensitive private transport response")
        result = self.make("density", cls=BreakThird).run()
        self.assertEqual(result["reason"], "create")
        self.assertEqual(len(self.instances), 3)
        self.assertTrue(all(b.operations[-1] == "close" for b in self.instances))
        self.assertNotIn("sensitive", str(self.events))

    def test_unconfirmed_cleanup_blocks_completion(self):
        class Uncertain(Local):
            def close(self):
                raise TimeoutError
        result = self.make(cls=Uncertain).run()
        self.assertEqual((result["status"], result["cleanup"]), ("failed", "unknown"))

    def test_rejects_bad_response(self):
        for raw in (b"{}", b"xx", b"b" * 4097, b'{"a":1,"a":2}'):
            with patch.object(Local, "exchange", return_value=raw):
                self.assertEqual(self.make().run()["reason"], "validate")
        class BadData(Local):
            def exchange(self, request):
                reply = json.loads(super().exchange(request))
                reply["edges"] = []
                return json.dumps(reply).encode()
        self.assertEqual(self.make(cls=BadData).run()["reason"], "validate")

    def test_single_use_and_exact_permit(self):
        trial = self.make()
        trial.run()
        with self.assertRaises(RuntimeError):
            trial.run()
        with self.assertRaises(Inhibited):
            Trial(replace(trial.plan, case="service"), trial.permit, Local, print)
        for kwargs in ({"backend": "auto"}, {"case": "exec"}, {"guest_image": "runner:latest"},
                       {"idle_seconds": 43201}, {"runner_image": GUEST}):
            with self.assertRaises(ValueError):
                replace(trial.plan, **kwargs)
        for key in ("SOVITE_OPERATOR_TOKEN", "SOVITE_NATIVE_PERMIT_TOKEN", "SOVITE_HARNESS_TOKEN",
                    "SOVITE_EXECUTION_TOKEN", "SOVITE_COLLECTION_CREDENTIALS"):
            with patch.dict(os.environ, {key: "unexpected"}), self.assertRaises(Inhibited):
                installed_backend(trial.plan)

    def test_round_assignment_matches_reviewed_job(self):
        jobs = {"sig": self.job, "substrate": "1265204c-a34b-4533-9c89-2488b2d8e738"}
        for backend, self.job in jobs.items():
            with patch.dict(os.environ, {"PILOT_JOB_UID": self.job}):
                self.make("repository", backend).run()
        path = self.root / "receipt.jsonl"
        path.write_text("".join(json.dumps(obj) + "\n" for obj in self.events))
        plan = self.root / "rounds.json"
        plan.write_text(json.dumps({"schema": "sovite.pilot-rounds/v1", "rounds": [{"repository": jobs}]}))
        data = report.compare([path], ["repository"], rounds=plan)
        self.assertTrue(data["execution_coverage_complete"])
        self.assertEqual(data["cases"]["repository"]["rounds"][0]["status"], "usable")

    def test_stale_or_rebound_permit(self):
        trial = self.make()
        trial.permit.check()
        with patch("time.time", return_value=time.time() + 601), self.assertRaises(Inhibited):
            trial.permit.check()
        with patch.dict(os.environ, {"PILOT_JOB_UID": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"}):
            with self.assertRaises(Inhibited):
                Permit(trial.plan, self.file).check()
        row = json.loads(self.file.read_bytes())
        row["expires_at"] += 1
        self.file.write_text(json.dumps(row))
        with self.assertRaises(Inhibited):
            trial.permit.check()

    def test_cleanup_failure_cannot_restore_revoked_release(self):
        class Broken(Local):
            def exchange(item, body):
                if item.operations.count("post") == 2:
                    self.file.unlink()
                return super().exchange(body)

            def close(item):
                raise TimeoutError

        result = self.make("overnight", cls=Broken).run()
        self.assertEqual(result["cleanup"], "unknown")
        sample, = result["samples"]
        self.assertIsNone(sample["resume_ms"])
        self.assertEqual(sample["memory"], "unobserved")
        self.assertEqual(sample["scratch"], "unobserved")

    def test_dry_plan_no_runtime_authority(self):
        args = ["--backend", "sig", "--case", "density", "--guest-image", GUEST, "--runner-image", RUNNER]
        with contextlib.redirect_stdout(io.StringIO()) as stream:
            self.assertEqual(main(["plan"] + args), 0)
        self.assertIs(json.loads(stream.getvalue())["enabled"], False)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            main(["run"] + args)
        with contextlib.redirect_stderr(io.StringIO()), patch.object(Permit, "check", side_effect=Inhibited):
            self.assertEqual(main(["run", "--execute"] + args), 2)
