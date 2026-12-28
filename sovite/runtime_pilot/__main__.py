"""Offline by default. Only the run command with --execute can reach a backend."""
import argparse
from dataclasses import asdict
import json
import signal
import sys

from .contract import BACKENDS, DEFAULTS, Inhibited, Permit, Plan, installed_backend
from .runner import Trial


def output(record):
    print(json.dumps(record, sort_keys=True, separators=(",", ":")), flush=True)


def stop(*_):
    raise KeyboardInterrupt


def main(args=None):
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("command", choices=["plan", "run"])
    cli.add_argument("--backend", choices=BACKENDS, required=True)
    cli.add_argument("--case", choices=DEFAULTS, required=True)
    cli.add_argument("--idle-seconds", type=int)
    cli.add_argument("--guest-image", required=True)
    cli.add_argument("--runner-image", required=True)
    cli.add_argument("--execute", action="store_true")
    options = cli.parse_args(args)
    if options.execute != (options.command == "run"):
        cli.error("only run requires --execute")
    try:
        seconds = options.idle_seconds if options.idle_seconds is not None else DEFAULTS[options.case]
        plan = Plan(options.backend, options.case, options.guest_image, options.runner_image, seconds)
    except ValueError as exc:
        cli.error(str(exc))
    if not options.execute:
        output(dict(**asdict(plan), enabled=False, job_uid="", expires_at=0))
        return 0
    try:
        permit = Permit(plan)
        permit.check()
        factory = installed_backend(plan)
    except Inhibited:
        print("runtime pilot inhibited by site permit or inherited authority", file=sys.stderr)
        return 2
    signal.signal(signal.SIGTERM, stop)
    result = Trial(plan, permit, factory, output).run()
    # A completed disruption window still needs an independent witness in the report.
    return 1 if result["status"] == "failed" else 0


if __name__ == "__main__":
    sys.exit(main())
