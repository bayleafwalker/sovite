"""Fail closed unless the scope (or dedicated worker container) is bounded."""
from pathlib import Path
import json
import os
import sys


def check_limits(root, memory, processes, cpu):
    # cgroup v2 accounts swapped-out pages separately from resident memory.
    for name, limit in (("memory.max", memory), ("memory.swap.max", 0), ("pids.max", processes)):
        if int((root / name).read_text()) > limit:
            raise ValueError(name)
    quota, period = map(int, (root / "cpu.max").read_text().split())
    if quota > period * cpu:
        raise ValueError("cpu.max")


if __name__ == "__main__":
    try:
        group = next(line[3:] for line in Path("/proc/self/cgroup").read_text().splitlines()
                     if line.startswith("0::/"))
        check_limits(Path("/sys/fs/cgroup") / group.lstrip("/"), *map(int, sys.argv[1:4]))
    except (OSError, StopIteration, ValueError):
        print(json.dumps({"error": "coordinator_limits_unavailable"}))
        sys.exit(0)
    os.execv(sys.argv[4], sys.argv[4:])
