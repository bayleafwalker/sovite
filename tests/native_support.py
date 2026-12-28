"""Shared fixture for native mechanism tests; it represents no real attempt."""
from types import SimpleNamespace

from sovite.repository_native_execution import WorkExecution


def work(deadline, check=lambda: True):
    return WorkExecution(SimpleNamespace(job_id='job-1', attempt_id='attempt-1', fence='private-fence',
                                         deadline=deadline), check)
