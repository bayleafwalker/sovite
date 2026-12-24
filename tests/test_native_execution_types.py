"""Closed execution types and the native mechanisms that require them."""
import asyncio
import ast
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from native_support import work
from sovite.adapters import RuntimeFailure
import sovite.repository_native_isolation as isolation
import sovite.repository_native_vm as vm
from sovite.repository_native_execution import (CollectionExecution, WorkExecution, WorkRecovery,
                                                require_execution)
from sovite.repository_native_git import NativeGit
from sovite.repository_native_runtime import ExecutorRelay, NativeAppServer

ROOT = Path(__file__).resolve().parents[1]
PACKET = SimpleNamespace(job_id='job-1', attempt_id='attempt-1', fence='private-fence')


def recovery(deadline=None, check=lambda: True):
    return WorkRecovery(PACKET, deadline or time.time()+5, check)


def transport(execution, monkeypatch, blocks=()):
    """A real ForcedSSH whose child process is recorded instead of started."""
    ssh = object.__new__(vm.ForcedSSH)
    ssh.execution, ssh.key, ssh.known_hosts, ssh.ssh = execution, 'key', 'hosts', 'ssh'
    ssh.descriptor = SimpleNamespace(observed=SimpleNamespace(guest_ipv4='10.0.0.2'))
    spawned, blocks = [], list(blocks)

    class Reader:
        async def read(self, _size): return blocks.pop(0) if blocks else b''

    class Writer:
        def write(self, _data): pass
        async def drain(self): pass
        def close(self): pass

    async def spawn(*command, **_kwargs):
        spawned.append(command[-1])
        async def wait(): return 0
        return SimpleNamespace(stdin=Writer(), stdout=Reader(), returncode=0, wait=wait)

    monkeypatch.setattr(vm.asyncio, 'create_subprocess_exec', spawn)
    return ssh, spawned, blocks


@pytest.mark.parametrize('field', ['job_id', 'attempt_id', 'fence'])
@pytest.mark.parametrize('value', [None, '', 7])
def test_work_execution_requires_a_named_attempt(field, value):
    broken = SimpleNamespace(**{**vars(PACKET), 'deadline': time.time()+5, field: value})
    with pytest.raises(RuntimeFailure, match='native_execution_unavailable'):
        WorkExecution(broken, lambda: True)
    with pytest.raises(RuntimeFailure, match='native_execution_unavailable'):
        WorkRecovery(broken, time.time()+5, lambda: True)


@pytest.mark.parametrize('deadline', [None, True, '9999999999', float('nan'), float('inf')])
def test_execution_requires_a_finite_deadline(deadline):
    with pytest.raises(RuntimeFailure, match='native_execution_unavailable'):
        WorkRecovery(PACKET, deadline, lambda: True)


def test_collection_execution_cannot_be_created():
    for arguments in ((), (PACKET, lambda: True), (PACKET, time.time()+5, lambda: True)):
        with pytest.raises(RuntimeFailure, match='collection_execution_unavailable'):
            CollectionExecution(*arguments)
    # Skipping the constructor does not make one acceptable to a mechanism.
    with pytest.raises(RuntimeFailure, match='native_execution_unavailable'):
        require_execution(object.__new__(CollectionExecution))


def test_mechanisms_refuse_lookalikes_and_subclasses():
    class Widened(WorkExecution):
        pass
    fake = SimpleNamespace(deadline=time.time()+5, check=lambda: True, authorize=lambda: True)
    context = SimpleNamespace(**vars(PACKET), deadline=time.time()+5)
    for value in (None, fake, Widened(context, lambda: True)):
        with pytest.raises(RuntimeFailure, match='native_execution_unavailable'):
            ExecutorRelay(None, value)
        with pytest.raises(RuntimeFailure, match='native_execution_unavailable'):
            NativeGit(value)


def test_check_asks_the_owner_before_it_looks_at_the_deadline():
    asked = []
    expired = WorkRecovery(PACKET, time.time()-1, lambda: asked.append(1))
    with pytest.raises(RuntimeFailure, match='execution_timeout'):
        expired.check()
    assert asked == [1]
    def revoked(): raise RuntimeFailure('authorization_revoked')
    with pytest.raises(RuntimeFailure, match='authorization_revoked'):
        WorkRecovery(PACKET, time.time()-1, revoked).check()


@pytest.mark.parametrize('verb', ['seed-v1', 'exec-v1'])
def test_recovery_can_never_start_guest_work(monkeypatch, verb):
    ssh, spawned, _ = transport(recovery(), monkeypatch)
    with pytest.raises(RuntimeFailure):
        asyncio.run(ssh.process(verb))
    assert spawned == []


def test_work_can_use_the_four_fixed_verbs_and_no_other(monkeypatch):
    ssh, spawned, _ = transport(work(time.time()+5), monkeypatch)
    for verb in ('seed-v1', 'exec-v1', 'quiesce-v1', 'export-v1'):
        asyncio.run(ssh.process(verb))
    for verb in ('reset-v1', 'seed-v2', '', 'sh -c true'):
        with pytest.raises(RuntimeFailure):
            asyncio.run(ssh.process(verb))
    assert spawned == ['seed-v1', 'exec-v1', 'quiesce-v1', 'export-v1']


@pytest.mark.parametrize('verb', ['seed-v1', 'exec-v1', 'export-v1'])
def test_cleanup_without_authority_can_only_stop_the_guest(monkeypatch, verb):
    def revoked(): raise RuntimeFailure('authorization_revoked')
    ssh, spawned, _ = transport(work(time.time()-1, revoked), monkeypatch)
    with pytest.raises(RuntimeFailure, match='native_runtime_unavailable'):
        asyncio.run(ssh.process(verb, cleanup=True))
    assert spawned == []
    asyncio.run(ssh.exchange('quiesce-v1', cleanup=True))
    assert spawned == ['quiesce-v1']


def test_ordinary_transport_rechecks_authority_before_and_during_the_exchange(monkeypatch):
    answers = [True]
    def check():
        if not answers.pop(0): raise RuntimeFailure('authorization_revoked')
    ssh, spawned, unread = transport(work(time.time()+5, check), monkeypatch, blocks=[b'first', b'second'])
    answers[:] = [False]
    with pytest.raises(RuntimeFailure, match='authorization_revoked'):
        asyncio.run(ssh.exchange('export-v1'))
    assert spawned == []
    # Current at spawn, revoked once the first output block arrives.
    answers[:] = [True, False]
    with pytest.raises(RuntimeFailure, match='authorization_revoked'):
        asyncio.run(ssh.exchange('export-v1'))
    # The refusal stops the transfer; later output is never read.
    assert spawned == ['export-v1'] and answers == [] and unread == [b'second']


def test_watch_stops_at_the_first_refusal():
    remaining = [True, True, False]
    def check():
        if not remaining.pop(0): raise RuntimeFailure('authorization_revoked')
    with pytest.raises(RuntimeFailure, match='authorization_revoked'):
        asyncio.run(asyncio.wait_for(work(time.time()+5, check).watch(.001), 5))
    assert remaining == []


def test_driver_fingerprint_covers_the_execution_types(monkeypatch):
    actual = vm._source_digest()
    original = Path.read_bytes
    monkeypatch.setattr(Path, 'read_bytes', lambda path: original(path)
        + (b'\n# changed' if path.name == 'repository_native_execution.py' else b''))
    assert vm._source_digest() != actual


def test_recovery_does_not_build_a_work_attempt_and_nothing_dispatches_a_collection():
    recovery_source = (ROOT/'sovite/repository_native_recovery.py').read_text()
    names = {node.id for node in ast.walk(ast.parse(recovery_source)) if isinstance(node, ast.Name)}
    assert 'WorkRecovery' in names and not names & {'WorkExecution', 'BoundNativeVM', 'SimpleNamespace'}
    users = [path.name for path in (ROOT/'sovite').rglob('*.py') if 'CollectionExecution' in path.read_text()]
    assert users == ['repository_native_execution.py']


def app_server(execution, home):
    return NativeAppServer('/unused', home, 'gpt-6', 'http://127.0.0.1:9999', 'synthetic-token', execution)


def test_model_loop_requires_a_running_work_attempt(monkeypatch, tmp_path):
    monkeypatch.setattr(isolation, 'load_profile', lambda: 'synthetic-profile')
    fake = SimpleNamespace(deadline=time.time()+5, check=lambda: True, authorize=lambda: True,
                           verbs=WorkExecution.verbs)
    for value in (None, fake):
        with pytest.raises(RuntimeFailure, match='native_execution_unavailable'):
            app_server(value, tmp_path)
        with pytest.raises(RuntimeFailure, match='native_execution_unavailable'):
            isolation.Namespace(tmp_path, 'http://127.0.0.1:9999', value)
    # A recovery is a closed type too, but it may not start a model loop.
    with pytest.raises(RuntimeFailure, match='native_execution_unavailable'):
        app_server(recovery(), tmp_path)
    app_server(work(time.time()+5), tmp_path).check()


def test_model_loop_keeps_its_order_of_refusals(monkeypatch, tmp_path):
    monkeypatch.setattr(isolation, 'load_profile', lambda: 'synthetic-profile')
    def revoked(): raise RuntimeFailure('authorization_revoked')
    expired = time.time()-1
    def namespace(execution): return isolation.Namespace(tmp_path, 'http://127.0.0.1:9999', execution)
    for build, late in ((lambda e: app_server(e, tmp_path), 'execution_timeout'),
                        (namespace, 'native_supervisor_unavailable')):
        with pytest.raises(RuntimeFailure, match='authorization_revoked'):
            build(work(expired, revoked)).check()
        with pytest.raises(RuntimeFailure, match=late):
            build(work(expired)).check()
