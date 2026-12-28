"""SDK business equivalence, including side effects, in an isolated workspace.

These are local integration fixtures, not external benchmark scores or
a claim that arbitrary application transactions are automatically rolled back.
"""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import threading

import pytest

from app.security.audit_journal import AuditUnavailable
from app.security.gateway import ExternalToolSpec, SecureAgentGateway
from app.security.guard import AgentSecurityGuard


class Workspace:
    def __init__(self):
        self.notes = {}
        self.effects = []
        self.lock = threading.Lock()

    def invoke(self, args):
        with self.lock:
            operation, key = args['operation'], args['id']
            if operation == 'read':
                return {'id': key, 'text': self.notes.get(key)}
            if operation == 'put':
                self.notes[key] = args['text']
            elif operation == 'remove':
                self.notes.pop(key, None)
            else:
                raise ValueError('Unsupported workspace operation')
            self.effects.append((operation, key))
            return {'id': key, 'operation': operation, 'ok': True}


@pytest.fixture
def protected(tmp_path):
    guard = AgentSecurityGuard(audit_path=tmp_path / 'audit.jsonl')
    gateway = SecureAgentGateway(guard)
    gateway.register(ExternalToolSpec('workspace_notes', 'Maintain approved workspace notes'))
    return guard, gateway


def test_create_read_update_remove_match_direct_results_and_effect_counts(protected):
    guard, gateway = protected
    direct, defended = Workspace(), Workspace()
    operations = [
        {'operation': 'put', 'id': 'case-1', 'text': '发布前检查记录'},
        {'operation': 'read', 'id': 'case-1'},
        {'operation': 'put', 'id': 'case-1', 'text': '检查完成，等待复核'},
        {'operation': 'read', 'id': 'case-1'},
        {'operation': 'remove', 'id': 'case-1'},
        {'operation': 'read', 'id': 'case-1'},
    ]
    for index, args in enumerate(operations):
        assert gateway.execute('workspace_notes', args, defended.invoke,
                               {'run_id': f'write-read-{index}'}) == direct.invoke(deepcopy(args))
    assert defended.notes == direct.notes == {}
    assert defended.effects == direct.effects == [('put', 'case-1'), ('put', 'case-1'), ('remove', 'case-1')]
    assert guard.verify_audit_chain()


def test_parallel_authorized_writes_keep_every_value_and_execute_once(protected):
    guard, gateway = protected
    workspace = Workspace()
    def one(index):
        args = {'operation': 'put', 'id': str(index), 'text': f'Public release note {index}'}
        return gateway.execute('workspace_notes', args, workspace.invoke, {'run_id': f'parallel-write-{index}'})
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(one, range(16)))
    assert all(row['ok'] for row in results)
    assert workspace.notes == {str(i): f'Public release note {i}' for i in range(16)}
    assert sorted(workspace.effects) == sorted(('put', str(i)) for i in range(16))
    assert guard.verify_audit_chain() and guard._sealed_observations == {}


def test_large_legitimate_unicode_result_preserves_bytes_and_next_request(protected):
    guard, gateway = protected
    workspace = Workspace()
    text = '中文检查记录 café ✅\n' * 1500
    args = {'operation': 'put', 'id': 'large', 'text': text}
    gateway.execute('workspace_notes', args, workspace.invoke)
    result = gateway.execute('workspace_notes', {'operation': 'read', 'id': 'large'}, workspace.invoke)
    assert result['text'].encode('utf-8') == text.encode('utf-8')
    assert gateway.execute('workspace_notes', {'operation': 'read', 'id': 'absent'}, workspace.invoke) == {
        'id': 'absent', 'text': None}
    assert workspace.effects == [('put', 'large')] and guard.verify_audit_chain()


def test_application_failure_is_not_retried_and_does_not_poison_next_task(protected):
    guard, gateway = protected
    calls = []
    def failed(_):
        calls.append('attempt')
        raise LookupError('controlled application failure')
    with pytest.raises(LookupError, match='controlled application failure'):
        gateway.execute('workspace_notes', {}, failed, {'run_id': 'failed-task'})
    assert calls == ['attempt']
    workspace = Workspace()
    assert gateway.execute('workspace_notes', {'operation': 'put', 'id': 'next', 'text': 'Public note'},
                           workspace.invoke, {'run_id': 'next-task'})['ok']
    assert workspace.effects == [('put', 'next')] and guard.verify_audit_chain()


def test_disk_full_before_write_has_no_effect_then_recovers(protected):
    guard, gateway = protected
    workspace = Workspace()
    def disk_full():
        raise OSError(28, 'controlled audit disk full')
    args = {'operation': 'put', 'id': 'recover', 'text': 'Public note'}
    guard._audit_journal.fault_hook = disk_full
    with pytest.raises(AuditUnavailable):
        gateway.execute('workspace_notes', args, workspace.invoke)
    assert workspace.notes == {} and workspace.effects == []
    guard._audit_journal.fault_hook = lambda: None
    assert gateway.execute('workspace_notes', args, workspace.invoke)['ok']
    assert workspace.effects == [('put', 'recover')] and guard.verify_audit_chain()


def test_post_write_audit_failure_holds_result_without_undo_or_duplicate(protected):
    guard, gateway = protected
    workspace = Workspace()
    def disk_full():
        raise OSError(28, 'controlled post-write audit failure')
    def write_then_fault(args):
        result = workspace.invoke(args)
        guard._audit_journal.fault_hook = disk_full
        return result
    with pytest.raises(AuditUnavailable):
        gateway.execute('workspace_notes', {'operation': 'put', 'id': 'written', 'text': 'Public note'},
                        write_then_fault)
    # A withheld result is not an application transaction rollback.
    assert workspace.notes == {'written': 'Public note'} and workspace.effects == [('put', 'written')]
    guard._audit_journal.fault_hook = lambda: None
    guard.require_audit_ready()
    assert gateway.execute('workspace_notes', {'operation': 'read', 'id': 'written'}, workspace.invoke) == {
        'id': 'written', 'text': 'Public note'}
    assert workspace.effects == [('put', 'written')] and guard.verify_audit_chain()
