"""Check persisted facts independently of callback and caller outcomes."""
import asyncio
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
import sys
from threading import Event

import pytest

from app.security.audit_journal import AuditUnavailable
from app.security.gateway import ExternalToolSpec, SecureAgentGateway
from app.security.guard import AgentSecurityGuard, SecurityViolation
from app.security.models import SecurityAction, SecurityDecision
from app.security.runtime_evidence import evidence_scope


CLI = Path(__file__).resolve().parents[1] / 'scripts/security/inspect_unresolved_calls.py'
TOOL = 'private_reader'
CTX = {'run_id': 'private-run', 'prompt': 'private-user-content'}


@pytest.fixture
def journal(tmp_path, monkeypatch):
    path, fault = tmp_path / 'private-log.jsonl', tmp_path / 'fault'
    monkeypatch.setenv('AGENT_SECURITY_INSTRUCTION_MODEL', 'off')
    monkeypatch.setenv('AGENT_SECURITY_AUDIT_FAILPOINT', str(fault))
    gateway = SecureAgentGateway(AgentSecurityGuard(audit_path=path))
    gateway.register(ExternalToolSpec(TOOL, 'Read public records'))
    return gateway, path, fault


def inspect_cli(path, exit_code=1, limit=20):
    def snapshot():
        return {item.name: (item.stat().st_mtime_ns, item.read_bytes())
                for item in path.parent.iterdir() if item.is_file()}
    before = snapshot()
    run = subprocess.run([sys.executable, '-I', '-B', '-X', 'utf8', str(CLI),
                          '--input', str(path), '--limit', str(limit)],
                         capture_output=True, encoding='utf-8', timeout=20)
    assert run.returncode == exit_code, run.stderr
    assert run.stderr == '' and 'private' not in run.stdout
    assert before == snapshot()
    report = json.loads(run.stdout)
    assert report['automatic_retry_safe'] is False
    assert report['business_outcome'] == 'unknown'
    return report


def test_fault_flush_and_reused_run_do_not_resolve_earlier_lock(journal):
    gateway, path, fault = journal
    effects = []

    def invoke(args):
        effects.append(args['row'])
        fault.write_text('eio')
        return 'private-result'

    with pytest.raises(AuditUnavailable):
        gateway.execute(TOOL, {'row': 'private-row'}, invoke, CTX)
    assert effects == ['private-row'] and AgentSecurityGuard._verify_audit_file(path)
    report = inspect_cli(path)
    assert report['verified_records'] == 2
    assert report['unresolved_locks'] == 1 and report['matched_sequences'] == 0
    assert report['findings'][0]['reason'] == 'missing_post'
    assert report['findings'][0]['first_lock_record'] == 2

    fault.unlink()
    gateway.guard.require_audit_ready()
    report = inspect_cli(path)
    assert report['verified_records'] == 3
    assert report['findings'][0]['reason'] == 'missing_integrity'
    assert effects == ['private-row']

    gateway.execute(TOOL, {}, lambda _: 'private-result', CTX)
    report = inspect_cli(path)
    assert report['verified_records'] == 7 and report['unresolved_locks'] == 2
    assert report['findings'] == [{'first_lock_record': 2, 'last_lock_record': 5,
                                    'lock_count': 2, 'reason': 'reused_identity'}]


def test_complete_sync_async_and_different_nested_identities(journal):
    gateway, path, _ = journal

    async def invoke(_):
        return 'private-result'

    asyncio.run(gateway.execute_async(TOOL, {}, invoke, CTX))
    gateway.execute(TOOL, {}, lambda _: gateway.execute(
        TOOL, {}, lambda _: 7, {'run_id': 'inner'}), {'run_id': 'outer'})
    report = inspect_cli(path, 0)
    assert report['status'] == 'no_gap_observed'
    assert report['matched_sequences'] == 3 and report['unresolved_locks'] == 0
    assert report['findings'] == []


@pytest.mark.parametrize('nested', [True, False])
def test_even_complete_repeated_identity_is_not_unique(journal, nested):
    gateway, path, _ = journal

    def inner(_):
        return gateway.execute(TOOL, {}, lambda _: 7, CTX)

    if not nested:
        inner(None)
    gateway.execute(TOOL, {}, inner if nested else lambda _: 7, CTX)
    report = inspect_cli(path)
    assert report['matched_sequences'] == 0 and report['unresolved_locks'] == 2
    assert report['findings'][0]['reason'] == 'reused_identity'


@pytest.mark.parametrize('finishes', ['first', 'second'])
def test_same_name_concurrency_with_one_end_never_selects_a_winner(journal, finishes):
    gateway, path, _ = journal
    entered, release = Event(), Event()
    callbacks = []

    def invoke(args):
        label = args['label']
        callbacks.append(label)
        if label == 'first':
            entered.set()
            assert release.wait(timeout=10)
        if label != finishes:
            raise RuntimeError('fixture interruption')
        return 'ok'

    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(gateway.execute, TOOL, {'label': 'first'}, invoke, CTX)
        assert entered.wait(timeout=10)
        try:
            second = pool.submit(gateway.execute, TOOL, {'label': 'second'}, invoke, CTX)
            second.exception(timeout=10)
        finally:
            release.set()
        for label, future in [('first', first), ('second', second)]:
            if label == finishes:
                assert future.result(timeout=10) == 'ok'
            else:
                with pytest.raises(RuntimeError, match='fixture interruption'):
                    future.result(timeout=10)

    assert callbacks == ['first', 'second']
    assert [json.loads(row)['phase'] for row in path.read_bytes().splitlines()] == [
        'pre_tool', 'action_lock', 'pre_tool', 'action_lock', 'post_tool', 'integrity_lock']
    report = inspect_cli(path)
    assert report['matched_sequences'] == 0 and report['unresolved_locks'] == 2
    assert report['findings'] == [{'first_lock_record': 2, 'last_lock_record': 4,
                                    'lock_count': 2, 'reason': 'reused_identity'}]


@pytest.mark.parametrize('phase', ['pre_tool', 'action_lock'])
def test_denial_is_a_decision_not_a_start(journal, phase):
    gateway, path, _ = journal
    with evidence_scope(correlation_id='private-id', prompt=CTX['prompt']):
        with pytest.raises(SecurityViolation):
            gateway.guard.enforce_decision(phase, TOOL, {}, SecurityDecision(SecurityAction.BLOCK))
    report = inspect_cli(path)
    assert report['restrictive_decisions'] == 1
    assert report['allowed_locks'] == report['unresolved_locks'] == 0
    assert report['status'] == 'insufficient_evidence'


def test_unscoped_legacy_events_cannot_be_correlated(journal):
    gateway, path, _ = journal
    guard = gateway.guard
    certificate = guard.authorize_action(TOOL, {})
    guard.verify_action_certificate(certificate, TOOL, {})
    guard.inspect_post_tool(TOOL, 7)
    guard.verify_observation_integrity(TOOL, 7)
    report = inspect_cli(path)
    assert report['unlinked_events'] == 4 and report['unresolved_locks'] == 1
    assert report['findings'][0]['reason'] == 'missing_identity'


def test_matching_names_without_matching_observation_are_insufficient(journal):
    gateway, path, _ = journal
    with evidence_scope(correlation_id='one'):
        gateway._prepare_action(TOOL, {}, {})
        gateway.guard.inspect_post_tool(TOOL, 7)
        gateway.guard.enforce_decision('integrity_lock', TOOL, {'sealed_sha256': '0' * 64},
                                       SecurityDecision(SecurityAction.ALLOW))
    assert AgentSecurityGuard._verify_audit_file(path)
    report = inspect_cli(path)
    assert report['findings'][0]['reason'] == 'seal_mismatch'


def test_cut_tail_uses_verified_prefix_only(journal):
    gateway, path, _ = journal
    gateway.execute(TOOL, {}, lambda _: 'private-result')
    path.write_bytes(path.read_bytes()[:-12])
    report = inspect_cli(path, 2)
    assert report['scope'] == 'verified_prefix' and report['verified_records'] == 3
    assert report['first_error'] == 'unterminated_record'
    assert report['findings'][0]['reason'] == 'missing_integrity'


def test_missing_empty_and_unverifiable_inputs_never_mean_clean(journal):
    _, path, _ = journal
    assert inspect_cli(path, 2)['scope'] == 'unavailable'
    path.write_bytes(b'')
    assert inspect_cli(path)['status'] == 'insufficient_evidence'
    path.write_bytes(b'{"private":"raw"}\n')
    report = inspect_cli(path, 2)
    assert report['verified_records'] == 0 and report['first_error'] == 'invalid_record_schema'


@pytest.mark.parametrize('value', ['private-text', '0', '201'])
def test_bad_arguments_do_not_echo_operator_input(journal, value):
    _, path, _ = journal
    report = inspect_cli(path, 2, limit=value)
    assert report['first_error'] == 'invalid_arguments'
    assert not path.exists()


def test_result_limit_does_not_stop_chain_verification_or_suppress_counts(journal):
    gateway, path, _ = journal
    for run in range(5):
        with evidence_scope(correlation_id=str(run)):
            gateway._prepare_action(TOOL, {}, {})
    with path.open('ab') as writer:
        writer.write(b'private-cut')
    report = inspect_cli(path, 2, limit=2)
    assert report['verified_records'] == 10 and report['unresolved_locks'] == 5
    assert report['findings_truncated'] and len(report['findings']) == 2
    assert [r['first_lock_record'] for r in report['findings']] == [2, 4]


def test_replacement_during_final_read_discards_all_conclusions(journal, monkeypatch):
    from scripts.security import inspect_audit_recovery as recovery
    from scripts.security.inspect_unresolved_calls import inspect_calls

    gateway, path, _ = journal
    gateway.execute(TOOL, {}, lambda _: 'ok')
    original = recovery.file_sha

    def changed_file(source):
        digest = original(source)
        stamp = source.stat()
        source.write_bytes(b' ' * stamp.st_size)
        os.utime(source, ns=(stamp.st_atime_ns, stamp.st_mtime_ns + 2_000_000_000))
        return digest

    monkeypatch.setattr(recovery, 'file_sha', changed_file)
    report = inspect_calls(path)
    assert report['status'] == 'invalid_input' and report['scope'] == 'unavailable'
    assert 'matched_sequences' not in report and 'findings' not in report


def test_bounded_index_preserves_earlier_groups_and_reports_overflow(journal, monkeypatch):
    from scripts.security import inspect_unresolved_calls as reader

    gateway, path, _ = journal
    monkeypatch.setattr(reader, 'MAX_IDENTITIES', 1)
    for identity in ('first', 'second', 'first'):
        gateway.execute(TOOL, {}, lambda _: 5, {'run_id': identity})
    report = reader.inspect_calls(path, limit=1)
    assert report['verified_records'] == 12 and report['over_capacity_events'] == 4
    assert report['unresolved_by_reason'] == {'identity_capacity': 1, 'reused_identity': 2}
    assert report['unresolved_locks'] == 3 and report['findings_truncated']
    assert report['findings'][0]['first_lock_record'] == 2
    assert report['findings'][0]['last_lock_record'] == 10


def test_transformation_needs_reinspection_and_a_consistent_seal(journal, monkeypatch):
    from app.security.models import RiskFinding, Severity

    gateway, path, _ = journal
    finding = RiskFinding('fixture', 'fixture', Severity.LOW, 'fixture', 'private-data',
                          'private-evidence', SecurityAction.SANITIZE)
    monkeypatch.setattr(gateway.guard.policy, 'sanitize_output',
                        lambda _: ('filtered', (finding,), ('private-field',)))
    assert gateway.execute(TOOL, {}, lambda _: 'private-data', CTX) == 'filtered'
    assert inspect_cli(path, 0)['matched_sequences'] == 1
    path.write_bytes(b''.join(path.read_bytes().splitlines(keepends=True)[:3]))
    report = inspect_cli(path)
    assert report['unresolved_by_reason'] == {'missing_reinspection': 1}


@pytest.mark.parametrize('original,reason', [(None, 'insufficient_metadata'), ('other', 'seal_mismatch')])
def test_transformation_receipt_must_describe_the_logged_original(journal, original, reason):
    from scripts.security.inspect_unresolved_calls import inspect_calls

    gateway, path, _ = journal
    guard = gateway.guard
    with evidence_scope(correlation_id='one'):
        gateway._prepare_action(TOOL, {}, {})
        metadata = {'released_sha256': guard._payload_hash('released')}
        if original is not None:
            metadata['original_sha256'] = guard._payload_hash(original)
        guard.enforce_decision('post_tool', TOOL, 'original', SecurityDecision(SecurityAction.SANITIZE),
                               metadata)
        guard.inspect_post_tool(TOOL, 'released')
        guard.verify_observation_integrity(TOOL, 'released')
    assert guard.verify_audit_chain()
    report = inspect_calls(path)
    assert report['verified_records'] == 5
    assert report['matched_sequences'] == 0 and report['status'] == 'review_required'
    assert report['unresolved_by_reason'] == {reason: 1}


def test_blank_lines_follow_gateway_rules_and_preserve_record_ordinals(journal):
    from scripts.security.inspect_audit_recovery import inspect
    from scripts.security.inspect_unresolved_calls import inspect_calls

    gateway, path, _ = journal
    gateway.execute(TOOL, {}, lambda _: 'ok', CTX)
    lines = path.read_bytes().splitlines(keepends=True)
    blank = '\u3000\t\r\n'.encode()
    path.write_bytes(blank + blank.join(lines))
    assert AgentSecurityGuard._verify_audit_file(path)
    assert inspect(path)['valid_prefix_bytes'] == path.stat().st_size
    report = inspect_calls(path)
    assert report['verified_records'] == 4 and report['matched_sequences'] == 1


def test_ambiguous_action_stops_at_the_preceding_verified_record(journal):
    from scripts.security.inspect_audit_recovery import export_prefix

    gateway, path, _ = journal
    gateway.execute(TOOL, {}, lambda _: 'ok', CTX)
    lines = path.read_bytes().splitlines(keepends=True)
    lines[2] = b'{"action":"quarantine",' + lines[2][1:]
    path.write_bytes(b''.join(lines))
    report = inspect_cli(path, 2)
    assert report['verified_records'] == 2 and report['scope'] == 'verified_prefix'
    assert report['unresolved_by_reason'] == {'missing_post': 1}
    output = path.parent / 'recovery'
    export_prefix(path, output)
    assert (output / 'candidate_events.jsonl').read_bytes() == b''.join(lines[:2])
    assert (output / 'unverified_suffix.bin').read_bytes() == b''.join(lines[2:])


def test_post_restriction_cannot_be_counted_as_a_normal_end(journal):
    gateway, path, _ = journal
    with evidence_scope(correlation_id='scoped'):
        gateway._prepare_action(TOOL, {}, {})
        with pytest.raises(SecurityViolation):
            gateway.guard.enforce_decision('post_tool', TOOL, {}, SecurityDecision(SecurityAction.QUARANTINE))
    report = inspect_cli(path)
    assert report['restrictive_decisions'] == 1
    assert report['unresolved_by_reason'] == {'restrictive_decision': 1}


def test_chain_mismatch_excludes_every_later_record(journal):
    gateway, path, _ = journal
    gateway.execute(TOOL, {}, lambda _: 42)
    rows = path.read_bytes().splitlines(keepends=True)
    rows[2] = rows[2].replace(b'private_reader', b'other_reader')
    path.write_bytes(b'\n' + b''.join(rows))
    report = inspect_cli(path, 2)
    assert report['verified_records'] == 2 and report['first_error'] == 'chain_or_event_hash_mismatch'
    assert report['unresolved_by_reason'] == {'missing_post': 1}
