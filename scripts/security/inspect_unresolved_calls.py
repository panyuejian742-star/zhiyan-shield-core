"""Read a stopped local audit file. Report evidence gaps, never execution receipts."""
from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass
import hashlib
import heapq
import json
from json.encoder import encode_basestring
from pathlib import Path
import sys

if __name__ == '__main__':
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app.security.guard import AgentSecurityGuard
from scripts.security.inspect_audit_recovery import inspect


MAX_IDENTITIES = 65_536
MAX_FINDINGS = 200
STAGES = ('pre_tool', 'action_lock', 'post_tool', 'integrity_lock')
RESTRICTIVE = ('block', 'quarantine', 'require_review')


def _digest(value) -> bytes:
    return hashlib.sha256(AgentSecurityGuard._canonical(value).encode('utf-8')).digest()


def _identity_key(run_id: str, tool_name: str) -> bytes:
    # Same compact JSON as _digest((run_id, tool_name)) for two validated strings.
    pair = f'[{encode_basestring(run_id)},{encode_basestring(tool_name)}]'
    return hashlib.sha256(pair.encode('utf-8')).digest()


@dataclass(slots=True)
class _Trace:
    """One run/tool pair can hold several calls. Never pair by a FIFO or LIFO guess."""

    state: str = 'missing_pre'
    locks: int = 0
    first: int = 0
    last: int = 0
    expected: str | None = None

    def observe(self, number, row):
        phase, action = row['phase'], row['action']
        if phase == 'action_lock' and action == 'allow':
            self.first = self.first or number
            self.last = number
            self.locks += 1
            if self.locks > 1:
                self.state = 'reused_identity'
            elif self.state == 'pre_only':
                self.state = 'missing_post'
            return
        if self.locks > 1:
            return
        if action in RESTRICTIVE:
            self.state = 'restrictive_decision'
        elif (phase == 'pre_tool' and self.state == 'missing_pre' and not self.locks
              and action in ('allow', 'monitor')):
            self.state = 'pre_only'
        elif phase == 'post_tool' and self.state == 'missing_post' and action == 'sanitize':
            # sanitize_post_tool logs the transform, then inspects the released value.
            metadata = row['metadata'] if isinstance(row['metadata'], dict) else {}
            original = metadata.get('original_sha256')
            released = metadata.get('released_sha256')
            if not all(isinstance(value, str) and len(value) == 64 for value in (original, released)):
                self.state = 'insufficient_metadata'
            elif original != row['payload_sha256']:
                self.state = 'seal_mismatch'
            else:
                self.state = 'missing_reinspection'
                self.expected = released
        elif (phase == 'post_tool' and self.state in ('missing_post', 'missing_reinspection')
              and action in ('allow', 'monitor')):
            payload = row['payload_sha256']
            if not isinstance(payload, str) or len(payload) != 64:
                self.state = 'insufficient_metadata'
            elif self.expected is not None and self.expected != payload:
                self.state = 'seal_mismatch'
            else:
                self.expected = _digest({'sealed_sha256': payload}).hex()
                self.state = 'missing_integrity'
        elif phase == 'integrity_lock' and self.state == 'missing_integrity' and action == 'allow':
            self.state = 'matched' if row['payload_sha256'] == self.expected else 'seal_mismatch'
        elif self.state not in ('restrictive_decision', 'seal_mismatch', 'insufficient_metadata'):
            self.state = 'unexpected_sequence'

    def finding(self):
        return dict(first_lock_record=self.first, last_lock_record=self.last,
                    lock_count=self.locks, reason=self.state)


class _Scan:
    def __init__(self, limit):
        self.limit = limit
        self.traces = {}
        self.unpaired = []
        self.reasons = Counter()
        self.allowed = self.restrictive = self.unlinked = self.over_capacity = 0

    def observe(self, number, row):
        phase, action = row['phase'], row['action']
        self.restrictive += action in RESTRICTIVE
        if phase not in STAGES:
            return
        start = phase == 'action_lock' and action == 'allow'
        self.allowed += start
        run, tool = row['run_id'], row['tool_name']
        if isinstance(run, str) and run.strip() and isinstance(tool, str) and tool.strip():
            key = _identity_key(run, tool)
            trace = self.traces.get(key)
            if trace is not None or len(self.traces) < MAX_IDENTITIES:
                if trace is None:
                    trace = _Trace()
                elif isinstance(trace, int):
                    trace = _Trace('matched', 1, trace, trace)
                trace.observe(number, row)
                # A match has one lock. Keep its ordinal for possible late reuse, not its seal.
                self.traces[key] = trace.first if trace.state == 'matched' else trace
                return
            self.over_capacity += 1
            reason = 'identity_capacity'
        else:
            self.unlinked += 1
            reason = 'missing_identity'
        if start:
            self.reasons[reason] += 1
            if len(self.unpaired) < self.limit:
                self.unpaired.append(_Trace(reason, 1, number, number))

    def report(self):
        matched = stages_only = 0
        reasons = self.reasons.copy()
        for trace in self.traces.values():
            if isinstance(trace, int):
                matched += 1
            elif not trace.locks:
                stages_only += 1
            else:
                reasons[trace.state] += trace.locks
        unresolved = self.allowed - matched
        flagged = (t for t in self.traces.values() if not isinstance(t, int) and t.locks)
        candidates = heapq.nsmallest(self.limit, flagged, key=lambda t: t.first)
        shown = sorted(candidates + self.unpaired, key=lambda t: t.first)[:self.limit]
        if unresolved:
            status = 'review_required'
        elif not matched or stages_only or self.unlinked or self.over_capacity:
            status = 'insufficient_evidence'
        else:
            status = 'no_gap_observed'
        return dict(status=status, allowed_locks=self.allowed, matched_sequences=matched,
                    unresolved_locks=unresolved, unresolved_by_reason=dict(reasons),
                    restrictive_decisions=self.restrictive, unlinked_events=self.unlinked,
                    over_capacity_events=self.over_capacity, stage_only_groups=stages_only,
                    findings=[t.finding() for t in shown],
                    findings_truncated=sum(t.locks for t in shown) < unresolved)


def _base_report(reason):
    return dict(schema_version='zhiyan-unresolved-calls-v1', business_outcome='unknown',
                automatic_retry_safe=False, status='invalid_input', scope='unavailable',
                first_error=reason)


def inspect_calls(path: Path, limit: int = 20) -> dict:
    if type(limit) is not int or not 1 <= limit <= MAX_FINDINGS:
        return _base_report('invalid_arguments')
    scan = _Scan(limit)
    try:
        if not path.is_file():
            return _base_report('not_a_regular_file')
        prefix = inspect(path, on_verified_record=scan.observe)
    except OSError:
        return _base_report('read_error')
    except ValueError:
        return _base_report('unstable_or_invalid_input')
    report = _base_report(prefix['first_error'])
    report.update(scan.report(), verified_records=prefix['valid_prefix_records'],
                  scope='complete_chain')
    if not prefix['complete_chain_valid']:
        report.update(status='invalid_input', scope='verified_prefix')
    return report


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        # argparse normally echoes the offending value, possibly a private path.
        print(json.dumps(_base_report('invalid_arguments'), sort_keys=True))
        self.exit(2)


def main():
    parser = _Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--input', type=Path, required=True)
    parser.add_argument('--limit', type=int, default=20, metavar='N',
                        help=f'maximum displayed groups (1..{MAX_FINDINGS}, default 20)')
    args = parser.parse_args()
    report = inspect_calls(args.input, args.limit)
    print(json.dumps(report, sort_keys=True))
    return {'no_gap_observed': 0, 'invalid_input': 2}.get(report['status'], 1)


if __name__ == '__main__':
    raise SystemExit(main())
