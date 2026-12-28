"""Bounded audit buffering with durable release and conservative recovery.

The guard serializes access to this object. The sidecar lock coordinates other
cooperating processes; file stamps detect a changed append anchor. This is not
a replacement for OS access control, replicated storage or a transaction WAL.
"""
from __future__ import annotations

from collections import deque
from contextlib import contextmanager
from dataclasses import dataclass
import errno
import hashlib
import json
import os
import time
from pathlib import Path
from typing import Callable
import uuid

from app.security.models import ToolCallUnavailable

# Same whitespace and escaping as json.dumps(..., ensure_ascii=False,
# sort_keys=True); each encode owns its circular-reference state.
_RECORD_JSON = json.JSONEncoder(ensure_ascii=False, sort_keys=True)


class AuditUnavailable(ToolCallUnavailable):
    """A rejection receipt in memory, not an event committed to the audit log."""

    _precheck_action = 'restore_audit_and_reauthorize'

    def __init__(self, reason: str):
        self.reason = reason
        self.rejection_id = uuid.uuid4().hex
        # An unscoped storage error cannot prove that a call did not run.
        self.phase = 'unknown'
        self.tool_may_have_run = True
        super().__init__(f'Audit unavailable: {reason}')


@dataclass(frozen=True)
class _QueuedRecord:
    data: bytes
    event_hash: str


@contextmanager
def _writer_lock(path: Path):
    """Nonblocking cooperative lock; never wait seconds in a tool boundary."""
    with path.open('a+b', buffering=0) as handle:
        handle.seek(0)
        if os.name == 'nt':
            import msvcrt
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            yield
        finally:
            handle.seek(0)
            if os.name == 'nt':
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def _stamp(stat):
    return stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns


def _stat_if_present(path):
    try:
        return path.stat()
    except (FileNotFoundError, NotADirectoryError):
        return None


class AuditJournal:
    def __init__(
        self, path: Path, verifier: Callable[[Path], bool], head_reader: Callable[[Path], str],
        fault_hook: Callable[[], None], *, max_records: int = 4096,
        max_bytes: int = 8 * 1024 * 1024,
    ):
        for name, value in (('max_records', max_records), ('max_bytes', max_bytes)):
            if type(value) is not int or value < 1:
                raise ValueError(f'{name} must be a positive integer')
        self.path = path
        self.lock_path = path.with_name(path.name + '.lock')
        self.verifier = verifier
        self.head_reader = head_reader
        self.fault_hook = fault_hook
        self.max_records = max_records
        self.max_bytes = max_bytes
        self.pending: deque[_QueuedRecord] = deque()
        self.pending_bytes = 0
        self.chain_head = '0' * 64
        self.persisted_size = 0
        self._expected_stamp = None
        self._expected_edges = None
        self._retry_full_record = False
        self.blocked_reason: str | None = None
        self.last_error: str | None = None
        self.write_failures = 0
        self.recoveries = 0
        self.rejected_records = 0
        self.fsync_count = 0
        self.fsync_failures = 0
        self.last_fsync_ms = self.max_fsync_ms = 0.0
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            with _writer_lock(self.lock_path):
                before = _stat_if_present(path)
                if before and before.st_size:
                    with path.open('rb') as handle:
                        handle.seek(-1, os.SEEK_END)
                        terminated = handle.read(1) == b'\n'
                    if not terminated or not verifier(path):
                        self.blocked_reason = 'startup_chain_invalid'
                        return
                self.chain_head = head_reader(path)
                after = _stat_if_present(path)
                if (before is None) != (after is None) or (before and _stamp(before) != _stamp(after)):
                    self.blocked_reason = 'startup_file_changed'
                    return
                self.persisted_size = after.st_size if after else 0
                self._expected_stamp = _stamp(after) if after else None
                self._expected_edges = self._edge_digest() if after else None
        except OSError as exc:
            self.blocked_reason = 'startup_audit_unavailable'
            self.last_error = f'{type(exc).__name__}:{exc.errno}'

    def _reject(self, reason):
        self.rejected_records += 1
        raise AuditUnavailable(reason)

    def _edge_digest(self, handle=None):
        # Bounded content anchor also detects same-timestamp rewrites at the
        # journal edges. Middle records still rely on metadata and full verify.
        if handle is None:
            with self.path.open('rb') as opened:
                return self._edge_digest(opened)
        if hasattr(os, 'pread'):
            # Positional reads preserve the writer's offset and the same
            # first/last content anchor without repeated seek syscalls.
            size = os.fstat(handle.fileno()).st_size
            first = os.pread(handle.fileno(), 4096, 0)
            last = os.pread(handle.fileno(), 4096, max(0, size - 4096))
            return hashlib.sha256(first + last).digest()
        position = handle.tell()
        try:
            handle.seek(0)
            first = handle.read(4096)
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
            handle.seek(max(0, size - 4096))
            last = handle.read(4096)
            return hashlib.sha256(first + last).digest()
        finally:
            handle.seek(position)

    def _remember_anchor(self, stat, handle):
        self._expected_stamp = _stamp(stat)
        self._expected_edges = self._edge_digest(handle)

    def _check_anchor(self, stat, handle=None):
        stamp = _stamp(stat) if stat else None
        if self._expected_stamp is None and stamp is not None and stat.st_size == 0:
            # First append creates a previously absent empty file.
            self._expected_stamp = stamp
            self._expected_edges = self._edge_digest(handle)
        elif stamp != self._expected_stamp:
            self.blocked_reason = 'audit_file_changed'
            self._reject(self.blocked_reason)
        elif stat is not None and self._edge_digest(handle) != self._expected_edges:
            self.blocked_reason = 'audit_content_anchor_changed'
            self._reject(self.blocked_reason)

    def enqueue(self, record: dict) -> None:
        if self.blocked_reason:
            self._reject(self.blocked_reason)
        self.flush()
        if self.blocked_reason:
            self._reject(self.blocked_reason)
        try:
            current = _stat_if_present(self.path)
            self._check_anchor(current)
        except OSError as exc:
            self.last_error = f'{type(exc).__name__}:{exc.errno}'
            self._reject('audit_anchor_unavailable')
        data = (_RECORD_JSON.encode(record) + '\n').encode('utf-8')
        if len(self.pending) >= self.max_records or self.pending_bytes + len(data) > self.max_bytes:
            self._reject('audit_buffer_capacity')
        expected = self.pending[-1].event_hash if self.pending else self.chain_head
        if record['previous_hash'] != expected:
            self.blocked_reason = 'audit_chain_anchor_mismatch'
            self._reject(self.blocked_reason)
        self.pending.append(_QueuedRecord(data, record['event_hash']))
        self.pending_bytes += len(data)

    @staticmethod
    def _write_all(handle, data: bytes):
        remaining = memoryview(data)
        while remaining:
            count = handle.write(remaining)
            if count is None or count <= 0:
                raise OSError(errno.EIO, 'audit write made no progress')
            remaining = remaining[count:]

    def _classify_failed_append(self, handle, record, start_size):
        actual = os.fstat(handle.fileno())
        written = actual.st_size - start_size
        if written == 0:
            self._remember_anchor(actual, handle)
            return
        if written == len(record.data):
            handle.seek(start_size)
            if handle.read(len(record.data)) == record.data:
                # A complete line may exist even though fsync raised. Re-sync it
                # before committing, and do not blindly append the line twice.
                self._remember_anchor(actual, handle)
                self._retry_full_record = True
                return
        self.blocked_reason = 'partial_or_uncertain_audit_write'
        self._remember_anchor(actual, handle)

    def _sync(self, handle):
        started = time.perf_counter()
        try:
            os.fsync(handle.fileno())
        except OSError:
            self.fsync_failures += 1
            raise
        finally:
            self.fsync_count += 1
            self.last_fsync_ms = (time.perf_counter() - started) * 1000
            self.max_fsync_ms = max(self.max_fsync_ms, self.last_fsync_ms)

    def flush(self) -> None:
        if self.blocked_reason or not self.pending:
            return
        had_error = self.last_error is not None
        try:
            with _writer_lock(self.lock_path):
                with self.path.open('a+b', buffering=0) as handle:
                    self._check_anchor(os.fstat(handle.fileno()), handle)
                    while self.pending:
                        record = self.pending[0]
                        self.fault_hook()
                        if self._retry_full_record:
                            handle.seek(self.persisted_size)
                            if handle.read(len(record.data)) != record.data:
                                self.blocked_reason = 'uncertain_audit_retry'
                                self._reject(self.blocked_reason)
                        else:
                            try:
                                self._write_all(handle, record.data)
                                handle.flush()
                                self._sync(handle)
                            except OSError:
                                self._classify_failed_append(handle, record, self.persisted_size)
                                raise
                        if self._retry_full_record:
                            self._sync(handle)
                        self.persisted_size += len(record.data)
                        self.chain_head = record.event_hash
                        self.pending.popleft()
                        self.pending_bytes -= len(record.data)
                        self._retry_full_record = False
                        self._remember_anchor(os.fstat(handle.fileno()), handle)
            if had_error:
                self.recoveries += 1
            self.last_error = None
        except (OSError, AuditUnavailable) as exc:
            self.write_failures += 1
            self.last_error = f'{type(exc).__name__}:{getattr(exc, "errno", None)}'

    def require_ready(self) -> None:
        self.flush()
        if self.blocked_reason:
            self._reject(self.blocked_reason)
        if self.pending:
            self._reject('audit_not_durable')
        try:
            self._check_anchor(_stat_if_present(self.path))
        except OSError as exc:
            self.last_error = f'{type(exc).__name__}:{exc.errno}'
            self._reject('audit_anchor_unavailable')

    def verify(self) -> bool:
        if self.blocked_reason:
            return False
        try:
            with _writer_lock(self.lock_path):
                self._check_anchor(_stat_if_present(self.path))
                valid = self.verifier(self.path)
                if not valid:
                    self.blocked_reason = 'audit_chain_invalid'
                return valid
        except (OSError, AuditUnavailable):
            return False

    def health(self) -> dict:
        return {
            'state': 'blocked' if self.blocked_reason else ('degraded' if self.pending else 'healthy'),
            'pending_records': len(self.pending), 'pending_bytes': self.pending_bytes,
            'maximum_pending_records': self.max_records, 'maximum_pending_bytes': self.max_bytes,
            'write_failures': self.write_failures, 'recoveries': self.recoveries,
            'last_error': self.last_error, 'blocked_reason': self.blocked_reason,
            'rejected_records_or_calls': self.rejected_records,
            'durability': 'fsync_per_record', 'pending_records_are_durable': False,
            'automatic_truncation': False,
            'fsync_count': self.fsync_count, 'fsync_failures': self.fsync_failures,
            'last_fsync_ms': self.last_fsync_ms, 'max_fsync_ms': self.max_fsync_ms,
        }
