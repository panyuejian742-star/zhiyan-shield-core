"""Identical anchor bytes and offsets; owned descriptors close even on failure."""
import errno
import hashlib
import os
from pathlib import Path

import pytest

from app.security.audit_journal import AuditJournal


@pytest.mark.parametrize('size', [0, 1, 4095, 4096, 4097, 8191, 8192, 12289])
def test_edge_digest_matches_bounded_reference_and_preserves_writer_offset(tmp_path, size):
    path = tmp_path / 'audit.jsonl'
    body = (bytes(range(256)) * 49)[:size]
    path.write_bytes(body)
    journal = AuditJournal.__new__(AuditJournal)
    journal.path = path
    expected = hashlib.sha256(body[:4096] + body[max(0, size - 4096):]).digest()
    assert journal._edge_digest() == expected
    with path.open('a+b', buffering=0) as handle:
        handle.seek(min(size, 17))
        position = handle.tell()
        assert journal._edge_digest(handle) == expected
        assert handle.tell() == position
        # The caller's writer is still usable and remains caller-owned.
        assert not handle.closed


@pytest.mark.parametrize('operation', ['fstat', 'pread'])
def test_owned_descriptor_is_closed_when_anchor_read_fails(tmp_path, monkeypatch, operation):
    path = tmp_path / 'audit.jsonl'
    path.write_bytes(b'normal journal')
    journal = AuditJournal.__new__(AuditJournal)
    journal.path = path
    original_open, original_fstat, original_path_open = os.open, os.fstat, Path.open
    descriptors = []
    def tracked_open(*args, **kwargs):
        descriptor = original_open(*args, **kwargs)
        assert not os.get_inheritable(descriptor)
        descriptors.append(descriptor)
        return descriptor
    def tracked_path_open(opened_path, *args, **kwargs):
        handle = original_path_open(opened_path, *args, **kwargs)
        if opened_path == path and handle.fileno() not in descriptors:
            assert not os.get_inheritable(handle.fileno())
            descriptors.append(handle.fileno())
        return handle
    def fail(*args):
        raise OSError(errno.EIO, 'controlled anchor failure')
    if not hasattr(os, 'pread'):
        # Force only this error-path branch on Windows as well; successful
        # positional reads are covered on the production Linux interpreter.
        monkeypatch.setattr(os, 'pread', lambda *args: b'', raising=False)
    monkeypatch.setattr(os, 'open', tracked_open)
    # Both the released buffered implementation and the descriptor candidate
    # must close their own file after failure. Observe either public open API.
    monkeypatch.setattr(Path, 'open', tracked_path_open)
    monkeypatch.setattr(os, operation, fail)
    with pytest.raises(OSError) as caught:
        journal._edge_digest()
    assert caught.value.errno == errno.EIO and len(descriptors) == 1
    with pytest.raises(OSError) as closed:
        original_fstat(descriptors[0])
    assert closed.value.errno == errno.EBADF


def test_platform_without_pread_keeps_buffered_fallback(tmp_path, monkeypatch):
    monkeypatch.delattr(os, 'pread', raising=False)
    path = tmp_path / 'audit.jsonl'
    body = b'first' * 2500 + b'last'
    path.write_bytes(body)
    journal = AuditJournal.__new__(AuditJournal)
    journal.path = path
    expected = hashlib.sha256(body[:4096] + body[-4096:]).digest()
    assert journal._edge_digest() == expected
