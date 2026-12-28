"""Live decision evidence: bounded frames, no source lines or local variables.

This process's stack is never described as a remote victim's stack. Application
integrators can bind a scope around the actual in-process tool boundary.
"""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
import hashlib
from pathlib import Path
import re
import sys
import uuid

ROOT = Path(__file__).resolve().parents[2]
MAX_PREVIEW = 512
MAX_FRAMES = 24
_SECRET = re.compile(
    r'(?i)(\b(?:api[_-]?key|password|passwd|secret|token|authorization)\b[\s\"\x27:=]+)'
    r'(?:Bearer\s+)?[^\s\"\x27,;}]+|\bBearer\s+[^\s\"\x27,;}]+|'
    r'\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+')


def preview(text: str) -> dict:
    prefix = text[:MAX_PREVIEW]
    safe = _SECRET.sub('[REDACTED]', prefix)[:MAX_PREVIEW]
    return {'sha256': hashlib.sha256(text.encode('utf-8', errors='surrogatepass')).hexdigest(),
            'excerpt': safe, 'truncated': len(text) > MAX_PREVIEW,
            'redacted': safe != prefix, 'original_chars': len(text)}


@dataclass(frozen=True)
class EvidenceContext:
    correlation_id: str
    span_id: str
    parent_span_id: str | None
    origin: str
    tool_chain: tuple[str, ...]
    prompt: str | None


current_evidence: ContextVar[EvidenceContext | None] = ContextVar('security_evidence', default=None)


@contextmanager
def evidence_scope(*, correlation_id: str | None = None, tool: str | None = None,
                   prompt: str | None = None, origin: str | None = None):
    parent = current_evidence.get()
    context = EvidenceContext(
        correlation_id=(str(correlation_id)[:128] if correlation_id else
                        parent.correlation_id if parent else uuid.uuid4().hex),
        span_id=uuid.uuid4().hex, parent_span_id=parent.span_id if parent else None,
        origin=origin or (parent.origin if parent else 'in_process_application'),
        tool_chain=((parent.tool_chain if parent else ()) +
                                  ((str(tool)[:128],) if tool else ()))[-16:],
        prompt=prompt if prompt is not None else parent.prompt if parent else None)
    token = current_evidence.set(context)
    try:
        yield context
    finally:
        current_evidence.reset(token)


def decision_evidence(tool: str, phase: str, findings, reason: str) -> dict:
    context = current_evidence.get()
    frames = []
    frame = sys._getframe(1)
    try:
        # Walking f_back avoids linecache/source reads and live frame retention.
        while frame is not None and len(frames) < MAX_FRAMES:
            code = frame.f_code
            path = Path(code.co_filename)
            try:
                filename = path.relative_to(ROOT).as_posix()
            except ValueError:
                filename = path.name
            frames.append({'file': filename, 'function': code.co_name, 'line': frame.f_lineno})
            frame = frame.f_back
        truncated = frame is not None
    finally:
        del frame
    chain = list(context.tool_chain) if context else []
    if not chain or chain[-1] != tool:
        chain.append(tool[:128])
    return {'schema_version': 'zhiyan-decision-evidence-v1',
            'capture_point': 'before_audit_commit_at_security_decision',
            'stack_scope': 'current_process_decision_stack',
            'remote_victim_stack_captured': False,
            'origin': context.origin if context else 'unscoped_guard',
            'correlation_id': context.correlation_id if context else None,
            'span_id': context.span_id if context else None,
            'parent_span_id': context.parent_span_id if context else None,
            'tool_chain': chain[-16:], 'phase': phase,
            'prompt': preview(context.prompt) if context and context.prompt is not None else None,
            'frames': frames, 'frames_truncated': truncated,
            'reason': reason[:256],
            'findings': [{'rule_id': item.rule_id, 'category': item.category,
                          'evidence': preview(item.evidence)} for item in findings[:16]],
            'findings_truncated': len(findings) > 16}
