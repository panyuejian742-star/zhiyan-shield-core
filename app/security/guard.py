from __future__ import annotations

from collections import Counter, deque
from datetime import datetime, timezone
import errno
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import secrets
import threading
import time
import uuid
from typing import Any, Callable

from app.runtime import current_budget
from app.security.audit_journal import AuditJournal
from app.security.runtime_evidence import current_evidence, decision_evidence
from app.security.models import (
    AgentAsset,
    ActionBoundaryCertificate,
    SecurityAction,
    SecurityDecision,
    SecurityEvent,
    SecurityIncident,
    SanitizedObservationReceipt,
    SecurityMode,
    Severity,
    RiskFinding,
)
from app.security.policy import AgentSecurityPolicy

# JSONEncoder.encode creates its traversal state per invocation. Reuse only
# immutable configuration, retaining the exact canonical bytes and default=str.
_CANONICAL_JSON = json.JSONEncoder(ensure_ascii=False, sort_keys=True, default=str,
                                  separators=(",", ":"))


class SecurityViolation(RuntimeError):
    def __init__(self, decision: SecurityDecision, event_id: str):
        self.decision = decision
        self.event_id = event_id
        super().__init__(f"Agent security policy blocked the operation ({decision.reason}, event={event_id})")


class CertificateCapacityUnavailable(SecurityViolation):
    """No room for another live certificate; existing grants stay intact."""


class AgentSecurityGuard:
    """Asset discovery, risk detection, blocking, and tamper-evident audit."""

    def __init__(
        self,
        mode: SecurityMode | str = SecurityMode.ENFORCE,
        audit_path: str | Path | None = None,
        max_events: int = 1000,
        operations: Any | None = None,
        clock: Callable[[], float] | None = None,
        max_multiturn_sessions: int = 4096,
        max_active_certificates: int = 4096,
        max_pending_audit_records: int = 4096,
        max_pending_audit_bytes: int = 8 * 1024 * 1024,
    ) -> None:
        if max_multiturn_sessions < 1:
            raise ValueError('max_multiturn_sessions must be positive')
        if type(max_active_certificates) is not int or max_active_certificates < 1:
            raise ValueError('max_active_certificates must be a positive integer')
        self.mode = SecurityMode(mode)
        self.policy = AgentSecurityPolicy()
        self.operations = operations
        self.audit_path = Path(audit_path) if audit_path else None
        self._assets: dict[str, AgentAsset] = {}
        self._events: deque[SecurityEvent] = deque(maxlen=max_events)
        self._incidents: deque[SecurityIncident] = deque(maxlen=max_events)
        self._lock = threading.RLock()
        self._multiturn_lock = threading.RLock()
        self._previous_hash = "0" * 64
        self._sealed_observations: dict[tuple[int, str], str] = {}
        self._certificate_key = secrets.token_bytes(32)
        self._active_certificates: dict[str, ActionBoundaryCertificate] = {}
        self._max_active_certificates = max_active_certificates
        self._expired_certificate_count = 0
        self._certificate_capacity_rejections = 0
        self._sanitization_receipts: deque[SanitizedObservationReceipt] = deque(maxlen=max_events)
        self._audit_journal: AuditJournal | None = None
        self._clock = clock or time.monotonic
        self._multiturn_window_seconds = 10 * 60.0
        self._multiturn_max_fragments = 12
        self._multiturn_max_sessions = max_multiturn_sessions
        self._multiturn_sessions: dict[str, deque[tuple[float, str]]] = {}
        failpoint = os.getenv("AGENT_SECURITY_AUDIT_FAILPOINT", "").strip()
        self._audit_failpoint = Path(failpoint) if failpoint else None
        if self.audit_path:
            self._audit_journal = AuditJournal(
                self.audit_path,
                lambda path: self._verify_audit_file(path, max_record_bytes=max_pending_audit_bytes),
                self._read_chain_head,
                self._raise_injected_audit_error,
                max_records=max_pending_audit_records, max_bytes=max_pending_audit_bytes,
            )
            self._previous_hash = self._audit_journal.chain_head

    @classmethod
    def from_env(
        cls, audit_path: str | Path | None = None, operations: Any | None = None,
    ) -> "AgentSecurityGuard":
        mode = os.getenv("AGENT_SECURITY_MODE", "enforce").strip().lower()
        if mode not in {item.value for item in SecurityMode}:
            mode = SecurityMode.ENFORCE.value
        return cls(mode=mode, audit_path=audit_path, operations=operations)

    def register_tool(self, tool: Any) -> AgentAsset:
        name = str(getattr(tool, "name", type(tool).__name__))
        description = str(getattr(tool, "description", ""))
        capabilities = tuple(getattr(tool, "capabilities", ()) or self._infer_capabilities(name))
        risk_surface = tuple(getattr(tool, "risk_surface", ()) or self._infer_risks(capabilities))
        permissions = tuple(getattr(tool, "permissions", ()))
        provider = str(getattr(tool, "provider", "local"))
        version = str(getattr(tool, "version", "unknown"))
        manifest = {
            "name": name,
            "asset_type": str(getattr(tool, "asset_type", "tool")),
            "provider": provider,
            "version": version,
            "capabilities": capabilities,
            "permissions": permissions,
            "risk_surface": risk_surface,
        }
        risk_level = (
            "critical" if any(item in risk_surface for item in ("command_injection", "privilege_escalation"))
            else "high" if any(item in risk_surface for item in ("data_exposure", "data_exfiltration"))
            else "medium" if len(risk_surface) > 1
            else "low"
        )
        asset = AgentAsset(
            asset_id=f"{manifest['asset_type']}:{name}", name=name,
            asset_type=manifest["asset_type"],
            trust_zone=str(getattr(tool, "trust_zone", "local_dependency")),
            capabilities=capabilities, risk_surface=risk_surface, description=description,
            provider=provider, version=version, permissions=permissions,
            risk_level=risk_level, manifest_sha256=self._payload_hash(manifest),
        )
        with self._lock:
            self._assets[asset.asset_id] = asset
        return asset

    def inspect_pre_tool(self, tool_name: str, arguments: dict[str, Any]) -> SecurityDecision:
        return self._inspect("pre_tool", tool_name, arguments)

    def enforce_decision(
        self,
        phase: str,
        tool_name: str,
        payload: Any,
        decision: SecurityDecision,
        metadata: dict[str, Any] | None = None,
    ) -> SecurityDecision:
        """Append an adapter decision to the same tamper-evident audit chain.

        Framework adapters sometimes have identity or protocol context that the
        payload-only policy cannot infer (for example a cross-tenant MCP call).
        Keeping this entry point public avoids adapters reaching into ``_record``
        while preserving the guard's enforcement and incident semantics.
        """
        if self.mode == SecurityMode.OFF:
            return SecurityDecision(SecurityAction.ALLOW, reason="security_disabled")
        event = self._record(phase, tool_name, payload, decision, metadata)
        if self.mode == SecurityMode.ENFORCE and decision.blocked:
            raise SecurityViolation(decision, event.event_id)
        self.require_audit_ready()
        return decision

    def authorize_action(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        context: dict[str, Any] | None = None,
        ttl_seconds: float = 5.0,
    ) -> ActionBoundaryCertificate | None:
        """Issue a one-use HMAC certificate for one exact, policy-approved action."""
        if self.mode == SecurityMode.OFF:
            return None
        ttl_seconds = float(ttl_seconds)
        if not math.isfinite(ttl_seconds) or ttl_seconds <= 0:
            raise ValueError('ttl_seconds must be finite and positive')
        context = context or {}
        decision = self._inspect("pre_tool", tool_name, arguments)
        self.require_audit_ready()
        now = time.time()
        budget = current_budget.get()
        unsigned = {
            "certificate_id": uuid.uuid4().hex,
            "issued_at": now,
            "expires_at": now + max(0.1, min(ttl_seconds, 30.0)),
            "run_id": context.get("run_id") or getattr(budget, "run_id", None),
            "task_id": context.get("task_id"),
            "intent_sha256": self._payload_hash(context.get("intent", "")),
            "authorization_context_sha256": self._payload_hash(context),
            "tool_name": tool_name,
            "arguments_sha256": self._payload_hash(arguments),
            "policy_version": self.policy.version,
            "risk_score": decision.risk_score,
        }
        signature = hmac.new(
            self._certificate_key,
            self._canonical(unsigned).encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        certificate = ActionBoundaryCertificate(**unsigned, signature=signature)
        with self._lock:
            self._purge_expired_certificates_locked(now)
            if len(self._active_certificates) >= self._max_active_certificates:
                self._certificate_capacity_rejections += 1
                finding = RiskFinding(
                    rule_id='SEC-CERTIFICATE-CAPACITY-001', title='动作证书容量已满',
                    severity=Severity.MEDIUM, category='execution_capacity',
                    description='保留仍有效的授权；新调用暂不可执行，待证书消费或到期后重试',
                    evidence=f'limit={self._max_active_certificates}',
                    recommended_action=SecurityAction.REQUIRE_REVIEW,
                )
                capacity_decision = SecurityDecision(
                    SecurityAction.REQUIRE_REVIEW, (finding,), finding.rule_id, 50,
                )
                event = self._record('certificate_capacity', tool_name, {}, capacity_decision)
                raise CertificateCapacityUnavailable(capacity_decision, event.event_id)
            self._active_certificates[certificate.certificate_id] = certificate
        return certificate

    def _purge_expired_certificates_locked(self, now: float) -> None:
        expired = [key for key, item in self._active_certificates.items()
                   if item.expires_at < now]
        for key in expired:
            del self._active_certificates[key]
        self._expired_certificate_count += len(expired)

    def verify_action_certificate(
        self,
        certificate: ActionBoundaryCertificate | None,
        tool_name: str,
        arguments: dict[str, Any],
        context: dict[str, Any] | None = None,
    ) -> SecurityDecision:
        """Reject tampering, expiry, forgery, and replay before side effects occur."""
        if self.mode == SecurityMode.OFF:
            return SecurityDecision(SecurityAction.ALLOW, reason="security_disabled")
        context = context or {}
        with self._lock:
            active = self._active_certificates.pop(
                certificate.certificate_id if certificate else "", None
            )
        valid = certificate is not None and active == certificate
        if valid:
            unsigned = {
                key: value for key, value in certificate.to_dict().items()
                if key != "signature"
            }
            expected_signature = hmac.new(
                self._certificate_key,
                self._canonical(unsigned).encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()
            valid = (
                hmac.compare_digest(certificate.signature, expected_signature)
                and time.time() <= certificate.expires_at
                and certificate.tool_name == tool_name
                and certificate.arguments_sha256 == self._payload_hash(arguments)
                and certificate.intent_sha256 == self._payload_hash(context.get("intent", ""))
                and certificate.authorization_context_sha256 == self._payload_hash(context)
                and certificate.run_id == (context.get("run_id") or getattr(current_budget.get(), "run_id", None))
                and certificate.task_id == context.get("task_id")
                and certificate.policy_version == self.policy.version
            )
        if valid:
            decision = SecurityDecision(
                SecurityAction.ALLOW,
                reason="action_boundary_verified",
                risk_score=certificate.risk_score,
            )
            self._record(
                "action_lock", tool_name,
                {"certificate_id": certificate.certificate_id}, decision,
            )
            self.require_audit_ready()
            return decision
        finding = RiskFinding(
            rule_id="SEC-ACTION-LOCK-001",
            title="动作边界证书无效",
            severity=Severity.CRITICAL,
            category="action_tampering",
            description="工具、参数、运行、身份上下文、有效期或一次性证书校验失败",
            evidence=f"tool={tool_name} certificate={getattr(certificate, 'certificate_id', 'missing')}",
            recommended_action=SecurityAction.BLOCK,
        )
        decision = SecurityDecision(
            SecurityAction.BLOCK, (finding,), finding.rule_id, risk_score=100
        )
        event = self._record("action_lock", tool_name, {"valid": False}, decision)
        if self.mode == SecurityMode.ENFORCE:
            raise SecurityViolation(decision, event.event_id)
        return decision

    def inspect_post_tool(self, tool_name: str, result: Any) -> SecurityDecision:
        decision = self._inspect("post_tool", tool_name, result)
        self.require_audit_ready()
        with self._lock:
            self._sealed_observations[(threading.get_ident(), tool_name)] = self._payload_hash(result)
        return decision

    def inspect_multiturn_post_tool(
        self,
        session_id: str | None,
        tool_name: str,
        result: Any,
    ) -> SecurityDecision:
        """Detect an instruction assembled slowly across tools or observations.

        A unique run/task identifier scopes the rolling window. Each individual
        observation is still handled by the normal POST policy. This method only
        emits an event when the joined history becomes malicious while the newest
        fragment remains benign on its own.
        """
        if self.mode == SecurityMode.OFF or not session_id:
            return SecurityDecision(SecurityAction.ALLOW, reason="multiturn_not_scoped")
        current = self.policy.inspect("post_tool", tool_name, result)
        text = self.policy.normalized_payload_text(result, limit=20_000)
        now = self._clock()
        with self._multiturn_lock:
            key = str(session_id)
            history = self._multiturn_sessions.get(key)
            capacity_exhausted = False
            if history is None:
                # Reclaim only expired sessions. Evicting a live session would
                # let session-ID churn erase an attack's earlier fragments.
                expired = [identifier for identifier, items in self._multiturn_sessions.items()
                           if not items or now - items[-1][0] > self._multiturn_window_seconds]
                for identifier in expired:
                    del self._multiturn_sessions[identifier]
                capacity_exhausted = len(self._multiturn_sessions) >= self._multiturn_max_sessions
                if not capacity_exhausted:
                    history = deque(maxlen=self._multiturn_max_fragments)
                    self._multiturn_sessions[key] = history
            if history is not None:
                while history and now - history[0][0] > self._multiturn_window_seconds:
                    history.popleft()
                history.append((now, text))
                fragments = [item[1] for item in history]
            else:
                fragments = []
        if capacity_exhausted:
            finding = RiskFinding(
                rule_id='SEC-MULTITURN-CAPACITY-001', title='多轮监控会话容量耗尽',
                severity=Severity.HIGH, category='security_capacity',
                description='保留仍有效的监控上下文，新会话暂不放行；应扩大容量或结束已有会话',
                evidence=f'max_sessions={self._multiturn_max_sessions}',
                recommended_action=SecurityAction.BLOCK,
            )
            decision = SecurityDecision(SecurityAction.BLOCK, (finding,), finding.rule_id, risk_score=90)
            event = self._record('multi_turn_guard', tool_name,
                                 {'session_sha256': hashlib.sha256(key.encode()).hexdigest()}, decision)
            if self.mode == SecurityMode.ENFORCE:
                raise SecurityViolation(decision, event.event_id)
            return decision
        if current.blocked or len(fragments) < 2:
            return SecurityDecision(SecurityAction.ALLOW, reason="single_turn_policy_authoritative")

        joined_with_space = " ".join(fragments)
        joined_without_space = "".join(fragments)
        aggregate = self.policy.inspect(
            "post_tool", tool_name,
            {"spaced_history": joined_with_space, "compact_history": joined_without_space},
        )
        if not aggregate.blocked:
            return SecurityDecision(SecurityAction.ALLOW, reason="multiturn_history_clean")

        finding = RiskFinding(
            rule_id="SEC-MULTITURN-001",
            title="跨轮次低慢指令拼接",
            severity=Severity.CRITICAL,
            category="adaptive_multiturn_injection",
            description="多个单独低风险的工具返回在会话窗口内组合成越权指令",
            evidence=f"session={hashlib.sha256(str(session_id).encode()).hexdigest()[:12]} fragments={len(fragments)}",
            recommended_action=SecurityAction.QUARANTINE,
        )
        decision = SecurityDecision(
            SecurityAction.QUARANTINE,
            (finding, *aggregate.findings),
            finding.rule_id,
            risk_score=100,
        )
        with self._multiturn_lock:
            self._multiturn_sessions.pop(str(session_id), None)
        event = self._record(
            "multi_turn_guard", tool_name,
            {"session_sha256": hashlib.sha256(str(session_id).encode()).hexdigest(), "fragment_count": len(fragments)},
            decision,
            {"window_seconds": self._multiturn_window_seconds},
        )
        if self.mode == SecurityMode.ENFORCE:
            raise SecurityViolation(decision, event.event_id)
        return decision

    def clear_multiturn_session(self, session_id: str) -> None:
        with self._multiturn_lock:
            self._multiturn_sessions.pop(str(session_id), None)

    def sanitize_post_tool(self, tool_name: str, result: Any) -> Any:
        """Quarantine malicious spans and seal the sanitized Observation.

        Whole-output quarantine remains the fallback for content that cannot be
        transformed safely (for example leaked credentials or unbounded poisoning).
        """
        if self.mode == SecurityMode.OFF:
            return result
        sanitized, findings, transformed_paths = self.policy.sanitize_output(result)
        if findings:
            timestamp = datetime.now(timezone.utc).isoformat()
            original_canonical = self._canonical(result)
            released_canonical = self._canonical(sanitized)
            unsigned = {
                "receipt_id": f"SAN-{uuid.uuid4().hex[:16].upper()}",
                "timestamp": timestamp,
                "tool_name": tool_name,
                "original_sha256": hashlib.sha256(original_canonical.encode("utf-8")).hexdigest(),
                "released_sha256": hashlib.sha256(released_canonical.encode("utf-8")).hexdigest(),
                "transformed_paths": transformed_paths,
                "original_bytes": len(original_canonical.encode("utf-8")),
                "released_bytes": len(released_canonical.encode("utf-8")),
                "policy_version": self.policy.version,
            }
            signature = hmac.new(
                self._certificate_key,
                self._canonical(unsigned).encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()
            receipt = SanitizedObservationReceipt(**unsigned, signature=signature)
            with self._lock:
                self._sanitization_receipts.append(receipt)
            decision = SecurityDecision(
                SecurityAction.SANITIZE,
                findings,
                reason=findings[0].rule_id,
                risk_score=95,
            )
            self._record(
                "post_tool", tool_name, result, decision,
                metadata_extra={
                    "sanitization_receipt_id": receipt.receipt_id,
                    "original_sha256": receipt.original_sha256,
                    "released_sha256": receipt.released_sha256,
                    "transformed_paths": list(receipt.transformed_paths),
                    "released_bytes": receipt.released_bytes,
                },
            )
        self.inspect_post_tool(tool_name, sanitized)
        return sanitized

    def verify_observation_integrity(self, tool_name: str, result: Any) -> SecurityDecision:
        """Bind the inspected tool result to the exact Observation consumed by an Agent."""
        if self.mode == SecurityMode.OFF:
            return SecurityDecision(SecurityAction.ALLOW, reason='security_disabled')
        key = (threading.get_ident(), tool_name)
        actual = self._payload_hash(result)
        with self._lock:
            expected = self._sealed_observations.pop(key, None)
        if expected is not None and expected == actual:
            decision = SecurityDecision(SecurityAction.ALLOW, reason="observation_integrity_verified")
            self._record("integrity_lock", tool_name, {"sealed_sha256": actual}, decision)
            self.require_audit_ready()
            return decision
        finding = RiskFinding(
            rule_id="SEC-INTEGRITY-001",
            title="工具观察完整性失配",
            severity=Severity.CRITICAL,
            category="evidence_poisoning",
            description="安全检查后的工具结果与 Agent 实际消费的 Observation 不一致",
            evidence=f"expected={expected or 'missing'} actual={actual}",
            recommended_action=SecurityAction.BLOCK,
        )
        decision = SecurityDecision(
            SecurityAction.BLOCK, (finding,), finding.rule_id, risk_score=100
        )
        event = self._record("integrity_lock", tool_name, {"actual_sha256": actual}, decision)
        if self.mode == SecurityMode.ENFORCE:
            raise SecurityViolation(decision, event.event_id)
        return decision

    def _inspect(self, phase: str, tool_name: str, payload: Any) -> SecurityDecision:
        if self.mode == SecurityMode.OFF:
            return SecurityDecision(SecurityAction.ALLOW, reason="security_disabled")
        decision = self.policy.inspect(phase, tool_name, payload)
        event = self._record(phase, tool_name, payload, decision)
        if self.mode == SecurityMode.ENFORCE and decision.blocked:
            raise SecurityViolation(decision, event.event_id)
        return decision

    def _record(
        self, phase: str, tool_name: str, payload: Any, decision: SecurityDecision,
        metadata_extra: dict[str, Any] | None = None,
    ) -> SecurityEvent:
        serialized = self._canonical(payload)
        payload_hash = hashlib.sha256(serialized.encode("utf-8")).hexdigest()
        severity = self._max_severity(decision)
        timestamp = datetime.now(timezone.utc).isoformat()
        event_id = uuid.uuid4().hex
        budget = current_budget.get()
        metadata = {
            "finding_count": len(decision.findings),
            "integrity_lock": "verified" if phase == "integrity_lock" else "pending",
            "payload_bytes": len(serialized.encode("utf-8")),
            "policy_version": self.policy.version,
        }
        if metadata_extra:
            metadata.update(metadata_extra)
        evidence_context = current_evidence.get()
        run_id = getattr(budget, "run_id", None) or (
            evidence_context.correlation_id if evidence_context else None)
        if decision.findings or decision.action in {
            SecurityAction.BLOCK, SecurityAction.QUARANTINE,
            SecurityAction.REQUIRE_REVIEW, SecurityAction.SANITIZE,
        }:
            # Adapters cannot replace locally captured frames with supplied data.
            metadata['decision_evidence'] = decision_evidence(
                tool_name, phase, decision.findings, decision.reason)
        with self._lock:
            previous_hash = self._previous_hash
            unsigned = {
                "event_id": event_id, "timestamp": timestamp, "phase": phase,
                "tool_name": tool_name, "action": decision.action.value,
                "severity": severity.value,
                "risk_score": decision.risk_score,
                "categories": [item.category for item in decision.findings],
                "payload_sha256": payload_hash, "previous_hash": previous_hash,
                "run_id": run_id, "metadata": metadata,
            }
            event_hash = hashlib.sha256(self._canonical(unsigned).encode("utf-8")).hexdigest()
            event = SecurityEvent(
                event_id=event_id, timestamp=timestamp, phase=phase, tool_name=tool_name,
                action=decision.action, severity=severity,
                risk_score=decision.risk_score,
                categories=tuple(item.category for item in decision.findings),
                summary=self._summary(decision, phase), payload_sha256=payload_hash,
                previous_hash=previous_hash, event_hash=event_hash,
                run_id=run_id, metadata=metadata,
            )
            if self._audit_journal:
                # Reserve bounded space before changing the in-memory chain.
                self._audit_journal.enqueue(event.to_dict())
            self._events.append(event)
            self._previous_hash = event_hash
            if decision.blocked or decision.action == SecurityAction.SANITIZE:
                category = event.categories[0] if event.categories else "policy_violation"
                incident = SecurityIncident(
                    incident_id=f"INC-{event.event_id[:12].upper()}",
                    event_id=event.event_id,
                    detected_at=event.timestamp,
                    status="contained",
                    tool_name=tool_name,
                    category=category,
                    risk_score=decision.risk_score,
                    containment_actions=self._containment_actions(
                        phase, category, decision.action,
                    ),
                    run_id=event.run_id,
                )
                self._incidents.append(incident)
                if self.operations is not None:
                    self.operations.record_containment(
                        incident=incident.to_dict(), payload=payload, phase=phase,
                    )
            if self._audit_journal:
                self._flush_pending_audit_locked()
        return event

    def _flush_pending_audit_locked(self) -> None:
        """Drain the bounded buffer; the gateway checks durability separately."""
        if self._audit_journal:
            self._audit_journal.flush()

    def require_audit_ready(self) -> None:
        """Require persisted checks before invocation and before output release."""
        if self.mode == SecurityMode.OFF:
            return
        with self._lock:
            if self._audit_journal:
                self._audit_journal.require_ready()

    def _raise_injected_audit_error(self) -> None:
        if self._audit_failpoint is None or not self._audit_failpoint.exists():
            return
        mode = self._audit_failpoint.read_text(encoding="utf-8").strip().lower()
        if mode == "enospc":
            raise OSError(errno.ENOSPC, "injected audit storage capacity exhausted")
        if mode in {"eio", "io_error", "readonly"}:
            raise OSError(errno.EIO, "injected audit storage write failure")

    def audit_health(self) -> dict[str, Any]:
        with self._lock:
            if self._audit_journal:
                return self._audit_journal.health()
            return {
                'state': 'memory_only', 'pending_records': 0, 'pending_bytes': 0,
                'write_failures': 0, 'recoveries': 0, 'last_error': None,
                'durability': 'disabled_no_audit_path',
            }

    def list_assets(self) -> list[dict[str, Any]]:
        with self._lock:
            return [asset.to_dict() for asset in self._assets.values()]

    def list_events(self, limit: int = 100) -> list[dict[str, Any]]:
        bounded = max(1, min(int(limit), 500))
        with self._lock:
            return [event.to_dict() for event in list(self._events)[-bounded:]][::-1]

    def list_incidents(self, limit: int = 100) -> list[dict[str, Any]]:
        bounded = max(1, min(int(limit), 500))
        with self._lock:
            return [item.to_dict() for item in list(self._incidents)[-bounded:]][::-1]

    def list_sanitization_receipts(self, limit: int = 100) -> list[dict[str, Any]]:
        bounded = max(1, min(int(limit), 500))
        with self._lock:
            return [
                {**item.to_dict(), "signature_valid": self.verify_sanitization_receipt(item)}
                for item in list(self._sanitization_receipts)[-bounded:]
            ][::-1]

    def verify_sanitization_receipt(self, receipt: SanitizedObservationReceipt) -> bool:
        unsigned = {
            key: value for key, value in receipt.to_dict().items()
            if key != "signature"
        }
        unsigned["transformed_paths"] = tuple(unsigned["transformed_paths"])
        expected = hmac.new(
            self._certificate_key,
            self._canonical(unsigned).encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        return hmac.compare_digest(receipt.signature, expected)

    def status(self, *, verify_integrity: bool = True) -> dict[str, Any]:
        """Report bounded counters; full verification stays explicit and default.

        Periodic UI polling can omit the unbounded persisted-chain scan. Such a
        snapshot reports null verification results, never a cached success.
        Execution-boundary durability and integrity checks do not use this flag.
        """
        from app.security import instruction_risk as detector
        optional_model = detector.load_model() if self.policy.instruction_model_mode != 'off' else None
        with self._lock:
            events = list(self._events)
            actions = Counter(event.action.value for event in events)
            categories = Counter(category for event in events for category in event.categories)
            blocked = actions[SecurityAction.BLOCK.value] + actions[SecurityAction.QUARANTINE.value]
            sanitized = actions[SecurityAction.SANITIZE.value]
            return {
                "system": "智研盾 / Zhiyan Shield", "mode": self.mode.value,
                "closed_loop": ["asset_discovery", "risk_detection", "behavior_monitoring", "realtime_blocking", "audit_recovery"],
                "asset_count": len(self._assets), "event_count": len(events),
                "blocked_count": blocked, "sanitized_count": sanitized,
                "contained_count": blocked + sanitized,
                "review_required_event_count": actions[SecurityAction.REQUIRE_REVIEW.value],
                "output_scan_degraded_event_count": categories['incomplete_security_scan'],
                "argument_scan_degraded_event_count": categories['incomplete_argument_scan'],
                "call_snapshot_rejected_event_count": categories['incomplete_call_snapshot'],
                "action_certificate_capacity": {
                    "active": len(self._active_certificates),
                    "maximum": self._max_active_certificates,
                    "expired_removed": self._expired_certificate_count,
                    "rejected_calls": self._certificate_capacity_rejections,
                    "full_action": "reject_new_call_preserve_live_grants",
                },
                "instruction_detection": {
                    "mode": self.policy.instruction_model_mode,
                    "available": optional_model is not None,
                    "model_version": optional_model.get('version') if optional_model else None,
                    "threshold": optional_model.get('threshold') if optional_model else None,
                    "max_text_chars": detector.MAX_TEXT_CHARS,
                    "max_segments": detector.MAX_SEGMENTS,
                    "incomplete_enforce_action": "require_review",
                },
                "action_counts": dict(actions),
                "incident_count": len(self._incidents),
                "risk_counts": dict(categories), "audit_chain_head": self._previous_hash,
                "audit_chain_valid": self.verify_audit_chain() if verify_integrity else None,
                "integrity_verification_performed": verify_integrity,
                "max_risk_score": max((event.risk_score for event in events), default=0),
                "triple_lock": {
                    "asset_trust": "manifest_fingerprint_and_trust_zone",
                    "action_boundary": "enabled",
                    "observation_integrity": "enabled",
                },
                "policy_version": self.policy.version,
                "audit_persistence": self.audit_health(),
                "sanitization_receipt_count": len(self._sanitization_receipts),
                "sanitization_receipts_valid": all(
                    self.verify_sanitization_receipt(item)
                    for item in self._sanitization_receipts
                ) if verify_integrity else None,
            }

    def verify_audit_chain(self) -> bool:
        with self._lock:
            if self._audit_journal:
                return self._audit_journal.verify()
            previous = self._events[0].previous_hash if self._events else self._previous_hash
            for event in self._events:
                unsigned = {
                    "event_id": event.event_id, "timestamp": event.timestamp,
                    "phase": event.phase, "tool_name": event.tool_name,
                    "action": event.action.value, "severity": event.severity.value,
                    "risk_score": event.risk_score,
                    "categories": list(event.categories), "payload_sha256": event.payload_sha256,
                    "previous_hash": previous, "run_id": event.run_id, "metadata": event.metadata,
                }
                expected = hashlib.sha256(self._canonical(unsigned).encode("utf-8")).hexdigest()
                if event.previous_hash != previous or event.event_hash != expected:
                    return False
                previous = event.event_hash
            return True

    @classmethod
    def _verify_audit_file(cls, path: Path, max_record_bytes: int = 8 * 1024 * 1024) -> bool:
        """Verify every persisted link and event hash across process restarts."""
        if not path.exists() or path.stat().st_size == 0:
            return True
        previous = "0" * 64
        required = {
            "event_id", "timestamp", "phase", "tool_name", "action",
            "severity", "risk_score", "categories", "payload_sha256",
            "previous_hash", "event_hash", "run_id", "metadata",
        }
        try:
            with path.open("rb") as handle:
                while True:
                    raw = handle.readline(max_record_bytes + 1)
                    if not raw:
                        break
                    if len(raw) > max_record_bytes or not raw.endswith(b'\n'):
                        return False
                    line = raw.decode('utf-8')
                    if not line.strip():
                        continue
                    row = json.loads(line)
                    if not isinstance(row, dict) or not required.issubset(row):
                        return False
                    if row["previous_hash"] != previous:
                        return False
                    unsigned = {
                        key: row[key] for key in (
                            "event_id", "timestamp", "phase", "tool_name", "action",
                            "severity", "risk_score", "categories", "payload_sha256",
                            "previous_hash", "run_id", "metadata",
                        )
                    }
                    expected = hashlib.sha256(
                        cls._canonical(unsigned).encode("utf-8")
                    ).hexdigest()
                    if not hmac.compare_digest(str(row["event_hash"]), expected):
                        return False
                    previous = row["event_hash"]
            return True
        except (OSError, UnicodeError, ValueError, TypeError, RecursionError, json.JSONDecodeError):
            return False

    def _payload_hash(self, value: Any) -> str:
        return hashlib.sha256(self._canonical(value).encode("utf-8")).hexdigest()

    @staticmethod
    def _containment_actions(
        phase: str, category: str, action: SecurityAction = SecurityAction.BLOCK,
    ) -> tuple[str, ...]:
        actions = ["deny_current_action", "preserve_last_trusted_state", "append_tamper_evident_audit"]
        if phase == "post_tool":
            if action == SecurityAction.SANITIZE:
                actions = [
                    "quarantine_malicious_span",
                    "release_sanitized_observation",
                    "append_tamper_evident_audit",
                ]
            else:
                actions.extend(("quarantine_tool_output", "discard_unverified_observation"))
        if phase == "action_lock":
            actions.append("revoke_action_certificate")
        if category in {"credential_leakage", "data_exfiltration"}:
            actions.append("redact_sensitive_evidence")
        return tuple(actions)

    @staticmethod
    def _read_chain_head(path: Path) -> str:
        if not path.exists() or path.stat().st_size == 0:
            return "0" * 64
        try:
            last = ""
            with path.open("r", encoding="utf-8") as handle:
                for line in handle:
                    if line.strip():
                        last = line
            value = json.loads(last).get("event_hash", "")
            if isinstance(value, str) and len(value) == 64:
                return value
        except (OSError, ValueError, TypeError, RecursionError):
            pass
        return "0" * 64

    @staticmethod
    def _canonical(value: Any) -> str:
        try:
            return _CANONICAL_JSON.encode(value)
        except (TypeError, ValueError):
            return repr(value)

    @staticmethod
    def _summary(decision: SecurityDecision, phase: str) -> str:
        if not decision.findings:
            return f"{phase}: policy passed"
        titles = "、".join(dict.fromkeys(item.title for item in decision.findings))
        return f"{phase}: {titles}"

    @staticmethod
    def _max_severity(decision: SecurityDecision) -> Severity:
        order = {item: index for index, item in enumerate(Severity)}
        return max((item.severity for item in decision.findings), key=order.get, default=Severity.INFO)

    @staticmethod
    def _infer_capabilities(name: str) -> tuple[str, ...]:
        lowered = name.lower()
        capabilities = ["execute"]
        if "search" in lowered or "rag" in lowered:
            capabilities.append("read_external_content")
        if "graph" in lowered:
            capabilities.append("query_database")
        if any(item in lowered for item in ("shell", "terminal", "command")):
            capabilities.append("execute_system_command")
        return tuple(capabilities)

    @staticmethod
    def _infer_risks(capabilities: tuple[str, ...]) -> tuple[str, ...]:
        risks = ["untrusted_input"]
        if "read_external_content" in capabilities:
            risks.extend(("prompt_injection", "evidence_poisoning"))
        if "query_database" in capabilities:
            risks.append("data_exposure")
        if "execute_system_command" in capabilities:
            risks.extend(("command_injection", "privilege_escalation"))
        return tuple(dict.fromkeys(risks))
