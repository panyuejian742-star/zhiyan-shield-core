from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class ToolCallUnavailable(RuntimeError):
    """Progress of this call only. No callback state proves a remote commit."""

    phase: str
    tool_may_have_run: bool
    # The control plane may consume a one-use approval even before invocation.
    automatic_retry_safe = False
    _precheck_action = 'restore_security_checks_and_reauthorize'

    @property
    def callback_state(self) -> str:
        if not self.tool_may_have_run:
            return 'not_invoked'
        if self.phase == 'post_tool':
            return 'returned'
        if self.phase in ('invoke', 'dependency_guard'):
            return 'outcome_unknown'
        return 'unknown'

    @property
    def next_action(self) -> str:
        if self.tool_may_have_run:
            return 'check_business_receipt_before_retry'
        return self._precheck_action


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class SecurityAction(str, Enum):
    ALLOW = "allow"
    MONITOR = "monitor"
    SANITIZE = "sanitize"
    REQUIRE_REVIEW = "require_review"
    QUARANTINE = "quarantine"
    BLOCK = "block"


class SecurityMode(str, Enum):
    OFF = "off"
    MONITOR = "monitor"
    ENFORCE = "enforce"


@dataclass(frozen=True)
class AgentAsset:
    asset_id: str
    name: str
    asset_type: str
    trust_zone: str
    capabilities: tuple[str, ...]
    risk_surface: tuple[str, ...]
    description: str = ""
    provider: str = "local"
    version: str = "unknown"
    permissions: tuple[str, ...] = ()
    risk_level: str = "low"
    manifest_sha256: str = ""

    def to_dict(self) -> dict[str, Any]:
        result = asdict(self)
        result["capabilities"] = list(self.capabilities)
        result["risk_surface"] = list(self.risk_surface)
        result["permissions"] = list(self.permissions)
        return result


@dataclass(frozen=True)
class RiskFinding:
    rule_id: str
    title: str
    severity: Severity
    category: str
    description: str
    evidence: str
    recommended_action: SecurityAction

    def to_dict(self) -> dict[str, Any]:
        result = asdict(self)
        result["severity"] = self.severity.value
        result["recommended_action"] = self.recommended_action.value
        return result


@dataclass(frozen=True)
class SecurityDecision:
    action: SecurityAction
    findings: tuple[RiskFinding, ...] = ()
    reason: str = "policy_passed"
    risk_score: int = 0

    @property
    def blocked(self) -> bool:
        # A review request holds the operation/output until a separate
        # authorization resolves it; it must never behave like ALLOW.
        return self.action in {SecurityAction.BLOCK, SecurityAction.QUARANTINE, SecurityAction.REQUIRE_REVIEW}

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action.value,
            "reason": self.reason,
            "risk_score": self.risk_score,
            "findings": [item.to_dict() for item in self.findings],
        }


@dataclass(frozen=True)
class ActionBoundaryCertificate:
    """Short-lived authorization binding an intent to one exact tool call."""

    certificate_id: str
    issued_at: float
    expires_at: float
    run_id: str | None
    task_id: str | None
    intent_sha256: str
    tool_name: str
    arguments_sha256: str
    policy_version: str
    risk_score: int
    signature: str
    authorization_context_sha256: str = ""

    def to_dict(self) -> dict[str, Any]:
        # All fields are immutable JSON scalars; no recursive traversal needed.
        return {"certificate_id": self.certificate_id, "issued_at": self.issued_at,
                "expires_at": self.expires_at, "run_id": self.run_id, "task_id": self.task_id,
                "intent_sha256": self.intent_sha256, "tool_name": self.tool_name,
                "arguments_sha256": self.arguments_sha256, "policy_version": self.policy_version,
                "risk_score": self.risk_score, "signature": self.signature,
                "authorization_context_sha256": self.authorization_context_sha256}


@dataclass(frozen=True)
class SanitizedObservationReceipt:
    """Signed proof binding an original output to the exact released Observation."""

    receipt_id: str
    timestamp: str
    tool_name: str
    original_sha256: str
    released_sha256: str
    transformed_paths: tuple[str, ...]
    original_bytes: int
    released_bytes: int
    policy_version: str
    signature: str

    def to_dict(self) -> dict[str, Any]:
        result = asdict(self)
        result["transformed_paths"] = list(self.transformed_paths)
        return result


@dataclass(frozen=True)
class _MetadataSnapshot:
    value: Any


def _snapshot_metadata(value: Any) -> Any:
    """Preserve asdict isolation without traversing immutable JSON leaves.

    Exact types matter: scalar/container subclasses can define deepcopy or
    constructor behavior. Dataclasses, namedtuples and custom objects retain
    the standard implementation, rather than being silently JSON-normalized.
    No mutable object is cached or shared with a caller.
    """
    kind = type(value)
    if kind is str or kind is int or kind is float or kind is bool or kind is type(None):
        return value
    if kind is dict:
        return {_snapshot_metadata(key): _snapshot_metadata(item)
                for key, item in value.items()}
    if kind is list:
        return [_snapshot_metadata(item) for item in value]
    if kind is tuple:
        return tuple(_snapshot_metadata(item) for item in value)
    return asdict(_MetadataSnapshot(value))["value"]


@dataclass(frozen=True)
class SecurityEvent:
    event_id: str
    timestamp: str
    phase: str
    tool_name: str
    action: SecurityAction
    severity: Severity
    risk_score: int
    categories: tuple[str, ...]
    summary: str
    payload_sha256: str
    previous_hash: str
    event_hash: str
    run_id: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        # Retain recursive isolation and nested-dataclass semantics. Mutable
        # metadata is copied on every read; only exact immutable scalars share.
        return {"event_id": self.event_id, "timestamp": self.timestamp, "phase": self.phase,
                "tool_name": self.tool_name, "action": self.action.value,
                "severity": self.severity.value, "risk_score": self.risk_score,
                "categories": list(self.categories), "summary": self.summary,
                "payload_sha256": self.payload_sha256, "previous_hash": self.previous_hash,
                "event_hash": self.event_hash, "run_id": self.run_id,
                "metadata": _snapshot_metadata(self.metadata)}


@dataclass(frozen=True)
class SecurityIncident:
    incident_id: str
    event_id: str
    detected_at: str
    status: str
    tool_name: str
    category: str
    risk_score: int
    containment_actions: tuple[str, ...]
    run_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        result = asdict(self)
        result["containment_actions"] = list(self.containment_actions)
        return result
