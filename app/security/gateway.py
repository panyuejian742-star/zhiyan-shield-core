from __future__ import annotations

from dataclasses import dataclass
import time
from typing import TYPE_CHECKING, Any, Awaitable, Callable

from app.security.guard import AgentSecurityGuard
from app.security.models import RiskFinding, SecurityAction, SecurityDecision, Severity
from app.security.payloads import PayloadSnapshotError, snapshot_payload
from app.security.async_boundary import AsyncSecurityBoundary, SecurityBoundaryUnavailable
from app.security.audit_journal import AuditUnavailable
from app.security.runtime_evidence import evidence_scope

if TYPE_CHECKING:
    from app.security.operations import SecurityControlPlane


class ControlPlaneViolation(RuntimeError):
    """Raised before a side effect when identity authorization is not an allow."""

    def __init__(self, decision: dict[str, Any]) -> None:
        super().__init__(str(decision.get("reason", "control_plane_denied")))
        self.decision = decision


@dataclass(frozen=True)
class ExternalToolSpec:
    """Normalized security manifest for an MCP server, Skill, API, or tool."""

    name: str
    description: str
    source_type: str = "mcp"
    provider: str = "unknown"
    version: str = "unknown"
    trust_zone: str = "external_untrusted"
    capabilities: tuple[str, ...] = ("execute", "read_external_content")
    permissions: tuple[str, ...] = ()
    risk_surface: tuple[str, ...] = (
        "untrusted_input", "prompt_injection", "tool_poisoning",
    )


class _ManifestAsset:
    def __init__(self, spec: ExternalToolSpec) -> None:
        self.name = spec.name
        self.description = spec.description
        self.asset_type = spec.source_type
        self.provider = spec.provider
        self.version = spec.version
        self.trust_zone = spec.trust_zone
        self.capabilities = spec.capabilities
        self.permissions = spec.permissions
        self.risk_surface = spec.risk_surface


class SecureAgentGateway:
    """Framework-neutral security boundary for MCP, Skills, APIs, and tools."""

    def __init__(
        self,
        guard: AgentSecurityGuard,
        control_plane: "SecurityControlPlane | None" = None,
        *,
        async_boundary: AsyncSecurityBoundary | None = None,
    ) -> None:
        self.guard = guard
        self.control_plane = control_plane
        self._specs: dict[str, ExternalToolSpec] = {}
        self._async_boundary = async_boundary or AsyncSecurityBoundary()

    def register(self, spec: ExternalToolSpec) -> dict[str, Any]:
        if spec.name in self._specs:
            raise ValueError(f"Security asset already registered: {spec.name}")
        if spec.source_type not in {"mcp", "skill", "api", "tool"}:
            raise ValueError(f"Unsupported external asset type: {spec.source_type}")
        self._specs[spec.name] = spec
        return self.guard.register_tool(_ManifestAsset(spec)).to_dict()

    def execute(
        self,
        name: str,
        arguments: dict[str, Any],
        invoke: Callable[[dict[str, Any]], Any],
        context: dict[str, Any] | None = None,
    ) -> Any:
        try:
            arguments, context = self._snapshot_call(name, arguments, context)
        except (AuditUnavailable, SecurityBoundaryUnavailable) as exc:
            exc.phase, exc.tool_may_have_run = 'call_snapshot', False
            raise
        with evidence_scope(correlation_id=context.get('run_id') or context.get('task_id'),
                            tool=name, prompt=context.get('prompt') if type(context.get('prompt')) is str else None):
            return self._execute_scoped(name, arguments, invoke, context)

    def _execute_scoped(self, name, arguments, invoke, context):
        phase = 'pre_tool'
        try:
            self._prepare_action(name, arguments, context)
            phase = 'invoke'
            result = invoke(arguments)
            phase = 'post_tool'
            return self._release_result(name, result, context)
        except (AuditUnavailable, SecurityBoundaryUnavailable) as exc:
            # A nested gateway may have stopped before its own callback even
            # though the outer caller has already performed a business write.
            exc.phase, exc.tool_may_have_run = phase, phase != 'pre_tool'
            raise

    async def execute_async(
        self,
        name: str,
        arguments: dict[str, Any],
        invoke: Callable[[dict[str, Any]], Awaitable[Any]],
        context: dict[str, Any] | None = None,
    ) -> Any:
        # Snapshot before any await, so caller mutation cannot alter the grant.
        try:
            arguments, context = self._copy_call(name, arguments, context)
        except PayloadSnapshotError as exc:
            await self.run_security_check(self._reject_call_snapshot, name, exc, phase='call_snapshot')
            raise
        with evidence_scope(correlation_id=context.get('run_id') or context.get('task_id'),
                            tool=name, prompt=context.get('prompt') if type(context.get('prompt')) is str else None):
            return await self._execute_async_scoped(name, arguments, invoke, context)

    async def _execute_async_scoped(self, name, arguments, invoke, context):
        certificate = await self.run_security_check(self._prepare_action, name, arguments, context, phase='pre_tool')
        if certificate is not None and time.time() > certificate.expires_at:
            raise SecurityBoundaryUnavailable('authorization_expired_before_invoke', 'pre_tool')
        try:
            result = await invoke(arguments)
        except (AuditUnavailable, SecurityBoundaryUnavailable) as exc:
            exc.phase, exc.tool_may_have_run = 'invoke', True
            raise
        try:
            # The worker owns a separate built-in protocol value. The producer
            # cannot mutate a shared result after it has passed the Integrity Lock.
            result = snapshot_payload(result)
        except PayloadSnapshotError as exc:
            raise SecurityBoundaryUnavailable('result_snapshot_invalid', 'post_tool', tool_may_have_run=True) from exc
        return await self.run_security_check(self._release_result, name, result, context,
                                             phase='post_tool', tool_may_have_run=True)

    async def run_security_check(self, operation, *args, phase: str, tool_may_have_run: bool = False):
        try:
            return await self._async_boundary.run(operation, *args, phase=phase, tool_may_have_run=tool_may_have_run)
        except (AuditUnavailable, SecurityBoundaryUnavailable) as exc:
            exc.phase = phase
            exc.tool_may_have_run = tool_may_have_run
            raise

    def async_execution_status(self) -> dict:
        return self._async_boundary.status()

    def _prepare_action(self, name, arguments, context):
        self._authorize_control_plane(name, arguments, context)
        certificate = self.guard.authorize_action(name, arguments, context)
        self.guard.verify_action_certificate(certificate, name, arguments, context)
        self.guard.require_audit_ready()
        return certificate

    def _release_result(self, name, result, context):
        # Sealing and verification must stay on the same worker: the existing
        # observation seal is scoped by thread identity and tool name.
        request_context = context or {}
        self.guard.inspect_multiturn_post_tool(
            str(request_context.get("run_id") or request_context.get("task_id") or "") or None,
            name,
            result,
        )
        result = self.guard.sanitize_post_tool(name, result)
        self.guard.verify_observation_integrity(name, result)
        self.guard.require_audit_ready()
        return result

    def inventory(self) -> list[dict[str, Any]]:
        names = set(self._specs)
        return [asset for asset in self.guard.list_assets() if asset["name"] in names]

    def _require_registered(self, name: str) -> ExternalToolSpec:
        try:
            return self._specs[name]
        except KeyError as exc:
            raise KeyError(f"Unregistered external security asset: {name}") from exc

    def _snapshot_call(
        self, name: str, arguments: dict[str, Any], context: dict[str, Any] | None,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        try:
            return self._copy_call(name, arguments, context)
        except PayloadSnapshotError as exc:
            self._reject_call_snapshot(name, exc)

    def _copy_call(self, name, arguments, context):
        self._require_registered(name)
        if type(arguments) is not dict or (context is not None and type(context) is not dict):
            raise PayloadSnapshotError('call_requires_mapping')
        return snapshot_payload(arguments), snapshot_payload(context or {})

    def _reject_call_snapshot(self, name, exc):
        finding = RiskFinding(
            rule_id='SEC-CALL-SNAPSHOT-001', title='调用参数无法形成完整独立快照',
            severity=Severity.HIGH, category='incomplete_call_snapshot',
            description='循环结构、深度、节点或文本预算超限；未调用工具，需调整输入后重试',
            evidence=f'reason={exc}', recommended_action=SecurityAction.REQUIRE_REVIEW,
        )
        decision = SecurityDecision(SecurityAction.REQUIRE_REVIEW, (finding,), finding.rule_id, 80)
        self.guard.enforce_decision(
            'call_snapshot', name,
            {'reason': str(exc), 'evidence_scope': 'bounded_diagnostic_not_original_payload'}, decision,
        )
        raise PayloadSnapshotError(str(exc)) from exc

    def _authorize_control_plane(
        self,
        name: str,
        arguments: dict[str, Any],
        context: dict[str, Any] | None,
    ) -> dict[str, Any] | None:
        spec = self._require_registered(name)
        if self.control_plane is None:
            return None
        request_context = context or {}
        policy_decision = self.guard.policy.inspect("pre_tool", name, arguments)
        decision = self.control_plane.authorize(
            agent_id=str(request_context.get("agent_id", "")),
            tool_name=name,
            trust_zone=spec.trust_zone,
            requested_permissions=list(spec.permissions),
            intent=str(request_context.get("intent", f"invoke:{name}")),
            arguments=arguments,
            risk_score=policy_decision.risk_score,
            approval_id=(
                str(request_context["approval_id"])
                if request_context.get("approval_id") else None
            ),
        )
        decision["policy_decision"] = policy_decision.to_dict()
        if decision["action"] != "allow":
            raise ControlPlaneViolation(decision)
        return decision
