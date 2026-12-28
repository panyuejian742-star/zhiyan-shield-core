"""Verify pre-execution decisions with synthetic notes, no external adapters."""
import pytest

from app.security import AgentSecurityGuard, SecurityAction, SecurityViolation
from app.security.operations import SecurityControlPlane


@pytest.mark.parametrize("change", ["arguments", "tool", "run", "task", "intent", "replay"])
def test_grant_bound_to_one_specific_call(tmp_path, change):
    guard = AgentSecurityGuard(audit_path=tmp_path / "audit.jsonl")
    tool, args = "workspace_notes", {"id": "n1"}
    context = {"run_id": "r1", "task_id": "t1", "intent": "Read a local note"}
    grant = guard.authorize_action(tool, args, context)
    assert grant is not None
    if change == "replay":
        decision = guard.verify_action_certificate(grant, tool, args, context)
        assert decision.action == SecurityAction.ALLOW
    elif change == "tool":
        tool = "workspace_list"
    elif change == "arguments":
        args = {"id": "n2"}
    else:
        field = {"run": "run_id", "task": "task_id", "intent": "intent"}[change]
        context = {**context, field: "changed"}
    with pytest.raises(SecurityViolation):
        guard.verify_action_certificate(grant, tool, args, context)


def test_explicit_identity_approval_and_reopen(tmp_path):
    path = tmp_path / "control.sqlite"
    control = SecurityControlPlane(path)
    request = dict(agent_id="notes", tool_name="workspace_notes", trust_zone="local",
                   requested_permissions=["file:write"], intent="Store note",
                   arguments={"id": "draft-1"}, risk_score=5)
    assert control.list_identities() == []
    assert control.authorize(**request)["action"] == "block"
    control.ensure_identity(agent_id="notes", principal_id="demo", display_name="Notes",
                            permissions=("file:write",), allowed_tools=("workspace_notes",))
    proposal = control.authorize(**request)
    assert proposal["action"] == "require_review"
    approval = proposal["approval_id"]
    control.decide_approval(approval, approved=True, decided_by="local-reviewer")
    after_restart = SecurityControlPlane(path)
    changed = {**request, "arguments": {"id": "draft-2"}}
    assert after_restart.authorize(**changed, approval_id=approval)["action"] != "allow"
    assert after_restart.authorize(**request, approval_id=approval)["action"] == "allow"
    assert after_restart.authorize(**request, approval_id=approval)["action"] != "allow"
