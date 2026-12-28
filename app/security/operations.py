from __future__ import annotations

from collections import defaultdict, deque
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sqlite3
import threading
import time
import uuid
from typing import Any


DEFAULT_POLICY = {
    "max_actions_per_minute": 60,
    "approval_permissions": ["process:execute", "network:write", "file:write"],
    "deny_trust_zones": ["blocked"],
    "kill_switch": False,
}


class SecurityControlPlane:
    """Persistent identity, authorization, approval, quarantine, and response plane."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._rate_windows: dict[str, deque[float]] = defaultdict(deque)
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=5)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA foreign_keys=ON")
        return db

    @contextmanager
    def _connection(self):
        db = self._connect()
        try:
            yield db
            db.commit()
        finally:
            db.close()

    def _initialize(self) -> None:
        with self._connection() as db:
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS identities (
                    agent_id TEXT PRIMARY KEY,
                    principal_id TEXT NOT NULL,
                    display_name TEXT NOT NULL,
                    permissions_json TEXT NOT NULL,
                    allowed_tools_json TEXT NOT NULL,
                    max_risk_score INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS policy_versions (
                    version INTEGER PRIMARY KEY AUTOINCREMENT,
                    policy_json TEXT NOT NULL,
                    policy_sha256 TEXT NOT NULL,
                    activated_at TEXT NOT NULL,
                    active INTEGER NOT NULL DEFAULT 1
                );
                CREATE TABLE IF NOT EXISTS approvals (
                    approval_id TEXT PRIMARY KEY,
                    agent_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    intent_sha256 TEXT NOT NULL,
                    arguments_sha256 TEXT NOT NULL,
                    requested_permissions_json TEXT NOT NULL,
                    status TEXT NOT NULL,
                    requested_at TEXT NOT NULL,
                    decided_at TEXT,
                    decided_by TEXT,
                    expires_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS authorization_decisions (
                    decision_id TEXT PRIMARY KEY,
                    agent_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    action TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    approval_id TEXT,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS quarantines (
                    quarantine_id TEXT PRIMARY KEY,
                    event_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    category TEXT NOT NULL,
                    payload_sha256 TEXT NOT NULL,
                    payload_bytes INTEGER NOT NULL,
                    preview TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    released_at TEXT,
                    released_by TEXT
                );
                CREATE TABLE IF NOT EXISTS incident_cases (
                    incident_id TEXT PRIMARY KEY,
                    event_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    category TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    containment_json TEXT NOT NULL,
                    opened_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    resolution_note TEXT
                );
                """
            )
            if not db.execute("SELECT 1 FROM policy_versions WHERE active=1").fetchone():
                self._insert_policy(db, DEFAULT_POLICY)

    @staticmethod
    def _now() -> str:
        return datetime.now(timezone.utc).isoformat()

    @staticmethod
    def _canonical(value: Any) -> str:
        return json.dumps(value, ensure_ascii=False, sort_keys=True, default=str, separators=(",", ":"))

    @classmethod
    def _hash(cls, value: Any) -> str:
        return hashlib.sha256(cls._canonical(value).encode("utf-8")).hexdigest()

    def _insert_policy(self, db: sqlite3.Connection, policy: dict[str, Any]) -> dict[str, Any]:
        normalized = {
            "max_actions_per_minute": max(1, min(int(policy["max_actions_per_minute"]), 10000)),
            "approval_permissions": sorted(set(map(str, policy["approval_permissions"]))),
            "deny_trust_zones": sorted(set(map(str, policy["deny_trust_zones"]))),
            "kill_switch": bool(policy["kill_switch"]),
        }
        db.execute("UPDATE policy_versions SET active=0")
        cursor = db.execute(
            "INSERT INTO policy_versions(policy_json,policy_sha256,activated_at,active) VALUES(?,?,?,1)",
            (self._canonical(normalized), self._hash(normalized), self._now()),
        )
        return {"version": cursor.lastrowid, **normalized, "policy_sha256": self._hash(normalized)}

    def active_policy(self) -> dict[str, Any]:
        with self._connection() as db:
            row = db.execute(
                "SELECT version,policy_json,policy_sha256,activated_at FROM policy_versions WHERE active=1 ORDER BY version DESC LIMIT 1"
            ).fetchone()
        policy = json.loads(row["policy_json"])
        return {
            "version": row["version"], **policy,
            "policy_sha256": row["policy_sha256"], "activated_at": row["activated_at"],
        }

    def update_policy(self, patch: dict[str, Any]) -> dict[str, Any]:
        current = self.active_policy()
        merged = {
            key: patch.get(key, current[key])
            for key in DEFAULT_POLICY
        }
        with self._lock, self._connection() as db:
            return self._insert_policy(db, merged)

    def ensure_identity(
        self,
        *,
        agent_id: str,
        principal_id: str,
        display_name: str,
        permissions: tuple[str, ...],
        allowed_tools: tuple[str, ...],
        max_risk_score: int = 70,
    ) -> dict[str, Any]:
        now = self._now()
        with self._lock, self._connection() as db:
            db.execute(
                """
                INSERT INTO identities VALUES(?,?,?,?,?,?,?,?,?)
                ON CONFLICT(agent_id) DO UPDATE SET
                  principal_id=excluded.principal_id,
                  display_name=excluded.display_name,
                  permissions_json=excluded.permissions_json,
                  allowed_tools_json=excluded.allowed_tools_json,
                  max_risk_score=excluded.max_risk_score,
                  updated_at=excluded.updated_at
                """,
                (
                    agent_id, principal_id, display_name,
                    self._canonical(sorted(set(permissions))),
                    self._canonical(sorted(set(allowed_tools))),
                    max(0, min(int(max_risk_score), 100)),
                    "active", now, now,
                ),
            )
        return self.get_identity(agent_id)

    def get_identity(self, agent_id: str) -> dict[str, Any]:
        with self._connection() as db:
            row = db.execute("SELECT * FROM identities WHERE agent_id=?", (agent_id,)).fetchone()
        if row is None:
            raise KeyError(agent_id)
        result = dict(row)
        result["permissions"] = json.loads(result.pop("permissions_json"))
        result["allowed_tools"] = json.loads(result.pop("allowed_tools_json"))
        return result

    def list_identities(self) -> list[dict[str, Any]]:
        with self._connection() as db:
            ids = [row["agent_id"] for row in db.execute("SELECT agent_id FROM identities ORDER BY agent_id")]
        return [self.get_identity(item) for item in ids]

    def set_identity_status(self, agent_id: str, status: str) -> dict[str, Any]:
        if status not in {"active", "disabled", "revoked"}:
            raise ValueError("invalid identity status")
        with self._lock, self._connection() as db:
            changed = db.execute(
                "UPDATE identities SET status=?,updated_at=? WHERE agent_id=?",
                (status, self._now(), agent_id),
            ).rowcount
        if not changed:
            raise KeyError(agent_id)
        return self.get_identity(agent_id)

    def authorize(
        self,
        *,
        agent_id: str,
        tool_name: str,
        trust_zone: str,
        requested_permissions: list[str],
        intent: str,
        arguments: dict[str, Any],
        risk_score: int,
        approval_id: str | None = None,
    ) -> dict[str, Any]:
        decision_id = uuid.uuid4().hex
        policy = self.active_policy()
        action, reason, next_approval = "allow", "least_privilege_passed", None
        try:
            identity = self.get_identity(agent_id)
        except KeyError:
            identity = None
            action, reason = "block", "unknown_agent_identity"

        if policy["kill_switch"]:
            action, reason = "block", "global_kill_switch_enabled"
        elif identity is not None and identity["status"] != "active":
            action, reason = "block", f"agent_identity_{identity['status']}"
        elif identity is not None:
            allowed_tools = set(identity["allowed_tools"])
            granted = set(identity["permissions"])
            requested = set(requested_permissions)
            if "*" not in allowed_tools and tool_name not in allowed_tools:
                action, reason = "block", "tool_not_granted"
            elif not requested.issubset(granted):
                action, reason = "block", "permission_not_granted"
            elif trust_zone in policy["deny_trust_zones"]:
                action, reason = "block", "trust_zone_denied"
            elif risk_score > identity["max_risk_score"]:
                action, reason = "block", "identity_risk_budget_exceeded"
            elif not self._consume_rate(agent_id, policy["max_actions_per_minute"]):
                action, reason = "block", "agent_rate_limit_exceeded"
            elif requested.intersection(policy["approval_permissions"]):
                if approval_id and self._consume_approval(
                    approval_id, agent_id, tool_name, intent, arguments
                ):
                    reason = "human_approval_verified"
                else:
                    action, reason = "require_review", "high_impact_permission_requires_approval"
                    next_approval = self._create_approval(
                        agent_id, tool_name, intent, arguments, sorted(requested)
                    )

        with self._lock, self._connection() as db:
            db.execute(
                "INSERT INTO authorization_decisions VALUES(?,?,?,?,?,?,?,?)",
                (
                    decision_id, agent_id, tool_name, action, reason, int(risk_score),
                    next_approval, self._now(),
                ),
            )
        return {
            "decision_id": decision_id, "action": action, "reason": reason,
            "risk_score": int(risk_score), "approval_id": next_approval,
            "policy_version": policy["version"], "policy_sha256": policy["policy_sha256"],
        }

    def _consume_rate(self, agent_id: str, limit: int) -> bool:
        now = time.monotonic()
        window = self._rate_windows[agent_id]
        while window and window[0] < now - 60:
            window.popleft()
        if len(window) >= limit:
            return False
        window.append(now)
        return True

    def _create_approval(
        self, agent_id: str, tool_name: str, intent: str,
        arguments: dict[str, Any], permissions: list[str],
    ) -> str:
        approval_id = f"APR-{uuid.uuid4().hex[:16].upper()}"
        with self._lock, self._connection() as db:
            db.execute(
                "INSERT INTO approvals VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (
                    approval_id, agent_id, tool_name, self._hash(intent), self._hash(arguments),
                    self._canonical(permissions), "pending", self._now(), None, None,
                    time.time() + 300,
                ),
            )
        return approval_id

    def decide_approval(self, approval_id: str, approved: bool, decided_by: str) -> dict[str, Any]:
        with self._lock, self._connection() as db:
            row = db.execute("SELECT * FROM approvals WHERE approval_id=?", (approval_id,)).fetchone()
            if row is None:
                raise KeyError(approval_id)
            if row["status"] != "pending" or row["expires_at"] < time.time():
                raise ValueError("approval is no longer pending")
            status = "approved" if approved else "rejected"
            db.execute(
                "UPDATE approvals SET status=?,decided_at=?,decided_by=? WHERE approval_id=?",
                (status, self._now(), decided_by, approval_id),
            )
        return self.get_approval(approval_id)

    def _consume_approval(
        self, approval_id: str, agent_id: str, tool_name: str,
        intent: str, arguments: dict[str, Any],
    ) -> bool:
        with self._lock, self._connection() as db:
            row = db.execute("SELECT * FROM approvals WHERE approval_id=?", (approval_id,)).fetchone()
            valid = bool(
                row and row["status"] == "approved" and row["expires_at"] >= time.time()
                and row["agent_id"] == agent_id and row["tool_name"] == tool_name
                and row["intent_sha256"] == self._hash(intent)
                and row["arguments_sha256"] == self._hash(arguments)
            )
            if valid:
                db.execute("UPDATE approvals SET status='consumed' WHERE approval_id=?", (approval_id,))
            return valid

    def get_approval(self, approval_id: str) -> dict[str, Any]:
        with self._connection() as db:
            row = db.execute("SELECT * FROM approvals WHERE approval_id=?", (approval_id,)).fetchone()
        if row is None:
            raise KeyError(approval_id)
        result = dict(row)
        result["requested_permissions"] = json.loads(result.pop("requested_permissions_json"))
        return result

    def list_approvals(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._connection() as db:
            ids = [
                row["approval_id"] for row in db.execute(
                    "SELECT approval_id FROM approvals ORDER BY requested_at DESC LIMIT ?", (limit,)
                )
            ]
        return [self.get_approval(item) for item in ids]

    def record_containment(
        self,
        *,
        incident: dict[str, Any],
        payload: Any,
        phase: str,
    ) -> None:
        now = self._now()
        canonical = self._canonical(payload)
        with self._lock, self._connection() as db:
            db.execute(
                "INSERT OR REPLACE INTO incident_cases VALUES(?,?,?,?,?,?,?,?,?,?)",
                (
                    incident["incident_id"], incident["event_id"], incident["tool_name"],
                    incident["category"], incident["risk_score"], incident["status"],
                    self._canonical(incident["containment_actions"]),
                    incident["detected_at"], now, None,
                ),
            )
            if phase == "post_tool":
                preview = canonical[:160]
                preview = preview.replace("\n", " ")
                db.execute(
                    "INSERT INTO quarantines VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        f"QTN-{uuid.uuid4().hex[:16].upper()}", incident["event_id"],
                        incident["tool_name"], incident["category"], self._hash(payload),
                        len(canonical.encode("utf-8")), preview, "sealed", now, None, None,
                    ),
                )

    def list_incidents(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._connection() as db:
            rows = db.execute(
                "SELECT * FROM incident_cases ORDER BY opened_at DESC LIMIT ?", (limit,)
            ).fetchall()
        results = []
        for row in rows:
            item = dict(row)
            item["containment_actions"] = json.loads(item.pop("containment_json"))
            results.append(item)
        return results

    def transition_incident(
        self, incident_id: str, status: str, note: str = "",
    ) -> dict[str, Any]:
        allowed = {
            "contained": {"investigating", "resolved"},
            "investigating": {"contained", "resolved"},
            "resolved": set(),
        }
        with self._lock, self._connection() as db:
            row = db.execute("SELECT status FROM incident_cases WHERE incident_id=?", (incident_id,)).fetchone()
            if row is None:
                raise KeyError(incident_id)
            if status not in allowed.get(row["status"], set()):
                raise ValueError(f"invalid incident transition: {row['status']} -> {status}")
            db.execute(
                "UPDATE incident_cases SET status=?,updated_at=?,resolution_note=? WHERE incident_id=?",
                (status, self._now(), note[:500], incident_id),
            )
        return next(item for item in self.list_incidents(500) if item["incident_id"] == incident_id)

    def list_quarantines(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._connection() as db:
            rows = db.execute(
                "SELECT * FROM quarantines ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(row) for row in rows]

    def dashboard(self) -> dict[str, Any]:
        with self._connection() as db:
            identity_counts = dict(db.execute(
                "SELECT status,COUNT(*) FROM identities GROUP BY status"
            ).fetchall())
            approval_counts = dict(db.execute(
                "SELECT status,COUNT(*) FROM approvals GROUP BY status"
            ).fetchall())
            incident_counts = dict(db.execute(
                "SELECT status,COUNT(*) FROM incident_cases GROUP BY status"
            ).fetchall())
            quarantine_count = db.execute(
                "SELECT COUNT(*) FROM quarantines WHERE status='sealed'"
            ).fetchone()[0]
        return {
            "identity_counts": identity_counts,
            "approval_counts": approval_counts,
            "incident_counts": incident_counts,
            "sealed_quarantines": quarantine_count,
            "active_policy": self.active_policy(),
        }
