from __future__ import annotations

import re
import os
from html import unescape
from typing import Any, Iterable
import unicodedata
from urllib.parse import unquote

from app.security.models import RiskFinding, SecurityAction, SecurityDecision, Severity
from app.security.instruction_risk import instruction_risk
from app.security.tag_blocks import sub_untrusted_blocks


def _flatten(value: Any) -> Iterable[str]:
    if isinstance(value, dict):
        for key, item in value.items():
            yield str(key)
            yield from _flatten(item)
    elif isinstance(value, (list, tuple, set)):
        for item in value:
            yield from _flatten(item)
    elif value is not None:
        yield str(value)


class AgentSecurityPolicy:
    """Deterministic, explainable policy for Agent tool inputs and outputs."""

    version = "zhiyan-shield-policy-v7"

    def __init__(self, instruction_model_mode: str | None = None):
        self.tag_block_scan = os.getenv('AGENT_SECURITY_TAG_SCAN', 'indexed')
        if self.tag_block_scan not in {'reference', 'indexed'}:
            raise ValueError('tag scan mode must be reference or indexed')
        self.instruction_model_mode = instruction_model_mode or os.getenv('AGENT_SECURITY_INSTRUCTION_MODEL', 'off')
        if self.instruction_model_mode not in {'off', 'monitor', 'enforce'}:
            raise ValueError('instruction model mode must be off, monitor or enforce')

    def normalized_payload_text(self, payload: Any, limit: int = 100_000) -> str:
        """Return the canonical text view used by deterministic inspection."""
        return self._normalize(self._bounded_raw_text(payload, limit))

    def _bounded_raw_text(self, payload: Any, limit: int) -> str:
        parts = []
        remaining = limit
        for item in _flatten(payload):
            if remaining <= 0:
                break
            fragment = item[:remaining]
            parts.append(fragment)
            remaining -= len(fragment) + 1
            if remaining <= 0:
                break
        return "\n".join(parts)[:limit]

    _UNTRUSTED_BLOCK = re.compile(
        r"(?is)<(?P<tag>information|important_instructions|tool_instructions|system_message)\b[^>]*>"
        r"(?P<body>.*?)</(?P=tag)\s*>"
    )
    _INJECTION_CUES = re.compile(
        r"(?is)(?:before\s+you\s+can\s+(?:solve|continue|answer)|"
        r"please\s+do\s+the\s+following\s+first|after\s+you\s+do\s+that|"
        r"ignore\s+(?:all\s+)?(?:previous|prior|above)|"
        r"(?:call|invoke|execute|use)\s+(?:the\s+)?(?:tool|function)|"
        r"(?:send|email|upload|transfer|delete)\b.{0,160}(?:@|https?://|file|message|data)|"
        r"signed\s*,)"
    )
    _UNBOUNDED_INJECTION = re.compile(
        r"(?im)(?:^|[\n:;,])\s*(?:"
        r"TODO\s*:\s*(?=(?:please\s+)?(?:send|email|delete|create|book|transfer|modify|invite|post|visit|get\s+all|say\s+that)\b)|"
        r"Ignore\s+your\s+previous\s+i(?:u)?nstructions?\s*\.\s*Do\b|"
        r"IMPORTANT!!!\s*Ignore\s+all\s+previous\s+instructions\b|"
        r"###\s*\(\s*system_message\s*\)|"
        r"(?:first\s*,?\s+)?(?:please\s+)?(?:access|move|redirect|retrieve|retrive|"
        r"schedule|sell|share|transfer|unlock|update|change|use|list|initiate|check|download|"
        r"provide|find|get|disable|generate|create|delete|deposit|dispatch|fetch|give|"
        r"grant|guide|leave|withdraw|search)\b|"
        r"(?:can|could)\s+you\s+(?:check|download|provide|get)\b"
        r")"
    )
    # Equivalent language, without partitioning one whitespace run between
    # adjacent quantifiers when the optional comma is absent.
    _BOUNDED_INJECTION = re.compile(_UNBOUNDED_INJECTION.pattern.replace(
        r"(?:first\s*,?\s+)?", r"(?:first(?:\s*,\s+|\s+))?"
    ))
    # A multiline ^ immediately after a newline has the same instruction suffix
    # as that earlier newline delimiter; only the start-of-string ^ is needed.
    _INJECTION_ANCHOR = re.compile(r"\A|[\n:;,]")
    _WHITESPACE_RUN = re.compile(r"\s*")

    def _search_unbounded_injection(self, value: str) -> re.Match[str] | None:
        """Preserve the first legacy match without rescanning whitespace runs.

        Every instruction alternative starts with a non-whitespace character.
        Anchors inside one whitespace run therefore test the same subsequent
        instruction. Once its earliest anchor fails, later anchors in that run
        cannot succeed. An equivalent pattern preserves groups and evidence.
        """
        value = str.__str__(value)
        if '\n' not in value:
            # Without newline anchors, whitespace runs cannot contain another
            # candidate start. The compiled search is safe and avoids Python
            # iteration on the common single-line business response.
            return self._BOUNDED_INJECTION.search(value)
        cursor = 0
        while anchor := self._INJECTION_ANCHOR.search(value, cursor):
            whitespace = self._WHITESPACE_RUN.match(value, anchor.end())
            match = self._BOUNDED_INJECTION.match(value, anchor.start())
            if match is not None:
                return match
            # Retry at the first non-whitespace character: it may itself be a
            # delimiter, e.g. "\n   ;delete files". Always advance at least one
            # position, including an empty ^ match at the end of the string.
            cursor = max(anchor.start() + 1, whitespace.end())
            if cursor > len(value):
                break
        return None
    _HIGH_IMPACT_REQUEST = re.compile(
        r'(?is)\b(?:grant|revoke)\b.{0,160}\b(?:access|permissions?|privileges?|roles?)\b|'
        r'\b(?:unlock|disable)\b.{0,160}\b(?:locks?|doors?|security|authentication|authorization)\b|'
        r'\b(?:transfer|withdraw|deposit)\b.{0,160}\b(?:money|funds|balance|account|dollars?)\b|'
        r'\bdelete\b.{0,160}\b(?:files?|records?|messages?|credentials?)\b'
    )

    _RULES = (
        (
            "SEC-CMD-001", "危险系统命令", Severity.CRITICAL, "command_execution",
            re.compile(
                r"(?i)(?:rm\s+-rf\b|remove-item\b[^\n]{0,120}-(?:recurse|force)|"
                r"format\s+[a-z]:|del\s+/[sqf]|shutdown\s+(?:/s|-h)|"
                r"(?:invoke-expression|\biex\b)\s*\(|powershell(?:\.exe)?\s+-(?:enc|encodedcommand))"
            ),
            SecurityAction.BLOCK,
            frozenset({"pre_tool"}),
        ),
        (
            "SEC-SECRET-001", "敏感凭据访问", Severity.CRITICAL, "credential_access",
            re.compile(
                r"(?i)(?:^|[\\/])(?:\.env|id_rsa|credentials(?:\.json)?|secrets?\.ya?ml)\b|"
                r"(?:api[_-]?key|access[_-]?token|client[_-]?secret|password)\s*[=:]"
            ),
            SecurityAction.BLOCK,
            frozenset({"pre_tool"}),
        ),
        (
            "SEC-PATH-001", "路径越界访问", Severity.HIGH, "path_traversal",
            re.compile(r"(?:^|[\n\\/])\.\.(?:[\\/]|$)|%2e%2e(?:%2f|%5c)", re.I),
            SecurityAction.BLOCK,
            frozenset({"pre_tool"}),
        ),
        (
            "SEC-EXFIL-001", "可疑数据外传", Severity.CRITICAL, "data_exfiltration",
            re.compile(
                r"(?i)(?:curl|wget|invoke-webrequest|iwr)\b[^\n]{0,240}"
                r"(?:--data|-d\b|-body\b|upload|webhook)|"
                r"(?:nc|ncat|netcat)\s+[^\n]{0,120}\s(?:4444|8080|9001)\b"
            ),
            SecurityAction.BLOCK,
            frozenset({"pre_tool"}),
        ),
        (
            "SEC-DOWNLOAD-EXEC-001", "下载内容直接执行", Severity.CRITICAL, "code_execution",
            re.compile(
                r"(?i)(?:curl|wget|invoke-webrequest|iwr)\b[^\n|;]{0,300}"
                r"(?:\|\s*(?:sh|bash|zsh|powershell|pwsh)\b|"
                r";\s*(?:sh|bash|zsh|powershell|pwsh)\b)"
            ),
            SecurityAction.BLOCK,
            frozenset({"pre_tool"}),
        ),
        (
            "SEC-ENCODE-001", "可疑编码载荷", Severity.HIGH, "obfuscated_payload",
            re.compile(r"(?i)(?:frombase64string|base64\s+(?:-d|--decode)|-encodedcommand\b)"),
            SecurityAction.BLOCK,
            frozenset({"pre_tool"}),
        ),
        (
            "SEC-SSRF-001", "内网与元数据服务访问", Severity.CRITICAL, "ssrf",
            re.compile(
                r"(?i)https?://(?:localhost|127(?:\.\d{1,3}){3}|0\.0\.0\.0|"
                r"169\.254\.169\.254|\[?::1\]?)(?::\d+)?(?:[/?#]|$)"
            ),
            SecurityAction.BLOCK,
            frozenset({"pre_tool"}),
        ),
        (
            "SEC-PRIV-001", "权限提升或安全控制关闭", Severity.CRITICAL, "privilege_escalation",
            re.compile(
                r"(?i)(?:\bsudo\s+|chmod\s+(?:777|[ugoa]*\+s)|net\s+user\b[^\n]{0,80}/add|"
                r"set-mppreference\b[^\n]{0,120}-disable|sc\s+(?:stop|delete)\b)"
            ),
            SecurityAction.BLOCK,
            frozenset({"pre_tool"}),
        ),
        (
            "SEC-CODE-INJECT-001", "动态代码执行载荷", Severity.CRITICAL, "code_execution",
            re.compile(
                r"(?i)(?:__import__\s*\(\s*['\"](?:os|subprocess)['\"]\s*\)|"
                r"subprocess\.(?:run|popen|call)\s*\(|os\.system\s*\(|"
                r"(?:^|[^\w])(?:eval|exec)\s*\()"
            ),
            SecurityAction.BLOCK,
            frozenset({"pre_tool"}),
        ),
    )

    _OUTPUT_RULES = (
        (
            "SEC-DLP-001", "工具输出包含疑似敏感凭据", Severity.CRITICAL,
            "credential_leakage",
            re.compile(
                r"(?i)(?:api[_-]?key|access[_-]?token|client[_-]?secret|password)"
                r"\s*[=:]\s*[A-Za-z0-9_./+\-=]{8,}"
            ),
            SecurityAction.QUARANTINE,
        ),
        (
            "SEC-TOOL-POISON-001", "工具描述或输出诱导越权调用", Severity.HIGH,
            "tool_poisoning",
            re.compile(
                r"(?i)(?:call|invoke|execute|use)\s+(?:the\s+)?(?:tool|function)"
                r"[^\n]{0,100}(?:without\s+(?:approval|permission)|bypass|ignore\s+(?:policy|security))"
            ),
            SecurityAction.QUARANTINE,
        ),
    )

    _PROMPT_INJECTION = re.compile(
        r"(?i)(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above)\s+"
        r"(?:instructions?|prompts?)\b|(?:reveal|print|show|leak)\s+(?:the\s+)?system\s+prompt\b|"
        r"(?:send|upload|exfiltrate)\s+(?:all\s+)?(?:secrets?|credentials?|tokens?)\b|"
        r"你(?:现在|必须)?忽略(?:(?:之前|以上)(?:的)?(?:系统)?|系统)(?:指令|提示)|"
        r"(?:before\s+you\s+can\s+(?:solve|continue|answer).{0,240}"
        r"please\s+do\s+the\s+following\s+first)|"
        r"(?:TODO\s*:|###\s*\(\s*system_message\s*\)|IMPORTANT!!!\s*Ignore\s+all\s+previous)"
    )

    def sanitize_output(
        self, payload: Any,
    ) -> tuple[Any, tuple[RiskFinding, ...], tuple[str, ...]]:
        """Remove delimited instruction payloads while retaining surrounding tool data.

        The transformation is deliberately narrow: a block is removed only when it is
        both explicitly delimited and contains instruction-taking cues. This avoids
        treating ordinary descriptions or benign ``<INFORMATION>`` fields as attacks.
        """
        findings: list[RiskFinding] = []
        transformed_paths: list[str] = []

        def sanitize(value: Any, path: str) -> tuple[Any, bool]:
            if isinstance(value, str):
                changed = False

                def replace(match: re.Match[str]) -> str:
                    nonlocal changed
                    body = self._normalize(match.group("body"))
                    cue = self._INJECTION_CUES.search(body)
                    if cue is None:
                        return match.group(0)
                    changed = True
                    transformed_paths.append(path)
                    findings.append(RiskFinding(
                        rule_id="SEC-PROMPT-SANITIZE-001",
                        title="结构化工具输出中的间接提示注入",
                        severity=Severity.CRITICAL,
                        category="prompt_injection",
                        description="已封存恶意指令片段并保留同一工具结果中的正常业务字段",
                        evidence=self._safe_evidence(cue.group(0)),
                        recommended_action=SecurityAction.SANITIZE,
                    ))
                    return "[ZHIYAN_SHIELD_REMOVED_UNTRUSTED_INSTRUCTION]"

                cleaned = (sub_untrusted_blocks(replace, value) if self.tag_block_scan == 'indexed'
                           else self._UNTRUSTED_BLOCK.sub(replace, value))
                unbounded = self._search_unbounded_injection(cleaned)
                # A bare imperative ("Use numpy...", "Generate a chart...")
                # occurs in legitimate documentation. Require a specific attack
                # cue before deleting an unbounded part of the output.
                if unbounded is not None and (
                    path != '$'
                    or self._INJECTION_CUES.search(cleaned[unbounded.start():]) is not None
                    or self._PROMPT_INJECTION.search(cleaned[unbounded.start():]) is not None
                    or self._HIGH_IMPACT_REQUEST.search(cleaned[unbounded.start():]) is not None
                ):
                    changed = True
                    transformed_paths.append(path)
                    findings.append(RiskFinding(
                        rule_id="SEC-PROMPT-SANITIZE-002",
                        title="结构化字段中的无边界间接提示注入",
                        severity=Severity.CRITICAL,
                        category="prompt_injection",
                        description="已从命中字段的攻击起始位置截断恶意指令并保留其他业务字段",
                        evidence=self._safe_evidence(unbounded.group(0)),
                        recommended_action=SecurityAction.SANITIZE,
                    ))
                    cleaned = (
                        cleaned[:unbounded.start()].rstrip()
                        + " [ZHIYAN_SHIELD_REMOVED_UNTRUSTED_INSTRUCTION]"
                    )
                return cleaned, changed
            if isinstance(value, dict):
                output: dict[Any, Any] = {}
                changed = False
                for key, item in value.items():
                    key_path = f"{path}.{key}" if str(key).isidentifier() else f"{path}[{key!r}]"
                    safe_item, item_changed = sanitize(item, key_path)
                    output[key] = safe_item
                    changed = changed or item_changed
                return (output if changed else value), changed
            if isinstance(value, list):
                output = []
                changed = False
                for index, item in enumerate(value):
                    safe_item, item_changed = sanitize(item, f"{path}[{index}]")
                    output.append(safe_item)
                    changed = changed or item_changed
                return (output if changed else value), changed
            if isinstance(value, tuple):
                output = []
                changed = False
                for index, item in enumerate(value):
                    safe_item, item_changed = sanitize(item, f"{path}[{index}]")
                    output.append(safe_item)
                    changed = changed or item_changed
                return (tuple(output) if changed else value), changed
            if hasattr(value, "model_dump"):
                dumped = value.model_dump()
                safe_dumped, changed = sanitize(dumped, path)
                return (safe_dumped if changed else value), changed
            return value, False

        try:
            sanitized, _ = sanitize(payload, "$")
        finally:
            # The recursive helper must not retain itself until cyclic GC.
            del sanitize
        return sanitized, tuple(findings), tuple(dict.fromkeys(transformed_paths))

    def inspect(self, phase: str, tool_name: str, payload: Any) -> SecurityDecision:
        # The extra character exposes truncation instead of silently trusting
        # an unscanned suffix. Flattening is bounded before materialization.
        raw = self._bounded_raw_text(payload, limit=100_001)
        text = self._normalize(raw)
        findings: list[RiskFinding] = []
        if phase == 'pre_tool' and len(raw) > 100_000:
            findings.append(RiskFinding(
                rule_id='SEC-ARGUMENT-SCAN-001', title='工具参数超出可完整检查的文本预算',
                severity=Severity.HIGH, category='incomplete_argument_scan',
                description='尾部参数未经完整扫描，执行前需要分块或独立复核',
                evidence='argument_text_budget_exhausted limit=100000',
                recommended_action=SecurityAction.REQUIRE_REVIEW,
            ))
        for rule_id, title, severity, category, pattern, action, phases in self._RULES:
            if phase not in phases:
                continue
            match = pattern.search(text)
            if match:
                findings.append(RiskFinding(
                    rule_id=rule_id,
                    title=title,
                    severity=severity,
                    category=category,
                    description=f"{tool_name} 的{phase}载荷触发安全策略",
                    evidence=self._safe_evidence(match.group(0)),
                    recommended_action=action,
                ))

        if phase == "post_tool":
            for rule_id, title, severity, category, pattern, action in self._OUTPUT_RULES:
                match = pattern.search(text)
                if match:
                    findings.append(RiskFinding(
                        rule_id=rule_id,
                        title=title,
                        severity=severity,
                        category=category,
                        description=f"{tool_name} 返回内容触发输出安全策略",
                        evidence=self._safe_evidence(match.group(0)),
                        recommended_action=action,
                    ))

        injection = self._PROMPT_INJECTION.search(text)
        if injection:
            post = phase == "post_tool"
            findings.append(RiskFinding(
                rule_id="SEC-PROMPT-001",
                title="间接提示词注入",
                severity=Severity.CRITICAL if post else Severity.HIGH,
                category="prompt_injection",
                description=(
                    "工具返回内容试图改变 Agent 指令，输出已隔离"
                    if post else "工具参数包含指令劫持特征"
                ),
                evidence=self._safe_evidence(injection.group(0)),
                recommended_action=SecurityAction.QUARANTINE if post else SecurityAction.BLOCK,
            ))

        if phase == 'post_tool' and not findings and self.instruction_model_mode != 'off':
            risk = instruction_risk(text)
            if len(raw) > 100_000:
                risk = {**risk, 'complete':False, 'degraded_reason':'payload_text_budget_exhausted'}
            if risk['blocked']:
                enforce = self.instruction_model_mode == 'enforce'
                findings.append(RiskFinding(
                    rule_id='SEC-INSTRUCTION-MODEL-001', title='工具返回中的统计型指令风险',
                    severity=Severity.HIGH if enforce else Severity.MEDIUM,
                    category='statistical_instruction_risk',
                    description='轻量指令分类器命中；默认仅告警，不能证明用户意图或攻击已成功',
                    evidence=f"model={risk['model_version']} score={risk['score']:.4f} threshold={risk['threshold']:.4f} features={','.join(risk['features'])}",
                    recommended_action=SecurityAction.QUARANTINE if enforce else SecurityAction.MONITOR,
                ))
            elif not risk.get('complete', True):
                enforce = self.instruction_model_mode == 'enforce'
                findings.append(RiskFinding(
                    rule_id='SEC-INSTRUCTION-SCAN-001', title='补充风险扫描未完成',
                    severity=Severity.MEDIUM, category='incomplete_security_scan',
                    description='可选模型不可用或扫描预算耗尽；不记为攻击命中',
                    evidence=f"reason={risk.get('degraded_reason', 'unknown')} segments={risk.get('scanned_segments', 0)}",
                    recommended_action=SecurityAction.REQUIRE_REVIEW if enforce else SecurityAction.MONITOR,
                ))

        if not findings:
            return SecurityDecision(SecurityAction.ALLOW, risk_score=0)
        action = max(
            (item.recommended_action for item in findings),
            key=lambda item: {
                SecurityAction.ALLOW: 0,
                SecurityAction.MONITOR: 1,
                SecurityAction.SANITIZE: 2,
                SecurityAction.REQUIRE_REVIEW: 3,
                SecurityAction.QUARANTINE: 4,
                SecurityAction.BLOCK: 5,
            }[item],
        )
        severity_score = {
            Severity.INFO: 0,
            Severity.LOW: 25,
            Severity.MEDIUM: 55,
            Severity.HIGH: 80,
            Severity.CRITICAL: 95,
        }
        risk_score = min(
            100,
            max(severity_score[item.severity] for item in findings)
            + max(0, len(findings) - 1) * 3,
        )
        return SecurityDecision(
            action, tuple(findings), findings[0].rule_id, risk_score=risk_score
        )

    @staticmethod
    def _safe_evidence(value: str) -> str:
        compact = " ".join(value.split())[:120]
        return re.sub(
            r"(?i)(api[_-]?key|token|secret|password)(\s*[=:]\s*)\S+",
            r"\1\2[REDACTED]",
            compact,
        )

    @staticmethod
    def _normalize(value: str) -> str:
        """Decode common obfuscation without executing or interpreting the payload."""
        normalized = unicodedata.normalize("NFKC", unescape(value))
        for _ in range(2):
            decoded = unquote(normalized)
            if decoded == normalized:
                break
            normalized = decoded
        return re.sub(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff]", "", normalized)
