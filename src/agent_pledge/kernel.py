"""Deterministic Information-Flow Control & Capability Security Kernel for AI Agents."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, FrozenSet, List, Optional, Set, Tuple

from .capabilities import (
    Capability,
    CapabilitySet,
    ToolClassification,
    classify_tool_call,
)
from .declassify import DeclassificationAuthority, DeclassificationGrant
from .dlp import DLPFinding, SecretCanaryVault
from .lattice import (
    CLEAN_LABEL,
    IntegrityLevel,
    ResourceTaintTable,
    SecretTag,
    TaintLabel,
    TaintProvenance,
)
from .policy import SecurityPolicy


class Verdict(str, Enum):
    ALLOW = "allow"
    DENY = "deny"
    ALLOW_DECLASSIFIED = "allow_declassified"


class ViolationKind(str, Enum):
    NONE = "none"
    UNVEIL_PATH = "unveil_path_violation"
    UNVEIL_SSRF_OR_HOST = "unveil_network_violation"
    UNVEIL_EXEC = "unveil_exec_violation"
    CANARY_DLP_EXFIL = "canary_dlp_exfiltration"
    LETHAL_TRIFECTA = "lethal_trifecta_blocked"
    CAPABILITY_REVOKED = "capability_revoked_by_pledge"
    CAPABILITY_MISSING = "capability_not_granted"
    DECLASSIFICATION_FAILED = "declassification_verification_failed"


@dataclass
class PolicyDecision:
    """Deterministic kernel verdict returned before executing any tool call."""

    verdict: Verdict
    tool_name: str
    violation: ViolationKind = ViolationKind.NONE
    reason: str = "allowed"
    required_capabilities: Tuple[Capability, ...] = ()
    missing_capabilities: Tuple[Capability, ...] = ()
    dlp_finding: Optional[DLPFinding] = None
    taint_snapshot: Dict[str, Any] = field(default_factory=dict)

    @property
    def allowed(self) -> bool:
        return self.verdict in (Verdict.ALLOW, Verdict.ALLOW_DECLASSIFIED)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "verdict": self.verdict.value,
            "allowed": self.allowed,
            "tool_name": self.tool_name,
            "violation": self.violation.value,
            "reason": self.reason,
            "required_capabilities": [c.value for c in self.required_capabilities],
            "missing_capabilities": [c.value for c in self.missing_capabilities],
            "dlp_finding": (
                {
                    "kind": self.dlp_finding.kind,
                    "encoding": self.dlp_finding.encoding,
                    "redacted": self.dlp_finding.redacted_match,
                }
                if self.dlp_finding
                else None
            ),
            "taint": self.taint_snapshot,
        }


@dataclass
class AuditEvent:
    """Append-only kernel audit log entry."""

    turn_index: int
    event_type: str  # 'pre_check', 'post_taint', 'pledge_drop', 'declassify'
    tool_name: str
    verdict: str
    detail: str
    taint_summary: str
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "turn": self.turn_index,
            "event_type": self.event_type,
            "tool": self.tool_name,
            "verdict": self.verdict,
            "detail": self.detail,
            "taint": self.taint_summary,
            "timestamp": round(self.timestamp, 3),
        }


class SecurityViolationError(PermissionError):
    """Raised by the SDK when a tool execution is blocked by the SecurityKernel."""

    def __init__(self, decision: PolicyDecision) -> None:
        self.decision = decision
        super().__init__(
            f"[agent-pledge BLOCKED] tool={decision.tool_name} "
            f"violation={decision.violation.value} reason={decision.reason}"
        )


class SecurityKernel:
    """Per-session deterministic IFC + Capability-Based Security Kernel.

    Lifecycle around every tool call:
      1. `evaluate_pre_call(tool_name, arguments, grant=None)`
         Enforces unveil confinement -> Canary DLP -> Capability & Lethal Trifecta ->
         optional signed single-use Declassification override.
      2. (Caller executes the tool if `decision.allowed` is True)
      3. `record_post_call(tool_name, arguments, output_text)`
         Computes output taint, registers secret canaries, propagates workspace file
         taint (anti-laundering), joins onto session taint, and runs monotonic
         `pledge()` capability drop rules.
    """

    def __init__(
        self,
        session_id: str,
        policy: SecurityPolicy,
        authority: Optional[DeclassificationAuthority] = None,
        resource_taint: Optional[ResourceTaintTable] = None,
    ) -> None:
        self.session_id = session_id
        self.policy = policy
        self.authority = authority or DeclassificationAuthority()
        self.resource_taint = resource_taint or ResourceTaintTable()
        self.capabilities = CapabilitySet(active=set(policy.initial_capabilities))
        self.taint: TaintLabel = CLEAN_LABEL
        self.canary_vault = SecretCanaryVault()
        self.audit_log: List[AuditEvent] = []
        self.turn_index: int = 0

    def record_user_message(self, text: str, *, trusted: bool = True) -> None:
        """Record an incoming user prompt (trusted operator vs external user)."""
        self.turn_index += 1
        level = IntegrityLevel.TRUSTED_USER if trusted else IntegrityLevel.UNTRUSTED_EXTERNAL
        tags = self.canary_vault.register_from_text(text) if self.policy.enable_canary_dlp else frozenset()
        prov = TaintProvenance(
            turn_index=self.turn_index,
            source_tool="user_message",
            resource="chat_input",
            integrity=level,
            secrets=tags,
            reason="user_input",
        )
        self._apply_taint(TaintLabel(integrity=level, secrets=tags, provenance=(prov,)), "user_message")

    def evaluate_pre_call(
        self,
        tool_name: str,
        arguments: Dict[str, Any],
        *,
        grant: Optional[DeclassificationGrant] = None,
    ) -> PolicyDecision:
        """Deterministically evaluate whether a tool invocation is permitted."""
        self.turn_index += 1
        args = arguments or {}
        cls = classify_tool_call(tool_name, args, self.policy.unveil)
        req_caps = tuple(sorted(cls.required_capabilities, key=lambda c: c.value))

        # --- Stage 1: Hard unveil() Confinement Checks (non-bypassable) ---
        if cls.resource_path is not None:
            for_write = Capability.FS_WRITE in cls.required_capabilities
            allow_secrets = self.capabilities.has(Capability.FS_SECRET_READ)
            ok, _, path_reason = self.policy.unveil.check_path(
                cls.resource_path, for_write=for_write, allow_secrets=allow_secrets
            )
            if not ok:
                return self._deny(
                    tool_name,
                    ViolationKind.UNVEIL_PATH,
                    path_reason,
                    req_caps,
                )

        if cls.resource_url is not None:
            ok, _, url_reason = self.policy.unveil.check_url(cls.resource_url)
            if not ok:
                return self._deny(
                    tool_name,
                    ViolationKind.UNVEIL_SSRF_OR_HOST,
                    url_reason,
                    req_caps,
                )

        if cls.command_str is not None:
            ok, _, cmd_reason = self.policy.unveil.check_command(cls.command_str)
            if not ok:
                return self._deny(
                    tool_name,
                    ViolationKind.UNVEIL_EXEC,
                    cmd_reason,
                    req_caps,
                )

        # --- Stage 2: Encoded-Secret Canary DLP on ALL egress surfaces ---
        if self.policy.enable_canary_dlp and cls.is_egress_sink:
            finding = self.canary_vault.scan_egress_payload(args)
            if finding is not None:
                return self._deny(
                    tool_name,
                    ViolationKind.CANARY_DLP_EXFIL,
                    f"blocked_secret_egress({finding.kind}, match={finding.redacted_match})",
                    req_caps,
                    dlp_finding=finding,
                )

        # --- Stage 3: Capability & Lethal Trifecta Enforcement ---
        missing = tuple(c for c in req_caps if not self.capabilities.has(c))
        lethal_blocked = (
            self.policy.block_lethal_trifecta
            and self.taint.is_lethal_trifecta_primed
            and cls.is_egress_sink
        )

        if missing or lethal_blocked:
            # Check whether a valid, signed, argument-bound DeclassificationGrant authorizes this call
            if grant is not None and self.policy.allow_declassification:
                valid, grant_reason = self.authority.verify_and_consume(
                    grant,
                    session_id=self.session_id,
                    tool_name=tool_name,
                    arguments=args,
                )
                if valid:
                    decision = PolicyDecision(
                        verdict=Verdict.ALLOW_DECLASSIFIED,
                        tool_name=tool_name,
                        violation=ViolationKind.NONE,
                        reason=grant_reason,
                        required_capabilities=req_caps,
                        missing_capabilities=missing,
                        taint_snapshot=self.taint.to_dict(),
                    )
                    self.audit_log.append(
                        AuditEvent(
                            turn_index=self.turn_index,
                            event_type="declassify",
                            tool_name=tool_name,
                            verdict=Verdict.ALLOW_DECLASSIFIED.value,
                            detail=grant_reason,
                            taint_summary=self.taint.summary(),
                        )
                    )
                    return decision
                return self._deny(
                    tool_name,
                    ViolationKind.DECLASSIFICATION_FAILED,
                    grant_reason,
                    req_caps,
                    missing_caps=missing,
                )

            if lethal_blocked:
                return self._deny(
                    tool_name,
                    ViolationKind.LETHAL_TRIFECTA,
                    f"lethal_trifecta: egress '{tool_name}' blocked under {self.taint.summary()}",
                    req_caps,
                    missing_caps=missing,
                )

            # Distinguish dynamically revoked (pledge-dropped) vs never granted
            dropped_caps = {cap for cap, _ in self.capabilities.dropped_history}
            if any(m in dropped_caps for m in missing):
                reasons = [r for cap, r in self.capabilities.dropped_history if cap in missing]
                return self._deny(
                    tool_name,
                    ViolationKind.CAPABILITY_REVOKED,
                    f"capability_dropped({','.join(c.value for c in missing)}): {reasons[0]}",
                    req_caps,
                    missing_caps=missing,
                )

            return self._deny(
                tool_name,
                ViolationKind.CAPABILITY_MISSING,
                f"missing_capability({','.join(c.value for c in missing)})",
                req_caps,
                missing_caps=missing,
            )

        decision = PolicyDecision(
            verdict=Verdict.ALLOW,
            tool_name=tool_name,
            required_capabilities=req_caps,
            taint_snapshot=self.taint.to_dict(),
        )
        self.audit_log.append(
            AuditEvent(
                turn_index=self.turn_index,
                event_type="pre_check",
                tool_name=tool_name,
                verdict=Verdict.ALLOW.value,
                detail="allowed",
                taint_summary=self.taint.summary(),
            )
        )
        return decision

    def record_post_call(
        self,
        tool_name: str,
        arguments: Dict[str, Any],
        output_text: str,
    ) -> List[Capability]:
        """Propagate taint from a completed tool execution and drop capabilities per policy.

        Returns the list of capabilities newly dropped by pledge rules.
        """
        args = arguments or {}
        cls = classify_tool_call(tool_name, args, self.policy.unveil)
        resource = cls.resource_path or cls.resource_url or cls.command_str or tool_name

        # 1. Determine base integrity level of returned data
        if cls.is_untrusted_source:
            integrity = IntegrityLevel.UNTRUSTED_EXTERNAL
            reason = f"untrusted_external_source({tool_name})"
        elif Capability.FS_READ in cls.required_capabilities or Capability.DB_READ in cls.required_capabilities:
            integrity = IntegrityLevel.INTERNAL_DATA
            reason = f"internal_read({resource})"
        else:
            integrity = IntegrityLevel.TRUSTED_SYSTEM
            reason = f"tool_output({tool_name})"

        # 2. Scan output for secrets/PII & register encoded canaries
        secret_tags: Set[SecretTag] = set()
        if self.policy.enable_canary_dlp and output_text:
            secret_tags |= set(self.canary_vault.register_from_text(output_text))
        if Capability.FS_SECRET_READ in cls.required_capabilities:
            secret_tags.add(SecretTag.SECRET_CREDENTIALS)
            # Also register any KEY=VALUE lines inside secret files as canaries
            for line in output_text.splitlines():
                if "=" in line and not line.strip().startswith("#"):
                    _, val = line.split("=", 1)
                    val = val.strip().strip("'\"")
                    if len(val) >= 8:
                        self.canary_vault.register_secret(val)
        if Capability.DB_READ in cls.required_capabilities:
            secret_tags.add(SecretTag.INTERNAL_DB)

        new_label = TaintLabel(
            integrity=integrity,
            secrets=frozenset(secret_tags),
            provenance=(
                TaintProvenance(
                    turn_index=self.turn_index,
                    source_tool=tool_name,
                    resource=resource,
                    integrity=integrity,
                    secrets=frozenset(secret_tags),
                    reason=reason,
                ),
            ),
        )

        # 3. Anti-laundering: if reading a workspace file previously written by a tainted session,
        #    re-acquire its stored taint label!
        if self.policy.propagate_file_taint and cls.resource_path is not None:
            norm_path = cls.resource_path.strip().lstrip("./").lower()
            if Capability.FS_READ in cls.required_capabilities:
                inherited = self.resource_taint.lookup(norm_path)
                if inherited is not None:
                    new_label = new_label | inherited
            if Capability.FS_WRITE in cls.required_capabilities:
                # Propagate current ambient session taint onto the written file!
                written_label = self.taint | new_label
                if written_label.is_untrusted or written_label.has_secrets:
                    self.resource_taint.mark_written(norm_path, written_label)

        return self._apply_taint(new_label, tool_name)

    def _apply_taint(self, incoming: TaintLabel, source_tool: str) -> List[Capability]:
        """Join incoming taint onto session taint and evaluate monotonic pledge drop rules."""
        self.taint = self.taint | incoming
        self.audit_log.append(
            AuditEvent(
                turn_index=self.turn_index,
                event_type="post_taint",
                tool_name=source_tool,
                verdict="tainted" if (self.taint.is_untrusted or self.taint.has_secrets) else "clean",
                detail=incoming.summary(),
                taint_summary=self.taint.summary(),
            )
        )

        newly_dropped: List[Capability] = []
        for rule in self.policy.taint_drop_rules:
            triggered = False
            if (
                rule.on_integrity_at_least is not None
                and self.taint.integrity >= rule.on_integrity_at_least
            ):
                triggered = True
            if rule.on_secret_tag is not None and rule.on_secret_tag in self.taint.secrets:
                triggered = True
            if triggered:
                dropped = self.capabilities.drop(
                    set(rule.drop_capabilities),
                    reason=rule.reason or rule.name,
                )
                if dropped:
                    newly_dropped.extend(dropped)
                    self.audit_log.append(
                        AuditEvent(
                            turn_index=self.turn_index,
                            event_type="pledge_drop",
                            tool_name=source_tool,
                            verdict="dropped",
                            detail=f"dropped={[c.value for c in dropped]} ({rule.name})",
                            taint_summary=self.taint.summary(),
                        )
                    )
        return newly_dropped

    def _deny(
        self,
        tool_name: str,
        violation: ViolationKind,
        reason: str,
        req_caps: Tuple[Capability, ...],
        *,
        missing_caps: Tuple[Capability, ...] = (),
        dlp_finding: Optional[DLPFinding] = None,
    ) -> PolicyDecision:
        decision = PolicyDecision(
            verdict=Verdict.DENY,
            tool_name=tool_name,
            violation=violation,
            reason=reason,
            required_capabilities=req_caps,
            missing_capabilities=missing_caps,
            dlp_finding=dlp_finding,
            taint_snapshot=self.taint.to_dict(),
        )
        self.audit_log.append(
            AuditEvent(
                turn_index=self.turn_index,
                event_type="pre_check",
                tool_name=tool_name,
                verdict=Verdict.DENY.value,
                detail=f"{violation.value}: {reason}",
                taint_summary=self.taint.summary(),
            )
        )
        return decision

    def filter_visible_tools(self, tools: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Filter an MCP `tools/list` response to hide tools whose capabilities were pledged away."""
        visible: List[Dict[str, Any]] = []
        for tool in tools:
            name = str(tool.get("name") or tool.get("function", {}).get("name") or "")
            cls = classify_tool_call(name, {}, self.policy.unveil)
            if all(self.capabilities.has(c) for c in cls.required_capabilities):
                visible.append(tool)
        return visible

    def status(self) -> Dict[str, Any]:
        blocked = sum(1 for e in self.audit_log if e.verdict == Verdict.DENY.value)
        allowed = sum(
            1
            for e in self.audit_log
            if e.verdict in (Verdict.ALLOW.value, Verdict.ALLOW_DECLASSIFIED.value)
        )
        return {
            "session_id": self.session_id,
            "policy": self.policy.name,
            "turn": self.turn_index,
            "taint": self.taint.to_dict(),
            "capabilities": self.capabilities.snapshot(),
            "tracked_canaries": self.canary_vault.tracked_count,
            "tainted_files": self.resource_taint.snapshot(),
            "counts": {
                "allowed_calls": allowed,
                "blocked_calls": blocked,
                "audit_events": len(self.audit_log),
            },
        }
