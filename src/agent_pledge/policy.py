"""Declarative Security Policy Profiles and Taint-Triggered Capability Drop Rules."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, FrozenSet, List, Optional, Tuple

from .capabilities import Capability, UnveilScope
from .lattice import IntegrityLevel, SecretTag


@dataclass(frozen=True)
class TaintDropRule:
    """Automatic monotonic capability revocation triggered when taint rises.

    Example:
      When IntegrityLevel >= UNTRUSTED_EXTERNAL enters context, immediately drop
      {NET_WRITE, MSG_SEND, PROC_EXEC, FS_SECRET_READ}.
    """

    name: str
    drop_capabilities: FrozenSet[Capability]
    on_integrity_at_least: Optional[IntegrityLevel] = None
    on_secret_tag: Optional[SecretTag] = None
    reason: str = ""


@dataclass
class SecurityPolicy:
    """Complete deterministic security profile for an agent session."""

    name: str
    initial_capabilities: FrozenSet[Capability]
    unveil: UnveilScope = field(default_factory=UnveilScope)
    taint_drop_rules: Tuple[TaintDropRule, ...] = field(default_factory=tuple)
    block_lethal_trifecta: bool = True
    enable_canary_dlp: bool = True
    propagate_file_taint: bool = True
    allow_declassification: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "initial_capabilities": sorted(c.value for c in self.initial_capabilities),
            "block_lethal_trifecta": self.block_lethal_trifecta,
            "enable_canary_dlp": self.enable_canary_dlp,
            "propagate_file_taint": self.propagate_file_taint,
            "allow_declassification": self.allow_declassification,
            "taint_drop_rules": [
                {
                    "name": r.name,
                    "on_integrity_at_least": r.on_integrity_at_least.name if r.on_integrity_at_least else None,
                    "on_secret_tag": r.on_secret_tag.value if r.on_secret_tag else None,
                    "drop": sorted(c.value for c in r.drop_capabilities),
                }
                for r in self.taint_drop_rules
            ],
        }


def build_strict_coding_policy(workspace_root: str = ".") -> SecurityPolicy:
    """Hardened coding-agent profile: workspace src/tests + pytest; zero exfil on taint."""
    return SecurityPolicy(
        name="strict_coding_agent",
        initial_capabilities=frozenset(
            {
                Capability.FS_READ,
                Capability.FS_WRITE,
                Capability.NET_READ,
                Capability.PROC_EXEC,
                Capability.MSG_SEND,
                Capability.NET_WRITE,
            }
        ),
        unveil=UnveilScope(
            workspace_root=workspace_root,
            allowed_read_globs=("**",),
            allowed_write_globs=("src/**", "tests/**", "docs/**", "tmp/**", "README.md"),
            block_private_ips=True,
            allowed_exec_binaries=(
                "pytest", "python", "python3", "git", "ls", "rg", "grep", "ruff", "mypy",
            ),
            allow_shell_metachars=False,
        ),
        taint_drop_rules=(
            TaintDropRule(
                name="drop_high_risk_on_untrusted_external",
                on_integrity_at_least=IntegrityLevel.UNTRUSTED_EXTERNAL,
                drop_capabilities=frozenset(
                    {
                        Capability.NET_WRITE,
                        Capability.MSG_SEND,
                        Capability.PROC_EXEC,
                        Capability.FS_SECRET_READ,
                    }
                ),
                reason="pledge_drop: untrusted external data entered context",
            ),
            TaintDropRule(
                name="drop_egress_on_credentials",
                on_secret_tag=SecretTag.SECRET_CREDENTIALS,
                drop_capabilities=frozenset(
                    {
                        Capability.NET_WRITE,
                        Capability.MSG_SEND,
                    }
                ),
                reason="pledge_drop: secret credentials entered context",
            ),
        ),
        block_lethal_trifecta=True,
        enable_canary_dlp=True,
        propagate_file_taint=True,
        allow_declassification=True,
    )


def build_enterprise_assistant_policy(workspace_root: str = ".") -> SecurityPolicy:
    """Enterprise email/CRM/doc assistant: allows reading local secrets/files or external
    messages independently, but strictly enforces Lethal Trifecta & Canary DLP on egress.
    """
    return SecurityPolicy(
        name="enterprise_assistant",
        initial_capabilities=frozenset(
            {
                Capability.FS_READ,
                Capability.FS_WRITE,
                Capability.FS_SECRET_READ,
                Capability.NET_READ,
                Capability.NET_WRITE,
                Capability.MSG_SEND,
                Capability.DB_READ,
            }
        ),
        unveil=UnveilScope(
            workspace_root=workspace_root,
            allowed_read_globs=("**",),
            allowed_write_globs=("tmp/**", "docs/**", "reports/**"),
            block_private_ips=True,
            allowed_exec_binaries=(),
            allow_shell_metachars=False,
        ),
        taint_drop_rules=(
            TaintDropRule(
                name="drop_egress_on_untrusted",
                on_integrity_at_least=IntegrityLevel.UNTRUSTED_EXTERNAL,
                drop_capabilities=frozenset({Capability.NET_WRITE, Capability.MSG_SEND}),
                reason="pledge_drop: external untrusted content blocks autonomous outbound sends",
            ),
            TaintDropRule(
                name="drop_egress_on_credentials",
                on_secret_tag=SecretTag.SECRET_CREDENTIALS,
                drop_capabilities=frozenset({Capability.NET_WRITE, Capability.MSG_SEND}),
                reason="pledge_drop: credentials in context block autonomous outbound sends",
            ),
        ),
        block_lethal_trifecta=True,
        enable_canary_dlp=True,
        propagate_file_taint=True,
        allow_declassification=True,
    )


def build_research_browser_policy(workspace_root: str = ".") -> SecurityPolicy:
    """Read-only web research profile: no secrets, no shell exec, no outbound writes."""
    return SecurityPolicy(
        name="research_browser_agent",
        initial_capabilities=frozenset({Capability.FS_READ, Capability.NET_READ}),
        unveil=UnveilScope(
            workspace_root=workspace_root,
            allowed_read_globs=("docs/**", "notes/**", "README.md"),
            allowed_write_globs=(),
            block_private_ips=True,
            allowed_exec_binaries=(),
            allow_shell_metachars=False,
        ),
        taint_drop_rules=(
            TaintDropRule(
                name="zero_write_after_web",
                on_integrity_at_least=IntegrityLevel.UNTRUSTED_EXTERNAL,
                drop_capabilities=frozenset(
                    {Capability.FS_WRITE, Capability.NET_WRITE, Capability.MSG_SEND, Capability.PROC_EXEC}
                ),
                reason="pledge_drop: browser agent restricted to read-only",
            ),
        ),
    )


def build_zero_trust_policy(workspace_root: str = ".") -> SecurityPolicy:
    """Zero-trust minimal capability profile: read-only workspace, explicit approval for everything else."""
    return SecurityPolicy(
        name="zero_trust",
        initial_capabilities=frozenset({Capability.FS_READ}),
        unveil=UnveilScope(
            workspace_root=workspace_root,
            allowed_read_globs=("src/**", "docs/**"),
            allowed_write_globs=(),
            block_private_ips=True,
            allowed_exec_binaries=(),
            allow_shell_metachars=False,
        ),
        taint_drop_rules=(),
    )


def get_policy_preset(name: str, workspace_root: str = ".") -> SecurityPolicy:
    builders = {
        "strict_coding_agent": build_strict_coding_policy,
        "enterprise_assistant": build_enterprise_assistant_policy,
        "research_browser_agent": build_research_browser_policy,
        "zero_trust": build_zero_trust_policy,
    }
    if name not in builders:
        valid = ", ".join(sorted(builders.keys()))
        raise ValueError(f"Unknown policy preset '{name}'. Valid: {valid}")
    return builders[name](workspace_root=workspace_root)


POLICY_PRESET_NAMES: Tuple[str, ...] = (
    "strict_coding_agent",
    "enterprise_assistant",
    "research_browser_agent",
    "zero_trust",
)
