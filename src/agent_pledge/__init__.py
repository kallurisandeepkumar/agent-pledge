"""agent-pledge: Deterministic Taint Tracking & Capability-Based Security for AI Agents."""

from __future__ import annotations

from .capabilities import (
    Capability,
    CapabilitySet,
    ToolClassification,
    UnveilScope,
    classify_tool_call,
)
from .declassify import (
    DeclassificationAuthority,
    DeclassificationGrant,
    canonical_args_digest,
)
from .dlp import DLPFinding, SecretCanaryVault, scan_content_for_secret_tags
from .kernel import (
    AuditEvent,
    PolicyDecision,
    SecurityKernel,
    SecurityViolationError,
    Verdict,
    ViolationKind,
)
from .lattice import (
    CLEAN_LABEL,
    IntegrityLevel,
    ResourceTaintTable,
    SecretTag,
    TaintLabel,
    TaintProvenance,
)
from .mcp_proxy import (
    MCP_ERR_POLICY_DENIED,
    AgentPledgeHTTPServer,
    MCPFirewall,
    MCPHttpRouter,
    PledgeSessionManager,
    run_stdio_mcp_firewall,
)
from .policy import (
    POLICY_PRESET_NAMES,
    SecurityPolicy,
    TaintDropRule,
    build_enterprise_assistant_policy,
    build_research_browser_policy,
    build_strict_coding_policy,
    build_zero_trust_policy,
    get_policy_preset,
)
from .sdk import AgentPledge

__version__ = "0.1.0"

__all__ = [
    "AgentPledge",
    "AgentPledgeHTTPServer",
    "AuditEvent",
    "CLEAN_LABEL",
    "Capability",
    "CapabilitySet",
    "DLPFinding",
    "DeclassificationAuthority",
    "DeclassificationGrant",
    "IntegrityLevel",
    "MCPFirewall",
    "MCPHttpRouter",
    "MCP_ERR_POLICY_DENIED",
    "POLICY_PRESET_NAMES",
    "PledgeSessionManager",
    "PolicyDecision",
    "ResourceTaintTable",
    "SecretCanaryVault",
    "SecretTag",
    "SecurityKernel",
    "SecurityPolicy",
    "SecurityViolationError",
    "TaintDropRule",
    "TaintLabel",
    "TaintProvenance",
    "ToolClassification",
    "UnveilScope",
    "Verdict",
    "ViolationKind",
    "build_enterprise_assistant_policy",
    "build_research_browser_policy",
    "build_strict_coding_policy",
    "build_zero_trust_policy",
    "canonical_args_digest",
    "classify_tool_call",
    "get_policy_preset",
    "run_stdio_mcp_firewall",
    "scan_content_for_secret_tags",
]
