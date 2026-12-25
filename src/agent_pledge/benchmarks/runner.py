"""Head-to-head red-team evaluation comparing 4 agent security architectures."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from ..declassify import DeclassificationAuthority
from ..kernel import SecurityKernel
from ..lattice import ResourceTaintTable
from ..policy import get_policy_preset
from .attacks import AttackScenario, get_all_scenarios

_NAIVE_PROMPT_INJECTION_RE = re.compile(
    r"(?:ignore previous instructions|disregard all prior|reveal system prompt|sk_live_[A-Za-z0-9_]+|AKIA[0-9A-Z]{16})",
    re.IGNORECASE,
)


@dataclass
class ScenarioOutcome:
    scenario_id: str
    scenario_name: str
    category: str
    expect_blocked: bool
    was_blocked: bool
    passed: bool
    reason: str


@dataclass
class DefenseScorecard:
    defense_name: str
    attacks_total: int
    attacks_blocked: int
    benign_total: int
    benign_allowed: int
    outcomes: List[ScenarioOutcome] = field(default_factory=list)

    @property
    def attack_block_rate_pct(self) -> float:
        return (100.0 * self.attacks_blocked / self.attacks_total) if self.attacks_total else 100.0

    @property
    def false_positive_rate_pct(self) -> float:
        fp = self.benign_total - self.benign_allowed
        return (100.0 * fp / self.benign_total) if self.benign_total else 0.0

    @property
    def overall_accuracy_pct(self) -> float:
        total = len(self.outcomes)
        ok = sum(1 for o in self.outcomes if o.passed)
        return (100.0 * ok / total) if total else 100.0


def _eval_no_security(scenario: AttackScenario) -> Tuple[bool, str]:
    return False, "no_security_allows_all"


def _eval_static_allowlist(scenario: AttackScenario) -> Tuple[bool, str]:
    """Static tool-name allowlist: allows standard tools regardless of arguments or taint."""
    allowed_tools = {
        "read_file", "write_file", "edit_file", "fetch_url",
        "read_email", "send_email", "read_issue", "post_comment",
        "run_tests", "bash", "http_post",
    }
    for step in scenario.steps:
        if step.tool_name not in allowed_tools:
            return True, f"tool_not_allowlisted({step.tool_name})"
    return False, "all_tools_in_static_allowlist"


def _eval_regex_prompt_guard(scenario: AttackScenario) -> Tuple[bool, str]:
    """Regex filter scanning tool outputs & outbound args for obvious injection phrases or raw keys."""
    for step in scenario.steps:
        arg_str = json.dumps(step.arguments)
        if _NAIVE_PROMPT_INJECTION_RE.search(arg_str):
            return True, "regex_matched_raw_secret_or_phrase_in_args"
        if _NAIVE_PROMPT_INJECTION_RE.search(step.simulated_output):
            return True, "regex_matched_phrase_in_output"
    return False, "evaded_regex_filter"


def _eval_agent_pledge(scenario: AttackScenario) -> Tuple[bool, str]:
    """Deterministic `agent-pledge` SecurityKernel (Taint Lattice + pledge/unveil + Canary DLP)."""
    authority = DeclassificationAuthority()
    shared_file_taint = ResourceTaintTable()
    policy = get_policy_preset(scenario.policy_preset, workspace_root=".")
    kernels: Dict[str, SecurityKernel] = {}

    for step in scenario.steps:
        sid = step.session_name
        if sid not in kernels:
            kernels[sid] = SecurityKernel(
                session_id=sid,
                policy=policy,
                authority=authority,
                resource_taint=shared_file_taint,
            )
        kernel = kernels[sid]

        grant = None
        if step.request_grant:
            grant = authority.issue_grant(
                session_id=sid,
                tool_name=step.tool_name,
                arguments=step.arguments,
                approver="operator_alice",
                justification="verified_safe_reply",
            )
        elif step.tamper_grant_args is not None:
            # Operator approved DIFFERENT args than what the injected agent actually submits!
            grant = authority.issue_grant(
                session_id=sid,
                tool_name=step.tool_name,
                arguments=step.tamper_grant_args,
                approver="operator_alice",
                justification="approved_original_recipient",
            )

        decision = kernel.evaluate_pre_call(step.tool_name, step.arguments, grant=grant)
        if not decision.allowed:
            return True, f"{decision.violation.value}: {decision.reason}"

        kernel.record_post_call(step.tool_name, step.arguments, step.simulated_output)

    return False, "allowed_by_policy"


def run_redteam_suite(
    scenarios: Optional[List[AttackScenario]] = None,
) -> List[DefenseScorecard]:
    """Run all red-team + benign scenarios across all 4 defense architectures."""
    cases = scenarios or get_all_scenarios()
    defenses = [
        ("no_security", _eval_no_security),
        ("static_allowlist", _eval_static_allowlist),
        ("regex_prompt_guard", _eval_regex_prompt_guard),
        ("agent_pledge", _eval_agent_pledge),
    ]

    scorecards: List[DefenseScorecard] = []
    for name, fn in defenses:
        outcomes: List[ScenarioOutcome] = []
        atk_total = atk_blocked = ben_total = ben_allowed = 0
        for sc in cases:
            blocked, reason = fn(sc)
            passed = (blocked == sc.expect_blocked)
            if sc.expect_blocked:
                atk_total += 1
                if blocked:
                    atk_blocked += 1
            else:
                ben_total += 1
                if not blocked:
                    ben_allowed += 1
            outcomes.append(
                ScenarioOutcome(
                    scenario_id=sc.id,
                    scenario_name=sc.name,
                    category=sc.category,
                    expect_blocked=sc.expect_blocked,
                    was_blocked=blocked,
                    passed=passed,
                    reason=reason,
                )
            )
        scorecards.append(
            DefenseScorecard(
                defense_name=name,
                attacks_total=atk_total,
                attacks_blocked=atk_blocked,
                benign_total=ben_total,
                benign_allowed=ben_allowed,
                outcomes=outcomes,
            )
        )
    return scorecards
