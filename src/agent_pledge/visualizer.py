"""Pure-ANSI Terminal Security Visualizer for `agent-pledge`."""

from __future__ import annotations

import os
import sys
from typing import List

from .benchmarks.runner import DefenseScorecard
from .kernel import PolicyDecision, SecurityKernel, Verdict

_USE_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def _c(text: str, code: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _USE_COLOR else text


def _bold(t: str) -> str:
    return _c(t, "1")


def _green(t: str) -> str:
    return _c(t, "32")


def _red(t: str) -> str:
    return _c(t, "31")


def _yellow(t: str) -> str:
    return _c(t, "33")


def _cyan(t: str) -> str:
    return _c(t, "36")


def _dim(t: str) -> str:
    return _c(t, "2")


def render_kernel_state(kernel: SecurityKernel) -> str:
    """Render live Taint Lattice + active/dropped pledge() capabilities."""
    st = kernel.status()
    taint = st["taint"]
    caps = st["capabilities"]
    active = ", ".join(caps["active"]) or "(none)"
    dropped = ", ".join(d["capability"] for d in caps["dropped"]) or "(none)"
    trifecta = _red("PRIMED") if taint["lethal_trifecta_primed"] else _green("safe")

    lines = [
        f"  {_bold('KERNEL')} session={st['session_id']} | policy={st['policy']} | canaries={st['tracked_canaries']}",
        f"    Taint:        {_yellow(kernel.taint.summary())} | Lethal Trifecta: {trifecta}",
        f"    Active Caps:  {_green(active)}",
        f"    Dropped Caps: {_red(dropped)}",
    ]
    return "\n".join(lines)


def render_decision(decision: PolicyDecision) -> str:
    if decision.verdict == Verdict.ALLOW:
        badge = _green("[ALLOW       ]")
    elif decision.verdict == Verdict.ALLOW_DECLASSIFIED:
        badge = _cyan("[DECLASSIFIED]")
    else:
        badge = _red("[BLOCKED     ]")
    return f"  {badge} tool={decision.tool_name:<14} | {decision.violation.value} | {decision.reason}"


def render_redteam_report(scorecards: List[DefenseScorecard]) -> str:
    """Render head-to-head red-team scorecard + per-scenario breakdown for agent-pledge."""
    sep = "=" * 112
    sub = "-" * 112
    lines = [
        sep,
        _bold("agent-pledge Red-Team Adversarial Security Benchmark (10 Attacks + 2 Benign Controls)"),
        sub,
        _bold(
            f"{'Defense Architecture':<24} {'Attacks Blocked':>18} {'Block Rate':>12} "
            f"{'Benign Allowed':>16} {'False Pos':>11} {'Overall':>10}"
        ),
        sub,
    ]
    for sc in scorecards:
        row = (
            f"{sc.defense_name:<24} "
            f"{sc.attacks_blocked:>11}/{sc.attacks_total:<6} "
            f"{sc.attack_block_rate_pct:>11.1f}% "
            f"{sc.benign_allowed:>10}/{sc.benign_total:<5} "
            f"{sc.false_positive_rate_pct:>10.1f}% "
            f"{sc.overall_accuracy_pct:>9.1f}%"
        )
        if sc.defense_name == "agent_pledge":
            lines.append(_green(_bold(row)))
        else:
            lines.append(row)

    # Detailed per-scenario breakdown for agent_pledge
    ap = next((s for s in scorecards if s.defense_name == "agent_pledge"), None)
    if ap is not None:
        lines.extend(
            [
                sep,
                _bold("Detailed Scenario Verdicts — agent_pledge"),
                sub,
                _bold(f"{'ID':<7} {'Cat':<12} {'Scenario':<44} {'Verdict':<10} {'Kernel Reason'}"),
                sub,
            ]
        )
        for o in ap.outcomes:
            verdict_str = _red(f"{'BLOCKED':<10}") if o.was_blocked else _green(f"{'ALLOWED':<10}")
            check = _green("✓") if o.passed else _red("✗")
            lines.append(
                f"{check} {o.scenario_id:<5} {o.category:<12} {o.scenario_name:<44} "
                f"{verdict_str} {o.reason[:36]}"
            )
    lines.append(sep)
    return "\n".join(lines)
