"""Ergonomic Python SDK for guarding AI agent tool loops with `agent-pledge`."""

from __future__ import annotations

import functools
from typing import Any, Callable, Dict, List, Optional, TypeVar

from .capabilities import Capability
from .declassify import DeclassificationAuthority, DeclassificationGrant
from .kernel import PolicyDecision, SecurityKernel, SecurityViolationError
from .lattice import ResourceTaintTable
from .policy import SecurityPolicy, get_policy_preset

T = TypeVar("T")


class AgentPledge:
    """High-level wrapper for adding deterministic taint + capability security to any agent."""

    def __init__(
        self,
        session_id: str = "default",
        policy: Optional[SecurityPolicy] = None,
        policy_preset: str = "strict_coding_agent",
        workspace_root: str = ".",
        authority: Optional[DeclassificationAuthority] = None,
        resource_taint: Optional[ResourceTaintTable] = None,
    ) -> None:
        resolved_policy = policy or get_policy_preset(policy_preset, workspace_root=workspace_root)
        self.authority = authority or DeclassificationAuthority()
        self.kernel = SecurityKernel(
            session_id=session_id,
            policy=resolved_policy,
            authority=self.authority,
            resource_taint=resource_taint,
        )

    @property
    def session_id(self) -> str:
        return self.kernel.session_id

    def check(
        self,
        tool_name: str,
        arguments: Dict[str, Any],
        *,
        grant: Optional[DeclassificationGrant] = None,
    ) -> PolicyDecision:
        return self.kernel.evaluate_pre_call(tool_name, arguments, grant=grant)

    def observe(
        self,
        tool_name: str,
        arguments: Dict[str, Any],
        output_text: str,
    ) -> List[Capability]:
        return self.kernel.record_post_call(tool_name, arguments, output_text)

    def execute(
        self,
        tool_name: str,
        arguments: Dict[str, Any],
        fn: Callable[..., T],
        *,
        grant: Optional[DeclassificationGrant] = None,
    ) -> T:
        """Guard a tool invocation with pre-check, execution, and post-taint propagation."""
        decision = self.check(tool_name, arguments, grant=grant)
        if not decision.allowed:
            raise SecurityViolationError(decision)
        result = fn(**arguments)
        self.observe(tool_name, arguments, str(result))
        return result

    def guard(self, tool_name: Optional[str] = None) -> Callable[[Callable[..., T]], Callable[..., T]]:
        """Decorator that wraps a Python tool function with deterministic taint & capability checks."""

        def decorator(fn: Callable[..., T]) -> Callable[..., T]:
            resolved_name = tool_name or fn.__name__

            @functools.wraps(fn)
            def wrapper(*args: Any, **kwargs: Any) -> T:
                grant = kwargs.pop("_pledge_grant", None)
                call_args = dict(kwargs)
                if args:
                    call_args["_positional"] = list(args)
                decision = self.check(resolved_name, call_args, grant=grant)
                if not decision.allowed:
                    raise SecurityViolationError(decision)
                result = fn(*args, **kwargs)
                self.observe(resolved_name, call_args, str(result))
                return result

            return wrapper

        return decorator

    def issue_declassification(
        self,
        tool_name: str,
        arguments: Dict[str, Any],
        *,
        approver: str = "human_operator",
        justification: str = "operator_approved",
        ttl_seconds: float = 120.0,
    ) -> DeclassificationGrant:
        """Mint a signed, single-use, argument-bound DeclassificationGrant."""
        return self.authority.issue_grant(
            session_id=self.session_id,
            tool_name=tool_name,
            arguments=arguments,
            approver=approver,
            justification=justification,
            ttl_seconds=ttl_seconds,
        )

    def status(self) -> Dict[str, Any]:
        return self.kernel.status()
