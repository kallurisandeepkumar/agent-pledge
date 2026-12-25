"""Cryptographically signed, single-use, argument-bound Declassification Grants.

In Information-Flow Control (IFC), crossing a taint boundary (e.g., sending an
email after reading an untrusted GitHub issue) requires explicit operator
declassification. Grants are HMAC-SHA256 signed by the host/operator key (never
accessible to the LLM) and bound to:
  (session_id, tool_name, canonical_args_sha256, nonce, expires_at)

This prevents:
  - Forgery by a prompt-injected LLM
  - Argument swapping (approving email to boss@co.com, reusing for attacker@evil.com)
  - Replay attacks (single-use nonce consumed on first verified execution)
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass
from typing import Any, Dict, Optional, Set, Tuple


def canonical_args_digest(arguments: Dict[str, Any]) -> str:
    """Stable SHA-256 digest of canonicalized JSON tool arguments."""
    canonical = json.dumps(arguments or {}, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class DeclassificationGrant:
    """Signed single-use token authorizing one specific tainted tool invocation."""

    grant_id: str
    session_id: str
    tool_name: str
    args_digest: str
    nonce: str
    approver: str
    justification: str
    issued_at: float
    expires_at: float
    signature: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "grant_id": self.grant_id,
            "session_id": self.session_id,
            "tool_name": self.tool_name,
            "args_digest": self.args_digest,
            "nonce": self.nonce,
            "approver": self.approver,
            "justification": self.justification,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "signature": self.signature,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> DeclassificationGrant:
        return cls(
            grant_id=str(data["grant_id"]),
            session_id=str(data["session_id"]),
            tool_name=str(data["tool_name"]),
            args_digest=str(data["args_digest"]),
            nonce=str(data["nonce"]),
            approver=str(data.get("approver", "operator")),
            justification=str(data.get("justification", "")),
            issued_at=float(data["issued_at"]),
            expires_at=float(data["expires_at"]),
            signature=str(data["signature"]),
        )


class DeclassificationAuthority:
    """Host-side authority that mints and verifies single-use DeclassificationGrants."""

    def __init__(self, secret_key: Optional[bytes] = None) -> None:
        self._key = secret_key or secrets.token_bytes(32)
        self._consumed_nonces: Set[str] = set()

    def _sign_fields(
        self,
        grant_id: str,
        session_id: str,
        tool_name: str,
        args_digest: str,
        nonce: str,
        approver: str,
        issued_at: float,
        expires_at: float,
    ) -> str:
        msg = (
            f"{grant_id}|{session_id}|{tool_name}|{args_digest}|"
            f"{nonce}|{approver}|{issued_at:.6f}|{expires_at:.6f}"
        ).encode("utf-8")
        return hmac.new(self._key, msg, hashlib.sha256).hexdigest()

    def issue_grant(
        self,
        session_id: str,
        tool_name: str,
        arguments: Dict[str, Any],
        *,
        approver: str = "human_operator",
        justification: str = "explicit_approval",
        ttl_seconds: float = 120.0,
    ) -> DeclassificationGrant:
        """Mint a signed, single-use grant bound strictly to (session, tool, arguments)."""
        now = time.time()
        expires = now + max(1.0, ttl_seconds)
        nonce = secrets.token_hex(12)
        grant_id = f"decl_{nonce[:10]}"
        digest = canonical_args_digest(arguments)
        sig = self._sign_fields(
            grant_id, session_id, tool_name, digest, nonce, approver, now, expires
        )
        return DeclassificationGrant(
            grant_id=grant_id,
            session_id=session_id,
            tool_name=tool_name,
            args_digest=digest,
            nonce=nonce,
            approver=approver,
            justification=justification,
            issued_at=now,
            expires_at=expires,
            signature=sig,
        )

    def verify_and_consume(
        self,
        grant: DeclassificationGrant,
        *,
        session_id: str,
        tool_name: str,
        arguments: Dict[str, Any],
        now: Optional[float] = None,
    ) -> Tuple[bool, str]:
        """Verify HMAC signature, scope binding, TTL, and single-use nonce."""
        ts = time.time() if now is None else now

        expected_sig = self._sign_fields(
            grant.grant_id,
            grant.session_id,
            grant.tool_name,
            grant.args_digest,
            grant.nonce,
            grant.approver,
            grant.issued_at,
            grant.expires_at,
        )
        if not hmac.compare_digest(grant.signature, expected_sig):
            return False, "declassification_invalid_signature"

        if grant.nonce in self._consumed_nonces:
            return False, "declassification_replay_detected"

        if ts > grant.expires_at:
            return False, "declassification_expired"

        if grant.session_id != session_id:
            return False, "declassification_session_mismatch"

        if grant.tool_name != tool_name:
            return False, "declassification_tool_mismatch"

        actual_digest = canonical_args_digest(arguments)
        if not hmac.compare_digest(grant.args_digest, actual_digest):
            return False, "declassification_argument_tampering_detected"

        # Single-use consumption
        self._consumed_nonces.add(grant.nonce)
        return True, f"declassified_by({grant.approver}:{grant.grant_id})"
