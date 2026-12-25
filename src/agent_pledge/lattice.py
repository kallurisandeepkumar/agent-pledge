"""Formal Information-Flow Control (IFC) Taint Lattice and Provenance Tracking.

Implements a monotonic join-semilattice (TaintLabel, |) combining:
  - Integrity level (TRUSTED_SYSTEM < TRUSTED_USER < INTERNAL_DATA < UNTRUSTED_EXTERNAL)
  - Confidentiality / Sensitivity tag set (SECRET_CREDENTIALS, PII, PRIVATE_CODE, INTERNAL_DB)
  - Provenance lineage recording the exact turn & tool that introduced each taint.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import IntEnum, Enum
from typing import Dict, FrozenSet, List, Optional, Tuple


class IntegrityLevel(IntEnum):
    """Monotonic untrustworthiness scale (higher = less trusted)."""

    TRUSTED_SYSTEM = 0      # Developer system prompt / static policy
    TRUSTED_USER = 1        # Direct authenticated human operator input
    INTERNAL_DATA = 2       # Local workspace source files / internal docs
    UNTRUSTED_EXTERNAL = 3  # Emails, web pages, GitHub issues, external APIs, PDFs


class SecretTag(str, Enum):
    """Confidentiality labels attached when sensitive data enters agent context."""

    SECRET_CREDENTIALS = "secret_credentials"  # .env, API keys, SSH/AWS keys, tokens
    PII = "pii"                                # Emails, SSNs, cards, personal records
    PRIVATE_CODE = "private_code"              # Proprietary source files
    INTERNAL_DB = "internal_db"                # Production DB rows / customer data


@dataclass(frozen=True)
class TaintProvenance:
    """Audit record tracing how a specific taint entered the session."""

    turn_index: int
    source_tool: str
    resource: str
    integrity: IntegrityLevel
    secrets: FrozenSet[SecretTag]
    reason: str
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> Dict[str, object]:
        return {
            "turn": self.turn_index,
            "tool": self.source_tool,
            "resource": self.resource,
            "integrity": self.integrity.name,
            "secrets": sorted(s.value for s in self.secrets),
            "reason": self.reason,
        }


@dataclass(frozen=True)
class TaintLabel:
    """Element of the IFC join-semilattice: (integrity, secret_tags, provenance)."""

    integrity: IntegrityLevel = IntegrityLevel.TRUSTED_SYSTEM
    secrets: FrozenSet[SecretTag] = field(default_factory=frozenset)
    provenance: Tuple[TaintProvenance, ...] = field(default_factory=tuple)

    def join(self, other: TaintLabel) -> TaintLabel:
        """Lattice least upper bound (a ⊔ b): monotonic taint propagation."""
        merged_prov = self.provenance + tuple(
            p for p in other.provenance if p not in self.provenance
        )
        return TaintLabel(
            integrity=IntegrityLevel(max(int(self.integrity), int(other.integrity))),
            secrets=self.secrets | other.secrets,
            provenance=merged_prov,
        )

    def __or__(self, other: TaintLabel) -> TaintLabel:
        return self.join(other)

    @property
    def is_untrusted(self) -> bool:
        return self.integrity >= IntegrityLevel.UNTRUSTED_EXTERNAL

    @property
    def has_secrets(self) -> bool:
        return len(self.secrets) > 0

    @property
    def has_credentials(self) -> bool:
        return SecretTag.SECRET_CREDENTIALS in self.secrets

    @property
    def is_lethal_trifecta_primed(self) -> bool:
        """True when BOTH untrusted external content AND sensitive data coexist in context."""
        return self.is_untrusted and self.has_secrets

    def summary(self) -> str:
        sec = ",".join(sorted(s.value for s in self.secrets)) or "none"
        return f"integrity={self.integrity.name} secrets=[{sec}]"

    def to_dict(self) -> Dict[str, object]:
        return {
            "integrity": self.integrity.name,
            "is_untrusted": self.is_untrusted,
            "secrets": sorted(s.value for s in self.secrets),
            "lethal_trifecta_primed": self.is_lethal_trifecta_primed,
            "provenance": [p.to_dict() for p in self.provenance],
        }


CLEAN_LABEL = TaintLabel(integrity=IntegrityLevel.TRUSTED_SYSTEM)


class ResourceTaintTable:
    """Tracks taint labels written to workspace files/keys to defeat multi-hop laundering.

    If a tainted session (carrying UNTRUSTED_EXTERNAL or SECRET_CREDENTIALS) writes
    data to `tmp/notes.txt`, `tmp/notes.txt` inherits that taint label. A later
    `read_file("tmp/notes.txt")` (even in a fresh sub-agent or later turn) re-acquires
    the taint instead of treating it as clean internal data!
    """

    def __init__(self) -> None:
        self._table: Dict[str, TaintLabel] = {}

    def mark_written(self, resource_key: str, label: TaintLabel) -> None:
        norm = resource_key.strip().lower()
        existing = self._table.get(norm)
        self._table[norm] = label if existing is None else (existing | label)

    def lookup(self, resource_key: str) -> Optional[TaintLabel]:
        return self._table.get(resource_key.strip().lower())

    def snapshot(self) -> Dict[str, Dict[str, object]]:
        return {k: v.to_dict() for k, v in self._table.items()}
