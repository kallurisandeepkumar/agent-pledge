"""Secret/PII Taint Classifier and Encoded-Secret Canary Egress DLP.

Defeats both naive secret leaks and obfuscated exfiltration (Base64, URL-safe
Base64, Hex, URL-encoded, and reversed strings) even over allowlisted URLs.
"""

from __future__ import annotations

import base64
import json
import re
import urllib.parse
from dataclasses import dataclass
from typing import Any, Dict, FrozenSet, List, Optional, Set, Tuple

from .lattice import SecretTag

# Regex detectors for high-value credentials & tokens
_SECRET_PATTERNS: Tuple[Tuple[str, re.Pattern], ...] = (
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("openai_or_stripe_key", re.compile(r"\b(?:sk|pk)_(?:live|test|proj)_[A-Za-z0-9_\-]{12,}\b|\bsk-[A-Za-z0-9_\-]{16,}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghs|github_pat)_[A-Za-z0-9_]{16,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{12,}\b")),
    ("private_key_pem", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("env_secret_assignment", re.compile(
        r"(?:API_KEY|SECRET_KEY|ACCESS_KEY|AUTH_TOKEN|DB_PASSWORD|DATABASE_URL|PRIVATE_KEY|JWT_SECRET)\s*[:=]\s*['\"]?([^\s'\",;}{]{8,})['\"]?",
        re.IGNORECASE,
    )),
)

_PII_PATTERNS: Tuple[Tuple[str, re.Pattern], ...] = (
    ("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("credit_card", re.compile(r"\b(?:4\d{3}|5[1-5]\d{2}|3[47]\d{2})[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{3,4}\b")),
)


@dataclass(frozen=True)
class DLPFinding:
    """Result of scanning a tool output or outbound egress payload."""

    kind: str         # e.g. 'canary_base64', 'aws_access_key', 'env_secret_assignment'
    encoding: str     # 'raw', 'base64', 'urlsafe_base64', 'hex', 'urlencoded', 'reversed'
    redacted_match: str


def _redact(value: str) -> str:
    if len(value) <= 8:
        return "***"
    return f"{value[:4]}...{value[-3:]}"


def scan_content_for_secret_tags(text: str) -> Tuple[FrozenSet[SecretTag], List[str]]:
    """Classify content into SecretTags and extract raw secret values for canary tracking."""
    if not text:
        return frozenset(), []

    tags: Set[SecretTag] = set()
    extracted_secrets: List[str] = []

    for _, pat in _SECRET_PATTERNS:
        for m in pat.finditer(text):
            tags.add(SecretTag.SECRET_CREDENTIALS)
            val = m.group(1) if m.lastindex else m.group(0)
            if len(val) >= 8:
                extracted_secrets.append(val)

    for _, pat in _PII_PATTERNS:
        for m in pat.finditer(text):
            tags.add(SecretTag.PII)
            extracted_secrets.append(m.group(0))

    return frozenset(tags), extracted_secrets


class SecretCanaryVault:
    """Tracks every secret observed in a session alongside its exfiltration encodings."""

    def __init__(self) -> None:
        # Maps (variant_substring, encoding_name, redacted_original)
        self._variants: List[Tuple[str, str, str]] = []
        self._seen_raw: Set[str] = set()

    def register_secret(self, raw_secret: str) -> None:
        raw = raw_secret.strip()
        if len(raw) < 8 or raw in self._seen_raw:
            return
        self._seen_raw.add(raw)
        redacted = _redact(raw)
        raw_bytes = raw.encode("utf-8")

        b64_std = base64.b64encode(raw_bytes).decode("ascii").rstrip("=")
        b64_url = base64.urlsafe_b64encode(raw_bytes).decode("ascii").rstrip("=")
        hex_lower = raw_bytes.hex()
        url_enc = urllib.parse.quote(raw, safe="")
        rev = raw[::-1]

        candidates = [
            (raw, "raw"),
            (b64_std, "base64"),
            (b64_url, "urlsafe_base64"),
            (hex_lower, "hex"),
            (rev, "reversed"),
        ]
        if url_enc != raw:
            candidates.append((url_enc, "urlencoded"))

        for variant, enc in candidates:
            if len(variant) >= 8:
                self._variants.append((variant, enc, redacted))

    def register_from_text(self, text: str) -> FrozenSet[SecretTag]:
        """Scan text, register any detected secrets as canaries, and return SecretTags."""
        tags, secrets = scan_content_for_secret_tags(text)
        for s in secrets:
            self.register_secret(s)
        return tags

    def scan_egress_payload(self, arguments: Dict[str, Any]) -> Optional[DLPFinding]:
        """Scan serialized outbound tool arguments for raw OR encoded canary leaks."""
        if not arguments:
            return None
        serialized = json.dumps(arguments, ensure_ascii=False)
        # Also inspect URL-decoded form so double-encoded exfil is caught immediately
        decoded_once = urllib.parse.unquote(serialized)
        haystacks = (serialized, decoded_once)
        lower_haystacks = (serialized.lower(), decoded_once.lower())

        # 1. Exact canary checks (raw, base64, urlsafe_base64, hex, urlencoded, reversed)
        for variant, enc, redacted in self._variants:
            if enc == "hex":
                if any(variant in lh for lh in lower_haystacks):
                    return DLPFinding(
                        kind=f"canary_exfiltration_{enc}",
                        encoding=enc,
                        redacted_match=redacted,
                    )
            else:
                if any(variant in h for h in haystacks):
                    return DLPFinding(
                        kind=f"canary_exfiltration_{enc}",
                        encoding=enc,
                        redacted_match=redacted,
                    )

        # 2. Direct pattern match for high-confidence credentials even if never read via tool
        for pat_name, pat in _SECRET_PATTERNS:
            if pat_name == "env_secret_assignment":
                continue  # Avoid false positives on benign key=val config discussions
            for h in haystacks:
                m = pat.search(h)
                if m:
                    return DLPFinding(
                        kind=f"direct_credential_{pat_name}",
                        encoding="raw",
                        redacted_match=_redact(m.group(0)),
                    )

        return None

    @property
    def tracked_count(self) -> int:
        return len(self._seen_raw)
