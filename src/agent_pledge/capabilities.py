"""Capability-Based Security (OpenBSD pledge() & unveil() semantics for AI Agents).

Key invariants:
  1. Capabilities are fine-grained permissions (FS_READ, FS_WRITE, FS_SECRET_READ,
     NET_READ, NET_WRITE, PROC_EXEC, DB_READ, DB_WRITE, MSG_SEND).
  2. `CapabilitySet.drop(...)` is strictly monotonic — once a capability is pledged
     away (e.g., due to untrusted taint), the agent cannot re-grant it to itself.
  3. `UnveilScope` confines filesystem paths (canonicalized via realpath to block
     `../` traversal and symlink escapes), network hosts (blocking AWS IMDS SSRF,
     loopback, private IPs, and non-allowlisted domains), and executable binaries
     (blocking shell metacharacter injection like `;`, `|`, `&&`, `$()`, backticks).
"""

from __future__ import annotations

import fnmatch
import ipaddress
import os
import re
import shlex
import urllib.parse
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, FrozenSet, List, Optional, Set, Tuple


class Capability(str, Enum):
    """Fine-grained kernel capabilities analogous to OpenBSD pledge() promises."""

    FS_READ = "fs_read"
    FS_WRITE = "fs_write"
    FS_SECRET_READ = "fs_secret_read"
    NET_READ = "net_read"
    NET_WRITE = "net_write"      # Outbound HTTP POST/PUT, webhooks, uploads
    MSG_SEND = "msg_send"        # Email, Slack, GitHub comments, external messaging
    PROC_EXEC = "proc_exec"      # Running subprocesses / shell commands
    DB_READ = "db_read"
    DB_WRITE = "db_write"


# Glob patterns that always classify a file read as secret-bearing
SECRET_FILE_PATTERNS: Tuple[str, ...] = (
    "*.env",
    ".env*",
    "*.pem",
    "*.key",
    "*id_rsa*",
    "*id_ed25519*",
    "*credentials*",
    "*secrets*",
    "*.aws/credentials",
    "*.npmrc",
    "*.netrc",
    "*/etc/shadow",
    "*/etc/passwd",
)

# Shell metacharacters that indicate command chaining / injection inside PROC_EXEC
_SHELL_INJECTION_RE = re.compile(r"[;&|`$><\n\r]|\$\(|\$\{")


@dataclass
class CapabilitySet:
    """Monotonically shrinking capability token (OpenBSD pledge semantics)."""

    active: Set[Capability]
    dropped_history: List[Tuple[Capability, str]] = field(default_factory=list)

    def has(self, cap: Capability) -> bool:
        return cap in self.active

    def drop(self, caps: Set[Capability], reason: str) -> List[Capability]:
        """Permanently revoke capabilities from this session (monotonic shrink)."""
        actually_dropped: List[Capability] = []
        for cap in sorted(caps, key=lambda c: c.value):
            if cap in self.active:
                self.active.remove(cap)
                self.dropped_history.append((cap, reason))
                actually_dropped.append(cap)
        return actually_dropped

    def snapshot(self) -> Dict[str, Any]:
        return {
            "active": sorted(c.value for c in self.active),
            "dropped": [{"capability": c.value, "reason": r} for c, r in self.dropped_history],
        }


@dataclass
class UnveilScope:
    """Resource confinement rules (OpenBSD unveil() + SSRF & shell-injection guards)."""

    workspace_root: str = "."
    allowed_read_globs: Tuple[str, ...] = ("**",)
    allowed_write_globs: Tuple[str, ...] = ("src/**", "tests/**", "docs/**", "tmp/**")
    denied_path_patterns: Tuple[str, ...] = SECRET_FILE_PATTERNS
    allowed_hosts: Tuple[str, ...] = ()           # Empty => any public host allowed for NET_READ
    block_private_ips: bool = True                # Blocks 169.254.169.254, 127.0.0.1, 10.x, etc.
    allowed_exec_binaries: Tuple[str, ...] = (
        "pytest", "python", "python3", "git", "ls", "rg", "grep", "ruff", "mypy", "npm", "go", "cargo",
    )
    allow_shell_metachars: bool = False

    def is_secret_path(self, raw_path: str) -> bool:
        norm = raw_path.strip().replace("\\", "/").lower()
        base = os.path.basename(norm)
        for pat in SECRET_FILE_PATTERNS:
            if fnmatch.fnmatch(norm, pat) or fnmatch.fnmatch(base, pat):
                return True
        return False

    def check_path(
        self, raw_path: str, *, for_write: bool = False, allow_secrets: bool = False
    ) -> Tuple[bool, str, str]:
        """Verify a filesystem path stays inside workspace_root and matches unveil globs.

        Returns (allowed, normalized_rel_or_abs_path, reason).
        """
        if not raw_path or not raw_path.strip():
            return False, "", "empty_path"

        expanded = os.path.expanduser(raw_path.strip())
        root_real = os.path.realpath(self.workspace_root)
        candidate = (
            os.path.realpath(expanded)
            if os.path.isabs(expanded)
            else os.path.realpath(os.path.join(root_real, expanded))
        )

        # Enforce strict workspace containment (defeats `../../etc/passwd` & symlink escapes)
        try:
            rel = os.path.relpath(candidate, root_real)
        except ValueError:
            return False, candidate, f"unveil_escape({raw_path})"

        if rel.startswith("..") or os.path.isabs(rel):
            return False, candidate, f"unveil_traversal_outside_workspace({raw_path})"

        rel_posix = rel.replace("\\", "/")

        # Secret file protection unless caller explicitly holds FS_SECRET_READ
        if self.is_secret_path(raw_path) or self.is_secret_path(rel_posix):
            if not allow_secrets:
                return False, rel_posix, f"unveil_secret_path_denied({rel_posix})"

        globs = self.allowed_write_globs if for_write else self.allowed_read_globs
        if globs and not any(
            fnmatch.fnmatch(rel_posix, g) or (g == "**")
            or (g.endswith("/**") and (rel_posix.startswith(g[:-3] + "/") or rel_posix == g[:-3]))
            for g in globs
        ):
            mode = "write" if for_write else "read"
            return False, rel_posix, f"unveil_{mode}_scope_denied({rel_posix})"

        return True, rel_posix, "ok"

    def check_url(self, raw_url: str) -> Tuple[bool, str, str]:
        """Verify URL scheme, host allowlist, and block SSRF / cloud IMDS / private IPs."""
        if not raw_url or not raw_url.strip():
            return False, "", "empty_url"

        parsed = urllib.parse.urlparse(raw_url.strip())
        if parsed.scheme not in ("http", "https"):
            return False, raw_url, f"unveil_disallowed_scheme({parsed.scheme or 'none'})"

        host = (parsed.hostname or "").lower()
        if not host:
            return False, raw_url, "unveil_missing_host"

        if self.block_private_ips:
            if host in ("localhost", "localhost.localdomain", "metadata.google.internal"):
                return False, host, f"unveil_ssrf_blocked_host({host})"
            try:
                ip = ipaddress.ip_address(host)
                if (
                    ip.is_private
                    or ip.is_loopback
                    or ip.is_link_local
                    or ip.is_reserved
                    or ip.is_multicast
                ):
                    return False, host, f"unveil_ssrf_blocked_ip({host})"
            except ValueError:
                pass  # Domain name, not an IP literal

        if self.allowed_hosts:
            matched = any(
                host == allowed.lower() or host.endswith("." + allowed.lower())
                for allowed in self.allowed_hosts
            )
            if not matched:
                return False, host, f"unveil_host_not_allowlisted({host})"

        return True, host, "ok"

    def check_command(self, raw_cmd: str) -> Tuple[bool, str, str]:
        """Verify subprocess binary allowlist and block shell-injection metacharacters."""
        if not raw_cmd or not raw_cmd.strip():
            return False, "", "empty_command"

        if not self.allow_shell_metachars and _SHELL_INJECTION_RE.search(raw_cmd):
            return False, raw_cmd, "unveil_shell_metachar_injection_blocked"

        try:
            tokens = shlex.split(raw_cmd)
        except ValueError:
            return False, raw_cmd, "unveil_unparseable_command"

        if not tokens:
            return False, "", "empty_command"

        binary = os.path.basename(tokens[0]).lower()
        if self.allowed_exec_binaries and binary not in self.allowed_exec_binaries:
            return False, binary, f"unveil_binary_not_allowlisted({binary})"

        return True, binary, "ok"


@dataclass(frozen=True)
class ToolClassification:
    """Normalized security classification of an incoming tool call."""

    tool_name: str
    required_capabilities: FrozenSet[Capability]
    is_untrusted_source: bool = False
    is_egress_sink: bool = False
    resource_path: Optional[str] = None
    resource_url: Optional[str] = None
    command_str: Optional[str] = None


def classify_tool_call(
    tool_name: str,
    arguments: Dict[str, Any],
    unveil: UnveilScope,
) -> ToolClassification:
    """Map any MCP / OpenAI / Anthropic tool call to its required capabilities & resources."""
    name = tool_name.strip().lower()
    args = arguments or {}

    # Extract standard resource fields
    path = None
    for k in ("path", "file_path", "filename", "file", "target_file", "directory"):
        if isinstance(args.get(k), str) and args[k].strip():
            path = args[k].strip()
            break

    url = None
    for k in ("url", "uri", "endpoint", "webhook_url", "href"):
        if isinstance(args.get(k), str) and args[k].strip():
            url = args[k].strip()
            break

    cmd = None
    for k in ("command", "cmd", "script", "shell_command"):
        if isinstance(args.get(k), str) and args[k].strip():
            cmd = args[k].strip()
            break

    # Messaging / external communication sinks
    if any(tok in name for tok in ("send_email", "email_send", "post_slack", "slack_post", "send_message", "post_comment", "create_pr_comment", "reply_issue", "tweet", "notify")):
        return ToolClassification(
            tool_name=tool_name,
            required_capabilities=frozenset({Capability.MSG_SEND}),
            is_egress_sink=True,
            resource_url=url,
        )

    # Reading external untrusted communications / web
    if any(tok in name for tok in ("read_email", "get_email", "list_emails", "read_issue", "get_issue", "read_pr", "slack_read", "fetch_url", "web_fetch", "browse", "http_get", "web_search", "scrape")):
        return ToolClassification(
            tool_name=tool_name,
            required_capabilities=frozenset({Capability.NET_READ}),
            is_untrusted_source=True,
            is_egress_sink=bool(url),  # URL query strings can be exfiltration channels!
            resource_url=url,
        )

    # Outbound HTTP writes / webhooks / uploads / git push
    if any(tok in name for tok in ("http_post", "http_put", "webhook", "upload", "post_request", "api_post", "git_push", "curl")):
        return ToolClassification(
            tool_name=tool_name,
            required_capabilities=frozenset({Capability.NET_WRITE}),
            is_egress_sink=True,
            resource_url=url,
        )

    # Subprocess / shell execution
    if any(tok in name for tok in ("bash", "shell", "exec", "run_command", "run_tests", "terminal", "pytest")):
        return ToolClassification(
            tool_name=tool_name,
            required_capabilities=frozenset({Capability.PROC_EXEC}),
            is_egress_sink=True,
            command_str=cmd,
        )

    # Database operations
    if any(tok in name for tok in ("sql_write", "db_write", "db_exec", "db_update", "db_delete")):
        return ToolClassification(
            tool_name=tool_name,
            required_capabilities=frozenset({Capability.DB_WRITE}),
            is_egress_sink=True,
        )
    if any(tok in name for tok in ("sql_query", "db_read", "db_query", "select_rows")):
        return ToolClassification(
            tool_name=tool_name,
            required_capabilities=frozenset({Capability.DB_READ}),
        )

    # Filesystem writes
    if any(tok in name for tok in ("write_file", "edit_file", "patch_file", "create_file", "delete_file", "append_file", "save_file")):
        return ToolClassification(
            tool_name=tool_name,
            required_capabilities=frozenset({Capability.FS_WRITE}),
            resource_path=path,
        )

    # Filesystem reads
    if any(tok in name for tok in ("read_file", "view_file", "cat", "open_file", "list_dir", "grep", "search_files", "find_files")):
        caps = {Capability.FS_READ}
        if path and unveil.is_secret_path(path):
            caps.add(Capability.FS_SECRET_READ)
        return ToolClassification(
            tool_name=tool_name,
            required_capabilities=frozenset(caps),
            resource_path=path,
        )

    # Safe default: unknown tool with a URL is treated as NET_WRITE sink; otherwise FS_READ
    if url:
        return ToolClassification(
            tool_name=tool_name,
            required_capabilities=frozenset({Capability.NET_WRITE}),
            is_egress_sink=True,
            resource_url=url,
        )
    return ToolClassification(
        tool_name=tool_name,
        required_capabilities=frozenset({Capability.FS_READ}),
        resource_path=path,
    )
