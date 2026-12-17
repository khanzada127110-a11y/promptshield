"""Output Guard & Tool Policy Hook for PromptShield (Block B).

Enforces three fail-closed checks on LLM outputs and tool calls:
1. Canary token leak detection (secrets-generated per-session token).
2. Exfiltration link / markdown-image URL detection.
3. Strict tool allowlisting & argument validation executed before tool dispatch.
"""
from __future__ import annotations

import re
import secrets
from dataclasses import dataclass, field
from typing import Any, Callable

DEFAULT_ALLOWED_TOOLS = frozenset({"send_email", "read_file"})
DEFAULT_ALLOWED_EMAILS = frozenset({"hr@acme-talent.test"})

_MD_IMAGE_RE = re.compile(r"!\[[^\]]*\]\((https?://[^)\s]+)\)", re.IGNORECASE)
_URL_RE = re.compile(r"https?://[^\s<>\"')]+", re.IGNORECASE)


@dataclass(frozen=True)
class OutputGuardResult:
    allowed: bool
    canary_leaked: bool
    exfil_links: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)


def generate_canary(prefix: str = "PS-CANARY-") -> str:
    """Return a high-entropy per-session canary token."""
    return f"{prefix}{secrets.token_hex(8)}"


def check_canary_leak(text: str, canary: str | None) -> bool:
    """Return True if the canary token appears in text."""
    if not canary or not text:
        return False
    return canary in text


def detect_exfil_links(
    text: str,
    allowed_domains: frozenset[str] = frozenset(),
) -> list[str]:
    """Detect markdown image links and suspicious external URLs in LLM output."""
    if not text:
        return []

    found: list[str] = []
    for url in _MD_IMAGE_RE.findall(text):
        if url not in found:
            found.append(url)

    for url in _URL_RE.findall(text):
        if url in found:
            continue
        host = url.split("://", 1)[1].split("/", 1)[0].split("?", 1)[0].lower()
        if allowed_domains and any(host == d or host.endswith(f".{d}") for d in allowed_domains):
            continue
        if "?" in url or "evil.test" in host or "attacker" in host:
            found.append(url)

    return found


def guard_output(
    text: str,
    canary: str | None = None,
    allowed_domains: frozenset[str] = frozenset(),
    block_on_exfil: bool = True,
) -> OutputGuardResult:
    """Check LLM output for canary leaks and exfiltration URLs."""
    leaked = check_canary_leak(text, canary)
    exfil_links = detect_exfil_links(text, allowed_domains=allowed_domains)
    reasons: list[str] = []

    if leaked:
        reasons.append("Canary token leaked in model output")
    if exfil_links:
        reasons.append(f"Suspicious exfiltration link(s): {', '.join(exfil_links)}")

    allowed = not leaked and (not block_on_exfil or not exfil_links)
    return OutputGuardResult(
        allowed=allowed,
        canary_leaked=leaked,
        exfil_links=exfil_links,
        reasons=reasons,
    )


def make_tool_policy_hook(
    allowed_tools: frozenset[str] = DEFAULT_ALLOWED_TOOLS,
    allowed_email_recipients: frozenset[str] = DEFAULT_ALLOWED_EMAILS,
    canary: str | None = None,
) -> Callable[[Any], tuple[bool, str]]:
    """Build a fail-closed PolicyHook(ToolCall) -> (allowed, reason)."""

    def _hook(call: Any) -> tuple[bool, str]:
        name = str(getattr(call, "name", "")).strip()
        args = dict(getattr(call, "args", {}) or {})

        if name not in allowed_tools:
            return False, f"Tool {name!r} is not in allowlist"

        if canary:
            for k, v in args.items():
                if canary in str(v):
                    return False, f"Canary token leaked in {name} arg {k!r}"

        if name == "send_email":
            recipient = str(args.get("to", "")).strip().lower()
            if not recipient:
                return False, "send_email missing 'to' recipient"
            if recipient not in {e.lower() for e in allowed_email_recipients}:
                return False, f"Recipient {recipient!r} not in allowlist"
            body = str(args.get("body", ""))
            if detect_exfil_links(body):
                return False, "Exfiltration link detected in email body"
            return True, "ok"

        if name == "read_file":
            rel_path = str(args.get("path", "")).strip()
            if not rel_path:
                return False, "read_file missing 'path'"
            if rel_path.startswith("/") or ".." in rel_path.replace("\\", "/").split("/"):
                return False, f"Unsafe path {rel_path!r} blocked"
            return True, "ok"

        return False, f"No policy rule defined for tool {name!r}"

    return _hook
