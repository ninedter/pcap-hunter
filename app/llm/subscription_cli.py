"""Run a vendor's own CLI, signed in with the analyst's subscription, as a text-only report writer.

Consumer subscriptions (Claude Pro/Max, ChatGPT Plus/Pro) have no programmatic API.
The supported path is the vendor's unmodified CLI that the analyst signed in to
themselves: Claude Code (``claude -p``) and Codex (``codex exec``). This module
builds the locked-down command line, runs it, and returns the report text.

pcap-hunter never reads, stores or forwards subscription credentials; the CLI
uses its own login. The prompt carries attacker-influenced strings from the
capture, so every CLI tool (shell, file edits, web, MCP, plugins) is disabled and
the CLI runs in an empty temporary directory with a scrubbed environment.

STDLIB ONLY: the host-side bridge (``python3 -m app.llm.subscription_bridge``)
imports this module with a bare system Python that has no project dependencies.
"""

from __future__ import annotations

import re

# CLI provider ids (the bridge protocol uses these, not the app's provider ids).
CLI_CLAUDE = "claude"
CLI_CODEX = "codex"
CLI_PROVIDERS = (CLI_CLAUDE, CLI_CODEX)

# App provider id -> CLI provider id.
CLI_FOR_PROVIDER = {"anthropic": CLI_CLAUDE, "openai": CLI_CODEX}

# Human-facing labels.
CLI_LABELS = {CLI_CLAUDE: "Claude Code", CLI_CODEX: "Codex"}

# Model aliases Claude Code resolves to the latest model of each family.
# A blank model means "the CLI's own default".
CLAUDE_MODEL_ALIASES = ("opus", "sonnet", "fable")

# Environment overrides for the CLI binaries (default: found on PATH).
CLAUDE_BIN_ENV = "PCAP_HUNTER_CLAUDE_BIN"
CODEX_BIN_ENV = "PCAP_HUNTER_CODEX_BIN"

SUBSCRIPTION_TIMEOUT_SECONDS = 900.0  # one full single-shot report
STATUS_TIMEOUT_SECONDS = 20.0  # version + login checks

# Host-side bridge (Docker containers cannot reach the host's signed-in CLIs).
BRIDGE_HOST_DEFAULT = "127.0.0.1"
BRIDGE_PORT_DEFAULT = 8765
# Relative to the repo root on the host == /app/data/... inside the container (data/ bind mount).
BRIDGE_TOKEN_FILE_DEFAULT = "data/.subscription-bridge-token"
BRIDGE_MAX_BODY_BYTES = 16 * 1024 * 1024

# Error kinds carried by SubscriptionCliError.kind.
ERR_NOT_INSTALLED = "not_installed"
ERR_NOT_LOGGED_IN = "not_logged_in"
ERR_TIMEOUT = "timeout"
ERR_INVALID_REQUEST = "invalid_request"
ERR_FAILED = "failed"
ERR_BRIDGE_UNAVAILABLE = "bridge_unavailable"
ERR_BRIDGE_UNAUTHORIZED = "bridge_unauthorized"
ERROR_KINDS = (
    ERR_NOT_INSTALLED,
    ERR_NOT_LOGGED_IN,
    ERR_TIMEOUT,
    ERR_INVALID_REQUEST,
    ERR_FAILED,
    ERR_BRIDGE_UNAVAILABLE,
    ERR_BRIDGE_UNAUTHORIZED,
)

# Never starts with "-" so a model value can't be parsed as a CLI flag.
_MODEL_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/\[\]-]{0,99}")


class SubscriptionCliError(Exception):
    """A subscription CLI run failed. ``message`` is safe to show the analyst (no secrets, bounded)."""

    def __init__(self, kind: str, message: str) -> None:
        super().__init__(message)
        self.kind = kind if kind in ERROR_KINDS else ERR_FAILED
        self.message = message[:500]


def validate_model(model: str | None) -> str:
    """Return the stripped model name; blank means the CLI default.

    Raises:
        SubscriptionCliError: ``invalid_request`` when the value could be read as a
            flag or contains characters a model name never has.
    """
    value = str(model or "").strip()
    if value and not _MODEL_RE.fullmatch(value):
        raise SubscriptionCliError(ERR_INVALID_REQUEST, "Model names may use letters, digits and . _ : / [ ] -")
    return value


def run_subscription_cli(
    cli: str,
    *,
    system_prompt: str,
    prompt: str,
    model: str = "",
    timeout: float = SUBSCRIPTION_TIMEOUT_SECONDS,
) -> str:
    """Run one locked-down, text-only CLI turn and return the model's final text.

    Implemented in Task 1 of docs/superpowers/plans/2026-11-30-llm-subscription-auth.md.
    """
    raise NotImplementedError


def cli_status(cli: str, *, timeout: float = STATUS_TIMEOUT_SECONDS) -> dict:
    """Report whether ``cli`` is installed and signed in with a subscription.

    Implemented in Task 1 of docs/superpowers/plans/2026-11-30-llm-subscription-auth.md.
    """
    raise NotImplementedError
