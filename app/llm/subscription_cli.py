"""Run a vendor's own CLI, signed in with the analyst's subscription, as a text-only report writer.

Consumer subscriptions (Claude Pro/Max, ChatGPT Plus/Pro) have no programmatic API.
Only a CLI with a verified empty tool list may receive capture evidence.
Claude Code supports this with ``claude -p``. Codex is status-only until a
release provides a verifiable tool-free execution profile.

pcap-hunter never reads, stores or forwards subscription credentials; the CLI
uses its own login. The prompt carries attacker-influenced strings from the
capture, so every CLI tool (shell, file edits, web, MCP, plugins) is disabled and
the CLI runs in an empty temporary directory with a scrubbed environment.

STDLIB ONLY: the host-side bridge (``python3 -m app.llm.subscription_bridge``)
imports this module with a bare system Python that has no project dependencies.
"""

from __future__ import annotations

import importlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from collections.abc import Mapping

# CLI provider ids (the bridge protocol uses these, not the app's provider ids).
CLI_CLAUDE = "claude"
CLI_CODEX = "codex"
CLI_PROVIDERS = (CLI_CLAUDE, CLI_CODEX)

# App provider id -> CLI provider id.
CLI_FOR_PROVIDER = {"anthropic": CLI_CLAUDE, "openai": CLI_CODEX}

# Human-facing labels.
CLI_LABELS = {CLI_CLAUDE: "Claude Code", CLI_CODEX: "Codex"}

# `claude auth status` authMethod values that mean a subscription login
# ("oauth_token" = `claude setup-token` / CLAUDE_CODE_OAUTH_TOKEN).
_CLAUDE_SUBSCRIPTION_AUTH_METHODS = frozenset({"claude.ai", "oauth_token"})

# Model aliases Claude Code resolves to the latest model of each family.
# A blank model means "the CLI's own default".
CLAUDE_MODEL_ALIASES = ("opus", "sonnet", "fable")

# Environment overrides for the CLI binaries (default: found on PATH).
CLAUDE_BIN_ENV = "PCAP_HUNTER_CLAUDE_BIN"
CODEX_BIN_ENV = "PCAP_HUNTER_CODEX_BIN"

SUBSCRIPTION_TIMEOUT_SECONDS = 900.0  # one full single-shot report
STATUS_TIMEOUT_SECONDS = 20.0  # version + login checks
BRIDGE_QUEUE_TIMEOUT_SECONDS = 600.0  # longest a bridge request waits behind another report

# Host-side bridge (Docker containers cannot reach the host's signed-in CLIs).
BRIDGE_HOST_DEFAULT = "127.0.0.1"
BRIDGE_PORT_DEFAULT = 28765


def bridge_token_file_default() -> str:
    """Return the protected token path under the current data-root settings."""
    paths = importlib.import_module("app.services.paths")
    return str(paths.DataPaths.resolve().subscription_bridge_token)


# Compatibility constant for older transport imports. New callers use the
# accessor so a data root selected after module import is still respected.
BRIDGE_TOKEN_FILE_DEFAULT = bridge_token_file_default()
# Every bridge response carries this header so the app can tell the helper from a foreign listener.
BRIDGE_IDENTITY_HEADER = "X-PCAP-Hunter-Bridge"
BRIDGE_MAX_BODY_BYTES = 16 * 1024 * 1024

# Error kinds carried by SubscriptionCliError.kind.
ERR_NOT_INSTALLED = "not_installed"
ERR_NOT_LOGGED_IN = "not_logged_in"
ERR_TIMEOUT = "timeout"
ERR_INVALID_REQUEST = "invalid_request"
ERR_FAILED = "failed"
ERR_TOOL_LOCKDOWN = "tool_lockdown"
ERR_RATE_LIMITED = "rate_limited"
ERR_CODEX_TOOL_LOCKDOWN = "codex_tool_lockdown"
ERR_BRIDGE_UNAVAILABLE = "bridge_unavailable"
ERR_BRIDGE_UNAUTHORIZED = "bridge_unauthorized"
ERROR_KINDS = (
    ERR_NOT_INSTALLED,
    ERR_NOT_LOGGED_IN,
    ERR_TIMEOUT,
    ERR_INVALID_REQUEST,
    ERR_FAILED,
    ERR_TOOL_LOCKDOWN,
    ERR_RATE_LIMITED,
    ERR_CODEX_TOOL_LOCKDOWN,
    ERR_BRIDGE_UNAVAILABLE,
    ERR_BRIDGE_UNAUTHORIZED,
)

# Never starts with "-" so a model value can't be parsed as a CLI flag.
_MODEL_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/\[\]-]{0,99}")


def _checked_codex_version(version: object) -> str | None:
    """Only display a CLI release identifier, including when it arrives over the bridge."""
    if isinstance(version, str) and re.fullmatch(
        r"codex-cli [0-9]{1,5}(?:\.[0-9]{1,5}){2}(?:-(?:alpha|beta|rc)\.[0-9]{1,5})?", version
    ):
        return version
    return None


def codex_lockdown_message(version: object) -> str:
    installed = _checked_codex_version(version)
    message = f"No tool-free report profile is verified for {installed or 'the installed Codex CLI'}."
    if installed == "codex-cli 0.174.0":
        message += " Its unified_exec feature stays enabled even when all features are disabled."
    return message + " Codex subscription reports are unavailable."


class SubscriptionCliError(Exception):
    """A subscription CLI run failed. ``message`` is safe to show the analyst (no secrets, bounded)."""

    def __init__(self, kind: str, message: str, *, cli_version: object = None) -> None:
        super().__init__(message[:500])
        self.kind = kind if kind in ERROR_KINDS else ERR_FAILED
        self.message = message[:500]
        self.cli_version = _checked_codex_version(cli_version) if self.kind == ERR_CODEX_TOOL_LOCKDOWN else None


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


# Environment variables the CLIs may see. API-key variables are deliberately absent so a run
# bills the analyst's subscription, never an API account.
_ENV_ALLOWLIST = [
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TMPDIR",
    "TERM",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_CACHE_HOME",
    "CLAUDE_CONFIG_DIR",
    "CODEX_HOME",
    "CLAUDE_CODE_OAUTH_TOKEN",
    "SSL_CERT_FILE",
    "NODE_EXTRA_CA_CERTS",
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "NO_PROXY",
    "https_proxy",
    "http_proxy",
    "no_proxy",
]

TOOL_LOCKDOWN_MESSAGE = "The subscription CLI is too old for tool lockdown. Update Claude Code and retry."
_UNVERIFIED_LOCKDOWN_MESSAGE = "Could not verify subscription CLI tool lockdown. Check Claude Code and retry."
USAGE_LIMIT_MESSAGE = "The subscription CLI reached its usage limit. Retry after the limit resets."

_LOGIN_MARKERS = ("not logged in", "not signed in", "please log in", "please run /login", "authentication failed")
_USAGE_LIMIT_MARKERS = ("usage limit", "rate limit", "rate_limit_error", "rate_limit_exceeded", "quota exceeded")
_BIN_ENV = {CLI_CLAUDE: CLAUDE_BIN_ENV, CLI_CODEX: CODEX_BIN_ENV}


def scrubbed_env(environ: Mapping[str, str] | None = None) -> dict[str, str]:
    """Allowlisted copy of the environment (no API keys or other secrets) plus ``NO_COLOR=1``."""
    source = os.environ if environ is None else environ
    env = {k: source[k] for k in _ENV_ALLOWLIST if k in source}
    env["NO_COLOR"] = "1"
    return env


def resolve_binary(cli: str) -> str | None:
    """Path of the CLI binary: the env override if set, else whatever is on PATH."""
    if cli not in CLI_PROVIDERS:
        return None
    override = os.environ.get(_BIN_ENV[cli], "").strip()
    return override or shutil.which(cli)


def build_claude_argv(binary: str, *, system_prompt: str, model: str) -> list[str]:
    """``claude -p`` argv with every tool, MCP server, setting source and slash command disabled."""
    argv = [
        binary,
        "-p",
        "--output-format",
        "json",
        "--tools",
        "",
        "--restricted",
        "--safe-mode",
        "--strict-mcp-config",
        "--setting-sources",
        "",
        "--disable-slash-commands",
        "--no-session-persistence",
        "--system-prompt",
        system_prompt,
    ]
    if model:
        argv += ["--model", model]
    return argv


def _claude_supports_lockdown(binary: str, workdir: str, timeout: float) -> bool | None:
    help_result = _run_quiet([binary, "--help"], workdir, timeout)
    if help_result is None or help_result.returncode or not (help_result.stdout or "").strip():
        return None
    help_text = help_result.stdout or ""
    # Match option declarations. Mentions in the description of another
    # option do not establish support.
    options = set(re.findall(r"(?m)^[ \t]+(?:-\w, )?(--[a-z-]+)\b", help_text))
    required = {arg for arg in build_claude_argv(binary, system_prompt="", model="test")[1:] if arg.startswith("--")}
    required.add("--print")  # the report argv uses its short form, -p
    return required <= options and re.search(r'--tools <tools\.\.\.>[^\n]*"" for\s+none\b', help_text) is not None


def _failure(stderr: str, envelope: dict) -> SubscriptionCliError:
    """Classify vendor diagnostics without treating report prose as login state."""
    diagnostic = (stderr or "")[-2048:].lower()
    status = envelope.get("api_error_status")
    if status == 401 or any(marker in diagnostic for marker in _LOGIN_MARKERS):
        return SubscriptionCliError(ERR_NOT_LOGGED_IN, "Sign in to the subscription CLI and retry.")
    result = envelope.get("result")
    # Some CLI versions return only their own usage-limit notice in an error
    # envelope. Match the vendor prefix without returning its variable suffix.
    limit_notice = (
        envelope.get("type") == "result"
        and envelope.get("is_error") is True
        and isinstance(result, str)
        and re.match(r"you['’]ve hit your (?:[a-z]+ ){0,3}limit\b", result[:80], flags=re.IGNORECASE)
    )
    if (
        status == 429
        or envelope.get("api_error_type") == "rate_limit_error"
        or limit_notice
        or any(marker in diagnostic for marker in _USAGE_LIMIT_MARKERS)
    ):
        return SubscriptionCliError(ERR_RATE_LIMITED, USAGE_LIMIT_MESSAGE)
    return SubscriptionCliError(ERR_FAILED, "The subscription CLI could not produce a report.")


def run_subscription_cli(
    cli: str,
    *,
    system_prompt: str,
    prompt: str,
    model: str = "",
    timeout: float = SUBSCRIPTION_TIMEOUT_SECONDS,
) -> str:
    """Run one locked-down, text-only CLI turn and return the model's final text.

    Raises:
        SubscriptionCliError: The request, subscription login or tool lockdown could not be verified,
            or the CLI failed to produce a report within the deadline.
    """
    if cli not in CLI_PROVIDERS:
        raise SubscriptionCliError(ERR_INVALID_REQUEST, "Unknown subscription CLI.")
    started = time.monotonic()
    if timeout <= 0:
        raise SubscriptionCliError(ERR_TIMEOUT, "The job deadline was reached.")
    model = validate_model(model)
    label = CLI_LABELS[cli]
    # Subscription billing is enforced: refuse API-key / Console logins so a run never bills an API account.
    binary = resolve_binary(cli)
    if not binary:
        raise SubscriptionCliError(ERR_NOT_INSTALLED, f"{label} CLI was not found on this computer.")
    status = cli_status(cli, binary=binary, timeout=min(STATUS_TIMEOUT_SECONDS, timeout / 2))
    if timeout - (time.monotonic() - started) <= 0:
        raise SubscriptionCliError(ERR_TIMEOUT, "The job deadline was reached.")
    if not status["installed"]:
        raise SubscriptionCliError(ERR_NOT_INSTALLED, status["detail"])
    if not status["logged_in"] or not status["subscription"]:
        raise SubscriptionCliError(ERR_NOT_LOGGED_IN, status["detail"])
    if cli == CLI_CODEX:
        raise SubscriptionCliError(
            ERR_CODEX_TOOL_LOCKDOWN, codex_lockdown_message(status["version"]), cli_version=status["version"]
        )
    if status.get("tools_disabled") is None:
        raise SubscriptionCliError(ERR_FAILED, _UNVERIFIED_LOCKDOWN_MESSAGE)
    if status["tools_disabled"] is not True:
        raise SubscriptionCliError(ERR_TOOL_LOCKDOWN, TOOL_LOCKDOWN_MESSAGE)

    with tempfile.TemporaryDirectory(prefix="pcap-hunter-cli-") as workdir:
        argv = build_claude_argv(binary, system_prompt=system_prompt, model=model)
        remaining = timeout - (time.monotonic() - started)
        if remaining <= 0:
            raise SubscriptionCliError(ERR_TIMEOUT, "The job deadline was reached.")
        try:
            proc = subprocess.run(
                argv,
                input=prompt,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=remaining,
                cwd=workdir,
                env={**scrubbed_env(), "ENABLE_CLAUDEAI_MCP_SERVERS": "false"},
                check=False,
            )
        except subprocess.TimeoutExpired:
            raise SubscriptionCliError(ERR_TIMEOUT, f"{label} did not finish within {int(timeout)} seconds.") from None
        except (FileNotFoundError, PermissionError):
            raise SubscriptionCliError(ERR_NOT_INSTALLED, f"{label} CLI could not be started.") from None
        except OSError:
            raise SubscriptionCliError(ERR_FAILED, f"Could not start {label}.") from None

        return _claude_result(proc)


def _claude_result(proc: subprocess.CompletedProcess) -> str:
    try:
        data = json.loads(proc.stdout or "")
    except ValueError:
        data = None
    if not isinstance(data, dict):
        data = {}
    else:
        result = data.get("result")
        success = proc.returncode == 0 and data.get("type") == "result" and data.get("is_error") is False
        turns = data.get("num_turns", 1)
        if success and type(turns) is int and turns == 1 and isinstance(result, str) and result.strip():
            return result
    raise _failure(proc.stderr, data)


def _run_quiet(argv: list[str], cwd: str, timeout: float) -> subprocess.CompletedProcess | None:
    try:
        return subprocess.run(
            argv,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            cwd=cwd,
            env=scrubbed_env(),
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None


def cli_status(cli: str, *, timeout: float = STATUS_TIMEOUT_SECONDS, binary: str | None = None) -> dict:
    """Report whether ``cli`` is installed and signed in with a subscription.

    Never raises and never includes account details (email, org) in the result.
    """
    label = CLI_LABELS.get(cli, str(cli))
    status = {
        "cli": cli,
        "installed": False,
        "tools_disabled": False,
        "version": None,
        "logged_in": False,
        "subscription": False,
        "detail": f"{label} CLI was not found on this computer.",
    }
    binary = binary or resolve_binary(cli)
    if not binary:
        return status
    status["installed"] = True
    deadline = time.monotonic() + timeout
    with tempfile.TemporaryDirectory(prefix="pcap-hunter-cli-") as workdir:
        ver = _run_quiet([binary, "--version"], workdir, timeout)
        if ver is not None and ver.returncode == 0 and (ver.stdout or "").strip():
            status["version"] = ver.stdout.strip().splitlines()[0][:100]
        if cli == CLI_CLAUDE:
            proc = _run_quiet([binary, "auth", "status"], workdir, max(0.0, deadline - time.monotonic()))
            try:
                data = json.loads(proc.stdout) if proc is not None else None
            except ValueError:
                data = None
            if proc is not None and proc.returncode == 0 and isinstance(data, dict):
                status["logged_in"] = data.get("loggedIn") is True
                status["subscription"] = (
                    status["logged_in"] and data.get("authMethod") in _CLAUDE_SUBSCRIPTION_AUTH_METHODS
                )
                if status["subscription"]:
                    status["tools_disabled"] = _claude_supports_lockdown(
                        binary, workdir, max(0.0, deadline - time.monotonic())
                    )
        else:
            proc = _run_quiet([binary, "login", "status"], workdir, max(0.0, deadline - time.monotonic()))
            if proc is not None and proc.returncode == 0:
                text = ((proc.stdout or "") + " " + (proc.stderr or "")).lower()
                status["logged_in"] = "logged in" in text and "not logged in" not in text
                status["subscription"] = status["logged_in"] and "chatgpt" in text
    if status["subscription"] and status["tools_disabled"] is None:
        status["detail"] = _UNVERIFIED_LOCKDOWN_MESSAGE
    elif status["subscription"] and not status["tools_disabled"]:
        status["detail"] = codex_lockdown_message(status["version"]) if cli == CLI_CODEX else TOOL_LOCKDOWN_MESSAGE
    elif status["subscription"]:
        status["detail"] = f"Signed in to {label} with a subscription."
    elif status["logged_in"]:
        status["detail"] = f"{label} is signed in with an API key or cloud-provider login, not a subscription."
    else:
        status["detail"] = f"{label} is not signed in. Run `{cli}` once on this computer and log in."
    return status
