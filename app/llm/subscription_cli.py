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

import contextlib
import importlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from collections.abc import Mapping
from pathlib import Path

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

_CODEX_DISABLED_FEATURES = (
    "shell_tool",
    "unified_exec",
    "apps",
    "plugins",
    "memories",
    "browser_use",
    "in_app_browser",
    "image_generation",
    "view_image",
    "multi_agent",
    "hooks",
)

_LOGIN_MARKERS = ("log in", "login", "not logged in", "authenticat")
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


def build_codex_argv(binary: str, *, model: str, workdir: str, output_file: str) -> list[str]:
    """``codex exec`` argv: read-only sandbox, no shell/tools/plugins; the prompt is read from stdin (``-``)."""
    argv = [
        binary,
        "exec",
        "--sandbox",
        "read-only",
        "--skip-git-repo-check",
        "--ephemeral",
        "--ignore-user-config",
        "--ignore-rules",
    ]
    for feature in _CODEX_DISABLED_FEATURES:
        argv += ["--disable", feature]
    argv += [
        "-c",
        'web_search="disabled"',
        "-c",
        'model_reasoning_effort="high"',
        "-C",
        workdir,
        "--color",
        "never",
        "-o",
        output_file,
    ]
    if model:
        argv += ["-m", model]
    argv.append("-")
    return argv


def _tail(text: str) -> str:
    return (text or "").strip()[-300:]


def _failure(text: str) -> SubscriptionCliError:
    """Map CLI failure output to an error kind (login problems vs. everything else)."""
    message = _tail(text) or "The CLI exited without producing a report."
    kind = ERR_NOT_LOGGED_IN if any(m in message.lower() for m in _LOGIN_MARKERS) else ERR_FAILED
    return SubscriptionCliError(kind, message)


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
        SubscriptionCliError: ``invalid_request``, ``not_installed``, ``not_logged_in``, ``timeout`` or ``failed``.
    """
    if cli not in CLI_PROVIDERS:
        raise SubscriptionCliError(ERR_INVALID_REQUEST, f"Unknown CLI: {cli!r}")
    started = time.monotonic()
    if timeout <= 0:
        raise SubscriptionCliError(ERR_TIMEOUT, "The job deadline was reached.")
    model = validate_model(model)
    label = CLI_LABELS[cli]
    # Subscription billing is enforced: refuse API-key / Console logins so a run never bills an API account.
    status = cli_status(cli, timeout=min(STATUS_TIMEOUT_SECONDS, timeout / 2))
    if timeout - (time.monotonic() - started) <= 0:
        raise SubscriptionCliError(ERR_TIMEOUT, "The job deadline was reached.")
    if not status["installed"]:
        raise SubscriptionCliError(ERR_NOT_INSTALLED, status["detail"])
    if not status["logged_in"] or not status["subscription"]:
        raise SubscriptionCliError(ERR_NOT_LOGGED_IN, status["detail"])
    binary = resolve_binary(cli)
    if not binary:
        raise SubscriptionCliError(ERR_NOT_INSTALLED, f"{label} CLI was not found on this computer.")

    with tempfile.TemporaryDirectory(prefix="pcap-hunter-cli-") as workdir:
        output_file = str(Path(workdir) / "report.md")
        if cli == CLI_CLAUDE:
            argv = build_claude_argv(binary, system_prompt=system_prompt, model=model)
            stdin_text = prompt
        else:
            argv = build_codex_argv(binary, model=model, workdir=workdir, output_file=output_file)
            stdin_text = system_prompt + "\n\n" + prompt
        remaining = timeout - (time.monotonic() - started)
        if remaining <= 0:
            raise SubscriptionCliError(ERR_TIMEOUT, "The job deadline was reached.")
        try:
            proc = subprocess.run(
                argv,
                input=stdin_text,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=remaining,
                cwd=workdir,
                env=scrubbed_env(),
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise SubscriptionCliError(ERR_TIMEOUT, f"{label} did not finish within {int(timeout)} seconds.") from exc
        except (FileNotFoundError, PermissionError) as exc:
            raise SubscriptionCliError(ERR_NOT_INSTALLED, f"{label} CLI could not be started.") from exc
        except OSError as exc:
            raise SubscriptionCliError(
                ERR_FAILED, f"Could not start {label}: {exc.strerror or exc.__class__.__name__}"
            ) from exc

        if cli == CLI_CLAUDE:
            return _claude_result(proc)
        text = ""
        with contextlib.suppress(OSError):
            text = Path(output_file).read_text(encoding="utf-8", errors="replace").strip()
        if text:
            return text
        raise _codex_failure(proc)


def _codex_failure(proc: subprocess.CompletedProcess) -> SubscriptionCliError:
    """Codex echoes the whole prompt to stderr, so only its own ``ERROR:`` lines may reach the message."""
    errors: list[str] = []
    # split("\n") only: str.splitlines() also breaks on U+2028/U+2029, which echoed evidence could use to forge a line
    for line in (proc.stderr or "").split("\n"):
        line = line.strip()
        for prefix in ("ERROR:", "Error:"):
            if line.startswith(prefix):
                msg = line[len(prefix) :].strip()
                if msg and (not errors or errors[-1] != msg):
                    errors.append(msg)
                break
    if not errors:
        return SubscriptionCliError(ERR_FAILED, f"Codex exited with status {proc.returncode}.")
    message = errors[-1][-300:]
    kind = ERR_NOT_LOGGED_IN if any(m in message.lower() for m in _LOGIN_MARKERS) else ERR_FAILED
    return SubscriptionCliError(kind, message)


def _claude_result(proc: subprocess.CompletedProcess) -> str:
    try:
        data = json.loads(proc.stdout or "")
    except ValueError:
        data = None
    if isinstance(data, dict):
        result = data.get("result")
        if not data.get("is_error") and isinstance(result, str) and result.strip():
            return result
        raise _failure(result if isinstance(result, str) and result.strip() else proc.stderr)
    raise _failure(proc.stderr or proc.stdout)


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


def cli_status(cli: str, *, timeout: float = STATUS_TIMEOUT_SECONDS) -> dict:
    """Report whether ``cli`` is installed and signed in with a subscription.

    Never raises and never includes account details (email, org) in the result.
    """
    label = CLI_LABELS.get(cli, str(cli))
    status = {
        "cli": cli,
        "installed": False,
        "version": None,
        "logged_in": False,
        "subscription": False,
        "detail": f"{label} CLI was not found on this computer.",
    }
    binary = resolve_binary(cli)
    if not binary:
        return status
    status["installed"] = True
    with tempfile.TemporaryDirectory(prefix="pcap-hunter-cli-") as workdir:
        ver = _run_quiet([binary, "--version"], workdir, timeout)
        if ver is not None and ver.returncode == 0 and (ver.stdout or "").strip():
            status["version"] = ver.stdout.strip().splitlines()[0][:100]
        if cli == CLI_CLAUDE:
            proc = _run_quiet([binary, "auth", "status"], workdir, timeout)
            try:
                data = json.loads(proc.stdout) if proc is not None else None
            except ValueError:
                data = None
            if isinstance(data, dict):
                status["logged_in"] = data.get("loggedIn") is True
                status["subscription"] = (
                    status["logged_in"] and data.get("authMethod") in _CLAUDE_SUBSCRIPTION_AUTH_METHODS
                )
        else:
            proc = _run_quiet([binary, "login", "status"], workdir, timeout)
            if proc is not None and proc.returncode == 0:
                text = ((proc.stdout or "") + " " + (proc.stderr or "")).lower()
                status["logged_in"] = "logged in" in text and "not logged in" not in text
                status["subscription"] = status["logged_in"] and "chatgpt" in text
    if status["subscription"]:
        status["detail"] = f"Signed in to {label} with a subscription."
    elif status["logged_in"]:
        status["detail"] = f"{label} is signed in with an API key or cloud-provider login, not a subscription."
    else:
        status["detail"] = f"{label} is not signed in. Run `{cli}` once on this computer and log in."
    return status
