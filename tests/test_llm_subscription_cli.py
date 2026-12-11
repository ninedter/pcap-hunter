"""Tests for the locked-down subscription CLI runner (no real claude/codex binary is ever called)."""

import ast
import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from app.llm import subscription_cli as sc
from app.llm.subscription_cli import (
    SubscriptionCliError,
    build_claude_argv,
    cli_status,
    run_subscription_cli,
    scrubbed_env,
    validate_model,
)

MOD = "app.llm.subscription_cli"


def _cp(stdout="", stderr="", returncode=0):
    return subprocess.CompletedProcess(args=[], returncode=returncode, stdout=stdout, stderr=stderr)


def _ready(cli="claude"):
    return {
        "cli": cli,
        "installed": True,
        "version": "2.1.340 (Claude Code)",
        "tools_disabled": True,
        "logged_in": True,
        "subscription": True,
        "detail": "Signed in with a subscription.",
    }


@pytest.fixture(autouse=True)
def _ready_status():
    """Run tests see a signed-in subscription unless a test patches cli_status itself."""
    with patch(f"{MOD}.cli_status", side_effect=lambda cli, **_: _ready(cli)):
        yield


def _which(name):
    return f"/fake/bin/{name}"


def test_claude_argv_disables_every_tool():
    argv = build_claude_argv("/b/claude", system_prompt="SYS", model="opus")
    assert argv == [
        "/b/claude",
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
        "SYS",
        "--model",
        "opus",
    ]
    assert argv[argv.index("--tools") + 1] == ""
    assert "--dangerously-skip-permissions" not in argv
    assert "--model" not in build_claude_argv("/b/claude", system_prompt="SYS", model="")


@pytest.mark.parametrize("version", ["0.174.0", "0.175.1"])
def test_codex_refuses_without_sending_evidence(monkeypatch, version):
    calls = []

    def probe(argv, **kwargs):
        calls.append(argv)
        assert "input" not in kwargs
        if argv[1:] == ["--version"]:
            return _cp(f"codex-cli {version}")
        if argv[1:] == ["login", "status"]:
            return _cp(stderr="Logged in using ChatGPT")
        pytest.fail(f"Unexpected command: {argv[1:]}")

    monkeypatch.setattr(sc, "cli_status", cli_status)
    monkeypatch.setattr(sc, "resolve_binary", _which)
    monkeypatch.setattr(sc.subprocess, "run", probe)
    with pytest.raises(SubscriptionCliError, match="tool") as error:
        run_subscription_cli("codex", system_prompt="SYSTEM", prompt="private capture evidence")
    assert error.value.kind == "codex_tool_lockdown"
    assert f"codex-cli {version}" in str(error.value)
    if version == "0.174.0":
        assert "unified_exec" in str(error.value)
    else:
        assert "0.174.0" not in str(error.value)
    assert calls == [["/fake/bin/codex", "--version"], ["/fake/bin/codex", "login", "status"]]


@pytest.mark.parametrize("missing", ["--strict-mcp-config", "--tools", "--safe-mode", "--restricted", "--print"])
def test_claude_missing_lockdown_flag_never_receives_a_prompt(monkeypatch, missing):
    def probe(argv, **kwargs):
        assert "input" not in kwargs
        if "--version" in argv:
            return _cp("2.1.340 (Claude Code)")
        if "--help" in argv:
            return _cp(CLAUDE_HELP.replace(missing, "--missing"))
        assert argv[1:] == ["auth", "status"]
        return _cp(json.dumps({"loggedIn": True, "authMethod": "claude.ai"}))

    monkeypatch.setattr(sc, "cli_status", cli_status)
    monkeypatch.setattr(sc, "resolve_binary", _which)
    monkeypatch.setattr(sc.subprocess, "run", probe)
    with pytest.raises(SubscriptionCliError, match="too old for tool lockdown") as error:
        run_subscription_cli("claude", system_prompt="SYSTEM", prompt="private capture evidence")
    assert error.value.kind == "tool_lockdown"


def test_failed_help_probe_is_unverified_not_an_old_cli(monkeypatch):
    def probe(argv, **kwargs):
        assert "input" not in kwargs
        if "--version" in argv:
            return _cp("2.1.340 (Claude Code)")
        if "--help" in argv:
            return _cp(returncode=1)
        return _cp(json.dumps({"loggedIn": True, "authMethod": "claude.ai"}))

    monkeypatch.setattr(sc, "cli_status", cli_status)
    monkeypatch.setattr(sc, "resolve_binary", _which)
    monkeypatch.setattr(sc.subprocess, "run", probe)
    info = cli_status("claude")
    assert not info["tools_disabled"] and "could not verify" in info["detail"].lower()
    with pytest.raises(SubscriptionCliError) as exc:
        run_subscription_cli("claude", system_prompt="s", prompt="p")
    assert exc.value.kind == "failed"


# Relevant lines from the Claude Code 2.1.340 help output.
CLAUDE_HELP = """  -p, --print  Print response and exit
  --output-format <format>  Output format
  --restricted  Restricted mode
  --safe-mode   Start with all customizations disabled
  --strict-mcp-config  Only use MCP servers from --mcp-config
  --setting-sources <sources>  Comma-separated list of setting sources
  --disable-slash-commands  Disable all skills and commands
  --no-session-persistence  Don't save sessions to disk
  --system-prompt <prompt>  System prompt to use for the session
  --model <model>  Model for the current session
  --tools <tools...>  Built-in tools to make available: "" for
                      none, "default" for the default set, or tool names
"""


@pytest.mark.parametrize("bad", ["--dangerously-skip-permissions", "-m", "a b", "x;rm"])
def test_validate_model_rejects_flag_like_values(bad):
    with pytest.raises(SubscriptionCliError) as exc:
        validate_model(bad)
    assert exc.value.kind == "invalid_request"


def test_validate_model_accepts_and_strips():
    assert validate_model(" opus ") == "opus"
    assert validate_model("") == ""
    assert validate_model(None) == ""


def test_run_rejects_bad_model_before_spawning():
    with (
        patch(f"{MOD}.shutil.which", _which),
        patch(f"{MOD}.subprocess.run") as run,
        pytest.raises(SubscriptionCliError) as exc,
    ):
        run_subscription_cli("claude", system_prompt="s", prompt="p", model="--bad")
    assert exc.value.kind == "invalid_request"
    run.assert_not_called()


def test_unknown_cli_is_invalid_request():
    with pytest.raises(SubscriptionCliError) as exc:
        run_subscription_cli("gemini", system_prompt="s", prompt="p")
    assert exc.value.kind == "invalid_request"


def test_scrubbed_env_drops_api_keys():
    env = {
        "ANTHROPIC_API_KEY": "k1",
        "OPENAI_API_KEY": "k2",
        "CODEX_API_KEY": "k3",
        "AWS_SECRET_ACCESS_KEY": "k4",
        "PATH": "/usr/bin",
        "HOME": "/home/x",
    }
    assert scrubbed_env(env) == {"PATH": "/usr/bin", "HOME": "/home/x", "NO_COLOR": "1"}


def test_scrubbed_env_defaults_to_os_environ_and_passes_oauth_token():
    with patch.dict(f"{MOD}.os.environ", {"CLAUDE_CODE_OAUTH_TOKEN": "t", "OPENAI_API_KEY": "x"}, clear=True):
        out = scrubbed_env()
    assert out == {"CLAUDE_CODE_OAUTH_TOKEN": "t", "NO_COLOR": "1"}


def test_resolve_binary_env_override_then_which():
    with patch.dict(f"{MOD}.os.environ", {sc.CLAUDE_BIN_ENV: "/opt/claude"}, clear=True):
        assert sc.resolve_binary("claude") == "/opt/claude"
    with patch.dict(f"{MOD}.os.environ", {}, clear=True), patch(f"{MOD}.shutil.which", _which):
        assert sc.resolve_binary("codex") == "/fake/bin/codex"
        assert sc.resolve_binary("nope") is None


def test_prompt_goes_through_stdin_not_argv():
    big = "A" * (3 * 1024 * 1024)
    out = json.dumps({"type": "result", "is_error": False, "result": "ok"})
    with patch(f"{MOD}.shutil.which", _which), patch(f"{MOD}.subprocess.run", return_value=_cp(out)) as run:
        run_subscription_cli("claude", system_prompt="sys", prompt=big)
    argv = run.call_args.args[0]
    assert run.call_args.kwargs["input"] == big
    assert all(big not in a and len(a) < 10_000 for a in argv)
    kw = run.call_args.kwargs
    assert kw["check"] is False and kw["capture_output"] is True
    assert "ANTHROPIC_API_KEY" not in kw["env"] and kw["env"]["NO_COLOR"] == "1"
    assert kw["env"]["ENABLE_CLAUDEAI_MCP_SERVERS"] == "false"
    assert kw["cwd"] and 0 < kw["timeout"] <= sc.SUBSCRIPTION_TIMEOUT_SECONDS


def test_run_charges_status_checks_to_job_budget():
    out = json.dumps({"type": "result", "is_error": False, "result": "ok"})
    clock = SimpleNamespace(now=100.0)

    def slow_status(cli, **kwargs):
        assert kwargs["timeout"] == 5
        clock.now += 3
        return _ready(cli)

    with (
        patch.object(sc, "time", SimpleNamespace(monotonic=lambda: clock.now)),
        patch(f"{MOD}.cli_status", side_effect=slow_status),
        patch(f"{MOD}.shutil.which", _which),
        patch(f"{MOD}.subprocess.run", return_value=_cp(out)) as run,
    ):
        assert run_subscription_cli("claude", system_prompt="s", prompt="p", timeout=10) == "ok"
    assert run.call_args.kwargs["timeout"] == 7


def test_claude_success_returns_result_text():
    out = json.dumps({"type": "result", "subtype": "success", "is_error": False, "result": "## Executive Summary\nok"})
    with patch(f"{MOD}.shutil.which", _which), patch(f"{MOD}.subprocess.run", return_value=_cp(out)):
        assert run_subscription_cli("claude", system_prompt="s", prompt="p") == "## Executive Summary\nok"


def test_claude_error_maps_login_failure():
    out = json.dumps({"type": "result", "is_error": True, "result": "Not logged in · Please run /login"})
    with (
        patch(f"{MOD}.shutil.which", _which),
        patch(f"{MOD}.subprocess.run", return_value=_cp(out, stderr="Not logged in · Please run /login", returncode=1)),
        pytest.raises(SubscriptionCliError) as exc,
    ):
        run_subscription_cli("claude", system_prompt="s", prompt="p")
    assert exc.value.kind == "not_logged_in"


@pytest.mark.parametrize(
    ("fields", "stderr", "kind"),
    [
        ({"result": "The capture shows failed login attempts"}, "", "failed"),
        ({"result": "Not logged in · Please run /login"}, "", "failed"),
        ({"result": "Failed login attempt", "api_error_status": 429}, "", "rate_limited"),
        ({"result": "Could not finish the report"}, "Usage limit reached", "rate_limited"),
        ({"result": "You've hit your limit · resets 5pm"}, "", "rate_limited"),
    ],
)
def test_claude_diagnostics_do_not_treat_model_text_as_login_state(fields, stderr, kind):
    out = json.dumps({"type": "result", "is_error": True, **fields})
    with pytest.raises(SubscriptionCliError) as error:
        sc._claude_result(_cp(out, stderr=stderr, returncode=1))
    assert error.value.kind == kind and fields["result"] not in error.value.message


def test_claude_other_error_and_garbage_stdout_are_failed():
    out = json.dumps({"type": "result", "is_error": True, "result": "overloaded"})
    with patch(f"{MOD}.shutil.which", _which):
        with (
            patch(f"{MOD}.subprocess.run", return_value=_cp(out, returncode=1)),
            pytest.raises(SubscriptionCliError) as exc,
        ):
            run_subscription_cli("claude", system_prompt="s", prompt="p")
        assert exc.value.kind == "failed" and "overloaded" not in str(exc.value)
        with (
            patch(f"{MOD}.subprocess.run", return_value=_cp("not json", "boom " * 200, 1)),
            pytest.raises(SubscriptionCliError) as exc,
        ):
            run_subscription_cli("claude", system_prompt="s", prompt="p")
        assert exc.value.kind == "failed" and len(exc.value.message) <= 300


@pytest.mark.parametrize(
    "envelope, code",
    [
        ({"type": "result", "is_error": False}, 1),
        ({"type": "result", "is_error": False, "num_turns": 2}, 0),
        ({"type": "result"}, 0),
        ({"type": "error", "is_error": False}, 0),
    ],
)
def test_claude_only_returns_explicit_success(envelope, code):
    encoded = json.dumps({**envelope, "result": "PRIVATE_CASE_TOKEN"})
    with pytest.raises(SubscriptionCliError) as exc:
        sc._claude_result(_cp(encoded, returncode=code))
    assert "PRIVATE_CASE_TOKEN" not in str(exc.value)


def test_claude_empty_result_is_failed():
    out = json.dumps({"type": "result", "is_error": False, "result": ""})
    with (
        patch(f"{MOD}.shutil.which", _which),
        patch(f"{MOD}.subprocess.run", return_value=_cp(out)),
        pytest.raises(SubscriptionCliError) as exc,
    ):
        run_subscription_cli("claude", system_prompt="s", prompt="p")
    assert exc.value.kind == "failed"


def test_oserror_on_spawn_is_contained():
    with (
        patch(f"{MOD}.shutil.which", _which),
        patch(f"{MOD}.subprocess.run", side_effect=OSError(7, "Argument list too long")),
        pytest.raises(SubscriptionCliError) as exc,
    ):
        run_subscription_cli("claude", system_prompt="SECRETSYS", prompt="p")
    assert exc.value.kind == "failed"
    assert "Argument list too long" not in str(exc.value) and "SECRETSYS" not in exc.value.message


def test_refuses_to_run_without_subscription():
    api = {
        **_ready("claude"),
        "subscription": False,
        "detail": "Claude Code is signed in with an API key or cloud-provider login, not a subscription.",
    }
    # Resolve a fake binary so the outcome doesn't depend on a CLI installed on the test machine.
    with (
        patch(f"{MOD}.shutil.which", _which),
        patch(f"{MOD}.cli_status", return_value=api),
        patch(f"{MOD}.subprocess.run") as run,
        pytest.raises(SubscriptionCliError) as exc,
    ):
        run_subscription_cli("claude", system_prompt="s", prompt="p")
    assert exc.value.kind == "not_logged_in" and exc.value.message == api["detail"]
    run.assert_not_called()
    out = {**_ready("codex"), "logged_in": False, "subscription": False, "detail": "Codex is not signed in."}
    with (
        patch(f"{MOD}.shutil.which", _which),
        patch(f"{MOD}.cli_status", return_value=out),
        patch(f"{MOD}.subprocess.run") as run,
        pytest.raises(SubscriptionCliError) as exc,
    ):
        run_subscription_cli("codex", system_prompt="s", prompt="p")
    assert exc.value.kind == "not_logged_in"
    gone = {**out, "installed": False, "detail": "Codex CLI was not found on this computer."}
    with patch(f"{MOD}.cli_status", return_value=gone), pytest.raises(SubscriptionCliError) as exc:
        run_subscription_cli("codex", system_prompt="s", prompt="p")
    assert exc.value.kind == "not_installed"


def test_missing_binary_and_timeout():
    with (
        patch.dict(f"{MOD}.os.environ", {}, clear=True),
        patch(f"{MOD}.shutil.which", return_value=None),
        pytest.raises(SubscriptionCliError) as exc,
    ):
        run_subscription_cli("claude", system_prompt="s", prompt="p")
    assert exc.value.kind == "not_installed"
    with patch(f"{MOD}.shutil.which", _which):
        with (
            patch(f"{MOD}.subprocess.run", side_effect=subprocess.TimeoutExpired("claude", 1)),
            pytest.raises(SubscriptionCliError) as exc,
        ):
            run_subscription_cli("claude", system_prompt="s", prompt="p")
        assert exc.value.kind == "timeout"
        with (
            patch(f"{MOD}.subprocess.run", side_effect=PermissionError("x")),
            pytest.raises(SubscriptionCliError) as exc,
        ):
            run_subscription_cli("claude", system_prompt="s", prompt="p")
        assert exc.value.kind == "not_installed"


def test_claude_status_never_leaks_account_details():
    auth = json.dumps(
        {
            "loggedIn": True,
            "authMethod": "claude.ai",
            "email": "a@b.c",
            "orgId": "123",
            "orgName": "Acme",
        }
    )

    def fake_run(argv, **kwargs):
        if "--help" in argv:
            return _cp(CLAUDE_HELP)
        if "--version" in argv:
            return _cp("2.1.332 (Claude Code)\nextra\n")
        return _cp(auth)

    with patch(f"{MOD}.shutil.which", _which), patch(f"{MOD}.subprocess.run", side_effect=fake_run):
        result = cli_status("claude")
    assert set(result) == {"cli", "installed", "version", "logged_in", "subscription", "detail", "tools_disabled"}
    assert result["subscription"] is True and result["logged_in"] is True and result["installed"] is True
    assert result["version"] == "2.1.332 (Claude Code)"
    assert result["detail"] == "Signed in to Claude Code with a subscription."
    dumped = json.dumps(result)
    assert "a@b.c" not in dumped and "Acme" not in dumped and "123" not in dumped


def test_claude_status_oauth_token_is_subscription():
    def fake_run(argv, **kwargs):
        if "--help" in argv:
            return _cp(CLAUDE_HELP)
        return _cp("1.0\n") if "--version" in argv else _cp(json.dumps({"loggedIn": True, "authMethod": "oauth_token"}))

    with patch(f"{MOD}.shutil.which", _which), patch(f"{MOD}.subprocess.run", side_effect=fake_run):
        r = cli_status("claude")
    assert r["logged_in"] is True and r["subscription"] is True
    assert r["detail"] == "Signed in to Claude Code with a subscription."


def test_claude_status_api_key_and_logged_out():
    def make(auth):
        def fake_run(argv, **kwargs):
            return _cp("1.0\n") if "--version" in argv else _cp(json.dumps(auth))

        return fake_run

    with patch(f"{MOD}.shutil.which", _which):
        with patch(f"{MOD}.subprocess.run", side_effect=make({"loggedIn": True, "authMethod": "api_key"})):
            r = cli_status("claude")
        assert r["logged_in"] and not r["subscription"]
        assert r["detail"] == "Claude Code is signed in with an API key or cloud-provider login, not a subscription."
        for method in ("api_key_helper", "third_party"):
            with patch(f"{MOD}.subprocess.run", side_effect=make({"loggedIn": True, "authMethod": method})):
                r = cli_status("claude")
            assert r["logged_in"] and r["subscription"] is False
            assert (
                r["detail"] == "Claude Code is signed in with an API key or cloud-provider login, not a subscription."
            )
        with patch(f"{MOD}.subprocess.run", side_effect=make({"loggedIn": False})):
            r = cli_status("claude")
        assert not r["logged_in"]
        assert r["detail"] == "Claude Code is not signed in. Run `claude` once on this computer and log in."


def test_codex_status_chatgpt_login_is_subscription():
    def fake_run(argv, **kwargs):
        return _cp("codex-cli 0.169.0\n") if "--version" in argv else _cp("Logged in using ChatGPT\n")

    with patch(f"{MOD}.shutil.which", _which), patch(f"{MOD}.subprocess.run", side_effect=fake_run):
        r = cli_status("codex")
    assert r["logged_in"] is True and r["subscription"] is True and r["version"] == "codex-cli 0.169.0"
    assert not r["tools_disabled"] and "tool" in r["detail"]
    assert "codex-cli 0.169.0" in r["detail"] and "0.174.0" not in r["detail"]


def test_codex_status_api_key_login_is_not_subscription():
    def fake_run(argv, **kwargs):
        return _cp("codex-cli 0.169.0\n") if "--version" in argv else _cp("Logged in using an API key\n")

    with patch(f"{MOD}.shutil.which", _which), patch(f"{MOD}.subprocess.run", side_effect=fake_run):
        r = cli_status("codex")
    assert r["logged_in"] is True and r["subscription"] is False
    assert r["detail"] == "Codex is signed in with an API key or cloud-provider login, not a subscription."


def test_codex_status_not_logged_in_text_with_exit_zero():
    def fake_run(argv, **kwargs):
        return _cp("codex-cli 1\n") if "--version" in argv else _cp("Not logged in\n")

    with patch(f"{MOD}.shutil.which", _which), patch(f"{MOD}.subprocess.run", side_effect=fake_run):
        assert cli_status("codex")["logged_in"] is False


def test_status_not_installed_and_never_raises():
    with patch.dict(f"{MOD}.os.environ", {}, clear=True), patch(f"{MOD}.shutil.which", return_value=None):
        r = cli_status("codex")
    assert r == {
        "cli": "codex",
        "installed": False,
        "tools_disabled": False,
        "version": None,
        "logged_in": False,
        "subscription": False,
        "detail": "Codex CLI was not found on this computer.",
    }
    with patch(f"{MOD}.shutil.which", _which), patch(f"{MOD}.subprocess.run", side_effect=OSError("boom")):
        r = cli_status("claude")
    assert set(r) == {"cli", "installed", "version", "logged_in", "subscription", "detail", "tools_disabled"}
    assert r["logged_in"] is False
    with (
        patch(f"{MOD}.subprocess.run", side_effect=subprocess.TimeoutExpired("x", 1)),
        patch(f"{MOD}.shutil.which", _which),
    ):
        assert cli_status("codex")["logged_in"] is False
    assert cli_status("bogus")["installed"] is False


def test_module_imports_stdlib_only():
    tree = ast.parse(Path(sc.__file__).read_text(encoding="utf-8"))
    roots = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            roots |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module.split(".")[0])
    assert roots, "expected imports"
    assert all(r == "__future__" or r in sys.stdlib_module_names for r in roots), roots
