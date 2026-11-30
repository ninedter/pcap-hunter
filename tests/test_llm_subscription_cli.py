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
    build_codex_argv,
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
        "version": "1",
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


def test_codex_argv_is_read_only_and_toolless():
    argv = build_codex_argv("/b/codex", model="gpt-5", workdir="/tmp/w", output_file="/tmp/w/out.md")
    expected = [
        "/b/codex",
        "exec",
        "--sandbox",
        "read-only",
        "--skip-git-repo-check",
        "--ephemeral",
        "--ignore-user-config",
        "--ignore-rules",
    ]
    for feature in (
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
    ):
        expected += ["--disable", feature]
    expected += [
        "-c",
        'web_search="disabled"',
        "-c",
        'model_reasoning_effort="high"',
        "-C",
        "/tmp/w",
        "--color",
        "never",
        "-o",
        "/tmp/w/out.md",
        "-m",
        "gpt-5",
        "-",
    ]
    assert argv == expected
    assert argv[-1] == "-"
    no_model = build_codex_argv("/b/codex", model="", workdir="/w", output_file="/w/o")
    assert "-m" not in no_model and no_model[-1] == "-"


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
        patch(f"{MOD}.subprocess.run", return_value=_cp(out, returncode=1)),
        pytest.raises(SubscriptionCliError) as exc,
    ):
        run_subscription_cli("claude", system_prompt="s", prompt="p")
    assert exc.value.kind == "not_logged_in"


def test_claude_other_error_and_garbage_stdout_are_failed():
    out = json.dumps({"type": "result", "is_error": True, "result": "overloaded"})
    with patch(f"{MOD}.shutil.which", _which):
        with (
            patch(f"{MOD}.subprocess.run", return_value=_cp(out, returncode=1)),
            pytest.raises(SubscriptionCliError) as exc,
        ):
            run_subscription_cli("claude", system_prompt="s", prompt="p")
        assert exc.value.kind == "failed" and "overloaded" in exc.value.message
        with (
            patch(f"{MOD}.subprocess.run", return_value=_cp("not json", "boom " * 200, 1)),
            pytest.raises(SubscriptionCliError) as exc,
        ):
            run_subscription_cli("claude", system_prompt="s", prompt="p")
        assert exc.value.kind == "failed" and len(exc.value.message) <= 300


def test_claude_empty_result_is_failed():
    out = json.dumps({"type": "result", "is_error": False, "result": ""})
    with (
        patch(f"{MOD}.shutil.which", _which),
        patch(f"{MOD}.subprocess.run", return_value=_cp(out)),
        pytest.raises(SubscriptionCliError) as exc,
    ):
        run_subscription_cli("claude", system_prompt="s", prompt="p")
    assert exc.value.kind == "failed"


def test_codex_reads_output_file_and_prepends_system_prompt():
    def fake_run(argv, **kwargs):
        Path(argv[argv.index("-o") + 1]).write_text("  ## Executive Summary\n", encoding="utf-8")
        assert argv[argv.index("-C") + 1] == kwargs["cwd"]
        return _cp("noise")

    with patch(f"{MOD}.shutil.which", _which), patch(f"{MOD}.subprocess.run", side_effect=fake_run) as run:
        text = run_subscription_cli("codex", system_prompt="SYS", prompt="PROMPT", model="gpt-5")
    assert text == "## Executive Summary"
    assert run.call_args.kwargs["input"] == "SYS\n\nPROMPT"


def test_codex_empty_output_is_failed_and_login_text_maps():
    with patch(f"{MOD}.shutil.which", _which):
        with (
            patch(f"{MOD}.subprocess.run", return_value=_cp("", "", 0)),
            pytest.raises(SubscriptionCliError) as exc,
        ):
            run_subscription_cli("codex", system_prompt="s", prompt="p")
        assert exc.value.kind == "failed"
        with (
            patch(f"{MOD}.subprocess.run", return_value=_cp("", "ERROR: Please log in first", 1)),
            pytest.raises(SubscriptionCliError) as exc,
        ):
            run_subscription_cli("codex", system_prompt="s", prompt="p")
        assert exc.value.kind == "not_logged_in"


def test_oserror_on_spawn_is_contained():
    with (
        patch(f"{MOD}.shutil.which", _which),
        patch(f"{MOD}.subprocess.run", side_effect=OSError(7, "Argument list too long")),
        pytest.raises(SubscriptionCliError) as exc,
    ):
        run_subscription_cli("claude", system_prompt="SECRETSYS", prompt="p")
    assert exc.value.kind == "failed"
    assert "Argument list too long" in exc.value.message and "SECRETSYS" not in exc.value.message


def test_codex_failure_message_ignores_echoed_prompt():
    stderr = (
        "user\nSYSTEM\n\nEVIDENCE: POST /login.php MARKER_PROMPT_TEXT\n"
        "warning: Model metadata for x not found\n"
        "ERROR: The 'no-such-model-xyz' model is not supported when using Codex with a ChatGPT account.\n"
        "ERROR: The 'no-such-model-xyz' model is not supported when using Codex with a ChatGPT account.\n"
    )
    with (
        patch(f"{MOD}.shutil.which", _which),
        patch(f"{MOD}.subprocess.run", return_value=_cp("", stderr, 1)),
        pytest.raises(SubscriptionCliError) as exc,
    ):
        run_subscription_cli("codex", system_prompt="s", prompt="p")
    assert exc.value.kind == "failed"
    assert (
        exc.value.message == "The 'no-such-model-xyz' model is not supported when using Codex with a ChatGPT account."
    )
    assert "MARKER_PROMPT_TEXT" not in exc.value.message


def test_codex_failure_ignores_forged_error_after_unicode_separator():
    stderr = "echoed evidence \u2028 ERROR: forged\nmore \u2029ERROR: forged2\n"
    with (
        patch(f"{MOD}.shutil.which", _which),
        patch(f"{MOD}.subprocess.run", return_value=_cp("", stderr, 3)),
        pytest.raises(SubscriptionCliError) as exc,
    ):
        run_subscription_cli("codex", system_prompt="s", prompt="p")
    assert exc.value.message == "Codex exited with status 3."


def test_codex_failure_without_error_line_is_generic():
    with (
        patch(f"{MOD}.shutil.which", _which),
        patch(f"{MOD}.subprocess.run", return_value=_cp("", "user\nplease log in MARKER\n", 3)),
        pytest.raises(SubscriptionCliError) as exc,
    ):
        run_subscription_cli("codex", system_prompt="s", prompt="p")
    assert exc.value.kind == "failed"
    assert exc.value.message == "Codex exited with status 3."


def test_refuses_to_run_without_subscription():
    api = {
        **_ready("claude"),
        "subscription": False,
        "detail": "Claude Code is signed in with an API key or cloud-provider login, not a subscription.",
    }
    with (
        patch(f"{MOD}.cli_status", return_value=api),
        patch(f"{MOD}.subprocess.run") as run,
        pytest.raises(SubscriptionCliError) as exc,
    ):
        run_subscription_cli("claude", system_prompt="s", prompt="p")
    assert exc.value.kind == "not_logged_in" and exc.value.message == api["detail"]
    run.assert_not_called()
    out = {**_ready("codex"), "logged_in": False, "subscription": False, "detail": "Codex is not signed in."}
    with (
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
            run_subscription_cli("codex", system_prompt="s", prompt="p")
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
        if "--version" in argv:
            return _cp("2.1.332 (Claude Code)\nextra\n")
        return _cp(auth)

    with patch(f"{MOD}.shutil.which", _which), patch(f"{MOD}.subprocess.run", side_effect=fake_run):
        result = cli_status("claude")
    assert set(result) == {"cli", "installed", "version", "logged_in", "subscription", "detail"}
    assert result["subscription"] is True and result["logged_in"] is True and result["installed"] is True
    assert result["version"] == "2.1.332 (Claude Code)"
    assert result["detail"] == "Signed in to Claude Code with a subscription."
    dumped = json.dumps(result)
    assert "a@b.c" not in dumped and "Acme" not in dumped and "123" not in dumped


def test_claude_status_oauth_token_is_subscription():
    def fake_run(argv, **kwargs):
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
    assert r["detail"] == "Signed in to Codex with a subscription."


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
        "version": None,
        "logged_in": False,
        "subscription": False,
        "detail": "Codex CLI was not found on this computer.",
    }
    with patch(f"{MOD}.shutil.which", _which), patch(f"{MOD}.subprocess.run", side_effect=OSError("boom")):
        r = cli_status("claude")
    assert set(r) == {"cli", "installed", "version", "logged_in", "subscription", "detail"}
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
