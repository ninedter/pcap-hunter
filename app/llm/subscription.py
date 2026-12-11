"""Transport for subscription-authenticated LLM reports.

The report is written by the analyst's own signed-in Codex / Claude Code CLI.
Outside Docker the CLI runs in this process (``subscription_cli``); inside Docker
the host's CLI is reached through the host-side bridge over HTTP, authenticated
with a bearer token. pcap-hunter never reads or forwards CLI credentials.
"""

from __future__ import annotations

import logging
import os
from typing import Any

import httpx

from app.llm import subscription_cli
from app.llm.subscription_cli import SubscriptionCliError

logger = logging.getLogger(__name__)

BRIDGE_URL_ENV = "PCAP_HUNTER_SUBSCRIPTION_BRIDGE_URL"
BRIDGE_TOKEN_ENV = "PCAP_HUNTER_SUBSCRIPTION_BRIDGE_TOKEN"
BRIDGE_TOKEN_FILE_ENV = "PCAP_HUNTER_SUBSCRIPTION_BRIDGE_TOKEN_FILE"

BRIDGE_DOWN_MESSAGE = (
    "The subscription helper is not running. On the host, run: make subscription-bridge "
    '(on Linux Docker, add ARGS="--host 172.17.0.1").'
)
BRIDGE_FOREIGN_MESSAGE = (
    "Something else is answering at the subscription helper address, not the pcap-hunter helper. "
    'Start the helper on a free port (make subscription-bridge ARGS="--port <free port>") '
    "and set PCAP_HUNTER_SUBSCRIPTION_BRIDGE_URL to match."
)
BRIDGE_TOKEN_UNREADABLE_MESSAGE = (
    "pcap-hunter could not read the subscription helper's token. Set PCAP_HUNTER_SUBSCRIPTION_BRIDGE_TOKEN, "
    "or point PCAP_HUNTER_SUBSCRIPTION_BRIDGE_TOKEN_FILE at the helper's token file."
)
BRIDGE_UNAUTHORIZED_MESSAGE = "The subscription helper rejected pcap-hunter's token. Restart the helper, then retry."


def bridge_url() -> str:
    """The bridge base URL, or ``""`` for local mode (also when the value is not http(s))."""
    value = os.getenv(BRIDGE_URL_ENV, "").strip().rstrip("/")
    if not value:
        return ""
    if not value.lower().startswith(("http://", "https://")):
        logger.warning("Ignoring %s: it must be an http(s) URL", BRIDGE_URL_ENV)
        return ""
    return value


def bridge_token() -> str:
    """The bridge bearer token from the environment, else from the token file (``""`` if unreadable)."""
    token = os.getenv(BRIDGE_TOKEN_ENV, "").strip()
    if token:
        return token
    path = os.getenv(BRIDGE_TOKEN_FILE_ENV) or subscription_cli.bridge_token_file_default()
    try:
        with open(path, encoding="utf-8") as handle:
            return handle.read().strip()
    except OSError:
        return ""


_CONNECT_TIMEOUT_SECONDS = 5.0  # a dropped-packet bridge address must fail fast, not after the read budget


def _client(timeout: httpx.Timeout) -> httpx.Client:
    # No proxy env, no redirects: the bearer token must only ever reach the configured bridge.
    return httpx.Client(
        trust_env=False,
        follow_redirects=False,
        timeout=timeout,
    )


def _headers() -> dict[str, str]:
    return {"Authorization": f"Bearer {bridge_token()}"}


def error_message(kind: str, *, cli_version: object = None) -> str:
    """Public messages are selected locally, including for older bridge errors."""
    if kind == subscription_cli.ERR_CODEX_TOOL_LOCKDOWN:
        return subscription_cli.codex_lockdown_message(cli_version)
    return {
        subscription_cli.ERR_TOOL_LOCKDOWN: subscription_cli.TOOL_LOCKDOWN_MESSAGE,
        subscription_cli.ERR_RATE_LIMITED: subscription_cli.USAGE_LIMIT_MESSAGE,
        subscription_cli.ERR_BRIDGE_UNAVAILABLE: BRIDGE_DOWN_MESSAGE,
        subscription_cli.ERR_BRIDGE_UNAUTHORIZED: BRIDGE_UNAUTHORIZED_MESSAGE,
        subscription_cli.ERR_TIMEOUT: "The subscription request timed out.",
        subscription_cli.ERR_NOT_INSTALLED: "The subscription CLI is not installed.",
        subscription_cli.ERR_NOT_LOGGED_IN: "Sign in to the subscription CLI and retry.",
        subscription_cli.ERR_INVALID_REQUEST: "The subscription request was invalid.",
    }.get(kind, "The subscription CLI could not produce a report. Check subscription status.")


def is_ready(info: dict) -> bool:
    return all(info.get(key) is True for key in ("installed", "logged_in", "subscription", "tools_disabled"))


def _error_from_response(response: httpx.Response) -> SubscriptionCliError:
    if response.status_code == 401:
        return SubscriptionCliError(subscription_cli.ERR_BRIDGE_UNAUTHORIZED, BRIDGE_UNAUTHORIZED_MESSAGE)
    try:
        body = response.json()
    except ValueError:
        body = None
    if isinstance(body, dict) and body.get("error"):
        kind = str(body["error"])
        version = body.get("cli_version")
        return SubscriptionCliError(kind, error_message(kind, cli_version=version), cli_version=version)
    return SubscriptionCliError(
        subscription_cli.ERR_FAILED,
        f"The subscription helper returned an unexpected response ({response.status_code}).",
    )


def _bridge_request(method: str, url: str, *, timeout: httpx.Timeout, **kwargs: Any) -> httpx.Response:
    """Send one bridge request; connection failures become ``bridge_unavailable``."""
    if not bridge_token():
        raise SubscriptionCliError(subscription_cli.ERR_BRIDGE_UNAUTHORIZED, BRIDGE_TOKEN_UNREADABLE_MESSAGE)
    try:
        with _client(timeout) as client:
            response = client.request(method, url, headers=_headers(), **kwargs)
    except httpx.ConnectTimeout as exc:
        raise SubscriptionCliError(subscription_cli.ERR_BRIDGE_UNAVAILABLE, BRIDGE_DOWN_MESSAGE) from exc
    except httpx.TimeoutException as exc:
        raise SubscriptionCliError(subscription_cli.ERR_TIMEOUT, "The subscription helper timed out.") from exc
    except httpx.TransportError as exc:
        raise SubscriptionCliError(subscription_cli.ERR_BRIDGE_UNAVAILABLE, BRIDGE_DOWN_MESSAGE) from exc
    if response.headers.get(subscription_cli.BRIDGE_IDENTITY_HEADER) != "1":
        raise SubscriptionCliError(subscription_cli.ERR_BRIDGE_UNAVAILABLE, BRIDGE_FOREIGN_MESSAGE)
    return response


def generate(
    cli: str, *, system_prompt: str, prompt: str, model: str = "", timeout_seconds: float | None = None
) -> str:
    """Run one report turn through ``cli`` (``claude`` / ``codex``), locally or via the bridge.

    Raises:
        SubscriptionCliError: for every failure, with a message safe to show the analyst.
    """
    base = bridge_url()
    if timeout_seconds is not None and timeout_seconds <= 0:
        raise SubscriptionCliError(subscription_cli.ERR_TIMEOUT, "The job deadline was reached.")
    if not base:
        timeout_options = {"timeout": timeout_seconds} if timeout_seconds is not None else {}
        return subscription_cli.run_subscription_cli(
            cli, system_prompt=system_prompt, prompt=prompt, model=model, **timeout_options
        )

    payload = {"cli": cli, "model": model, "system_prompt": system_prompt, "prompt": prompt}
    if timeout_seconds is not None:
        payload["timeout_seconds"] = timeout_seconds
    # Worst case: wait out the bridge queue, run the pre-run status checks, then the report itself.
    read_budget = (
        subscription_cli.SUBSCRIPTION_TIMEOUT_SECONDS
        + 2 * subscription_cli.STATUS_TIMEOUT_SECONDS
        + subscription_cli.BRIDGE_QUEUE_TIMEOUT_SECONDS
        + 30
    )
    if timeout_seconds is not None:
        read_budget = min(read_budget, timeout_seconds)
    timeout = httpx.Timeout(read_budget, connect=min(_CONNECT_TIMEOUT_SECONDS, read_budget))
    response = _bridge_request("POST", f"{base}/v2/generate", timeout=timeout, json=payload)
    if response.status_code != 200:
        raise _error_from_response(response)
    try:
        text = response.json().get("text")
    except (ValueError, AttributeError):
        text = None
    if not isinstance(text, str):
        raise SubscriptionCliError(subscription_cli.ERR_FAILED, "The subscription helper returned an invalid response.")
    return text


def _unavailable_status(cli: str, detail: str, transport: str) -> dict:
    return {
        "cli": cli,
        "installed": False,
        "version": None,
        "logged_in": False,
        "subscription": False,
        "detail": detail,
        "transport": transport,
    }


def status(cli: str) -> dict:
    """The CLI status dict plus ``transport``; never raises."""
    base = bridge_url()
    if not base:
        try:
            return {**subscription_cli.cli_status(cli), "transport": "local"}
        except Exception as exc:
            logger.error("Local subscription CLI status check failed: %s", type(exc).__name__)
            return _unavailable_status(cli, "Could not check the local CLI.", "local")

    try:
        timeout = httpx.Timeout(subscription_cli.STATUS_TIMEOUT_SECONDS + 10, connect=_CONNECT_TIMEOUT_SECONDS)
        response = _bridge_request("GET", f"{base}/v1/status", timeout=timeout, params={"cli": cli})
        if response.status_code != 200:
            raise _error_from_response(response)
        body = response.json()
        if not isinstance(body, dict):
            raise ValueError("status body is not an object")
        if "tools_disabled" not in body and body.get("subscription") is True:
            body["detail"] = "Update and restart the subscription helper to verify tool-free report mode."
        return {**body, "transport": "bridge"}
    except SubscriptionCliError as exc:
        return _unavailable_status(cli, exc.message, "bridge")
    except Exception:
        logger.warning("Subscription bridge status check failed")
        return _unavailable_status(cli, "The subscription helper returned an invalid response.", "bridge")


__all__ = [
    "BRIDGE_URL_ENV",
    "BRIDGE_TOKEN_ENV",
    "BRIDGE_TOKEN_FILE_ENV",
    "bridge_url",
    "bridge_token",
    "generate",
    "status",
]
