"""Host-side HTTP bridge that lets the Docker workbench use the analyst's signed-in CLIs.

Run on the host with ``make subscription-bridge``. The container cannot reach the host's
Claude Code / Codex logins, so it POSTs the prompt here and this process runs the
locked-down CLI (see ``app.llm.subscription_cli``).

Security model: loopback bind, bearer token (file mode 0600), and any request carrying an
``Origin`` header is refused so a web page in the analyst's browser cannot drive it.
Prompt and response text and the token are never logged.

STDLIB ONLY: runs under a bare system ``python3`` with just the repo on ``PYTHONPATH``.
"""

from __future__ import annotations

import argparse
import errno
import hmac
import json
import logging
import math
import os
import pathlib
import secrets
import stat
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from app.llm import subscription_cli
from app.llm.subscription_cli import SubscriptionCliError

logger = logging.getLogger(__name__)

# One CLI run at a time: subscriptions are rate limited and the CLIs are heavy.
_GENERATE_LOCK = threading.Semaphore(1)

_STRING_FIELDS = ("model", "system_prompt", "prompt")


def _read_token(path: pathlib.Path) -> str | None:
    if path.is_symlink():
        raise ValueError("Bridge token path must not be a symlink")
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "r", encoding="utf-8") as fh:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("Bridge token path must be a regular file")
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        else:
            os.chmod(path, 0o600)
        return fh.read().strip() or None


def ensure_token(path: pathlib.Path) -> str:
    """Read the private token, publishing one complete value across concurrent first starts."""
    path = pathlib.Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if existing := _read_token(path):
        return existing
    # The token inode changes on publication. Keep a stable lock beside it for all initializers.
    lock = path.with_name(path.name + ".lock")
    if lock.is_symlink():
        raise ValueError("Bridge token lock must not be a symlink")
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(lock, flags, 0o600), "r+b") as lease:
        if not stat.S_ISREG(os.fstat(lease.fileno()).st_mode):
            raise ValueError("Bridge token lock must be a regular file")
        if os.name == "nt":
            import msvcrt

            try:
                msvcrt.locking(lease.fileno(), msvcrt.LK_LOCK, 1)
            except OSError:
                # A slow first initializer may have published its token while we waited.
                if existing := _read_token(path):
                    return existing
                raise
        else:
            import fcntl

            fcntl.flock(lease.fileno(), fcntl.LOCK_EX)
        if existing := _read_token(path):
            return existing
        token = secrets.token_urlsafe(32)
        fd, pending = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as temporary:
                temporary.write(token + "\n")
                temporary.flush()
                os.fsync(temporary.fileno())
            os.replace(pending, path)
            if os.name != "nt":
                directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(directory)
                except OSError as error:
                    if error.errno not in (errno.EINVAL, errno.ENOTSUP):
                        raise
                finally:
                    os.close(directory)
        finally:
            pathlib.Path(pending).unlink(missing_ok=True)
        return token


class _Handler(BaseHTTPRequestHandler):
    server_version = "pcap-hunter-bridge"
    protocol_version = "HTTP/1.1"

    # Set by make_server on the server instance.
    @property
    def _token(self) -> str:
        return self.server.bridge_token  # type: ignore[attr-defined]

    def log_message(self, format: str, *args) -> None:  # noqa: A002 - silence default access log
        return

    def _send(self, status: int, payload: dict, *, cli: str = "-", started: float | None = None) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.send_header(subscription_cli.BRIDGE_IDENTITY_HEADER, "1")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True
        elapsed = time.monotonic() - started if started is not None else 0.0
        logger.info("%s %s cli=%s status=%d %.2fs", self.command, urlsplit(self.path).path, cli, status, elapsed)

    def _error(self, status: int, kind: str, message: str, **kw) -> None:
        self._send(status, {"error": kind, "message": message}, **kw)

    def _check_access(self) -> bool:
        """Origin check first, then the bearer token. Returns False after sending the error."""
        if self.headers.get("Origin") is not None:
            self._error(403, "origin_forbidden", "Browser-originated requests are not allowed.")
            return False
        supplied = self.headers.get("Authorization", "")
        expected = f"Bearer {self._token}"
        if not hmac.compare_digest(supplied.encode("utf-8"), expected.encode("utf-8")):
            self._error(401, subscription_cli.ERR_BRIDGE_UNAUTHORIZED, "Missing or wrong bridge token.")
            return False
        return True

    def _guarded(self, handler) -> None:
        """Run a handler; any unexpected failure still yields a JSON 500 and the request log line."""
        started = time.monotonic()
        try:
            handler(started)
        except Exception as exc:  # never drop the connection; log without payload
            logger.error("bridge request failed: %s", type(exc).__name__)
            try:
                self._error(500, subscription_cli.ERR_FAILED, "Unexpected bridge error.", started=started)
            except Exception:
                self.close_connection = True

    def do_GET(self) -> None:  # noqa: N802
        self._guarded(self._get)

    def do_POST(self) -> None:  # noqa: N802
        self._guarded(self._post)

    def _get(self, started: float) -> None:
        if not self._check_access():
            return
        parts = urlsplit(self.path)
        if parts.path != "/v1/status":
            self._error(404, "not_found", "Unknown path.", started=started)
            return
        cli = (parse_qs(parts.query).get("cli") or [""])[0]
        if cli not in subscription_cli.CLI_PROVIDERS:
            self._error(400, subscription_cli.ERR_INVALID_REQUEST, "Unknown cli.", started=started)
            return
        self._send(200, subscription_cli.cli_status(cli), cli=cli, started=started)

    def _post(self, started: float) -> None:
        if not self._check_access():
            return
        if urlsplit(self.path).path not in {"/v1/generate", "/v2/generate"}:
            self._error(404, "not_found", "Unknown path.", started=started)
            return
        err_kind = subscription_cli.ERR_INVALID_REQUEST
        length_raw = self.headers.get("Content-Length")
        if (
            length_raw is None
            or not (length_raw.isascii() and length_raw.isdigit())
            or int(length_raw) > subscription_cli.BRIDGE_MAX_BODY_BYTES
        ):
            self._error(413, err_kind, "Missing or oversized request body.", started=started)
            return
        raw = self.rfile.read(int(length_raw))
        try:
            data = json.loads(raw)
        except (ValueError, RecursionError):
            self._error(400, err_kind, "Body must be JSON.", started=started)
            return
        if not isinstance(data, dict):
            self._error(400, err_kind, "Body must be a JSON object.", started=started)
            return
        cli = data.get("cli")
        if cli not in subscription_cli.CLI_PROVIDERS:
            self._error(400, err_kind, "Unknown cli.", started=started)
            return
        if not all(isinstance(data.get(f), str) for f in _STRING_FIELDS):
            self._error(400, err_kind, "model, system_prompt and prompt must be strings.", cli=cli, started=started)
            return
        try:
            model = subscription_cli.validate_model(data["model"])
        except SubscriptionCliError as exc:
            self._error(400, err_kind, exc.message, cli=cli, started=started)
            return
        timeout_raw = data.get("timeout_seconds")
        if timeout_raw is not None and (
            isinstance(timeout_raw, bool)
            or not isinstance(timeout_raw, (int, float))
            or not math.isfinite(timeout_raw)
            or timeout_raw <= 0
        ):
            self._error(400, err_kind, "timeout_seconds must be a positive number.", cli=cli, started=started)
            return
        budget = (
            min(float(timeout_raw), subscription_cli.SUBSCRIPTION_TIMEOUT_SECONDS) if timeout_raw is not None else None
        )
        queue_timeout = (
            min(subscription_cli.BRIDGE_QUEUE_TIMEOUT_SECONDS, budget)
            if budget is not None
            else subscription_cli.BRIDGE_QUEUE_TIMEOUT_SECONDS
        )
        if not _GENERATE_LOCK.acquire(timeout=queue_timeout):
            self._error(
                503,
                subscription_cli.ERR_TIMEOUT,
                "The subscription helper is busy with another report. Try again when it finishes.",
                cli=cli,
                started=started,
            )
            return
        try:
            remaining = budget - (time.monotonic() - started) if budget is not None else None
            if remaining is not None and remaining <= 0:
                self._error(
                    503, subscription_cli.ERR_TIMEOUT, "The job deadline was reached.", cli=cli, started=started
                )
                return
            run_options = {"timeout": remaining} if remaining is not None else {}
            text = subscription_cli.run_subscription_cli(
                cli, system_prompt=data["system_prompt"], prompt=data["prompt"], model=model, **run_options
            )
        except SubscriptionCliError as exc:
            body = {"error": exc.kind, "message": exc.message}
            if exc.cli_version is not None:
                body["cli_version"] = exc.cli_version
            self._send(502, body, cli=cli, started=started)
            return
        except Exception as exc:  # never leak internals or prompt text
            logger.error("bridge generate failed: %s", type(exc).__name__)
            self._error(502, subscription_cli.ERR_FAILED, "Unexpected bridge error.", cli=cli, started=started)
            return
        finally:
            _GENERATE_LOCK.release()
        self._send(200, {"text": text}, cli=cli, started=started)


def make_server(host: str, port: int, token: str) -> ThreadingHTTPServer:
    """Build (but do not start) the bridge server."""
    server = ThreadingHTTPServer((host, port), _Handler)
    server.daemon_threads = True
    server.bridge_token = token  # type: ignore[attr-defined]
    return server


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Host helper that lets Docker use your signed-in Claude Code / Codex.")
    parser.add_argument("--host", default=subscription_cli.BRIDGE_HOST_DEFAULT)
    parser.add_argument("--port", type=int, default=subscription_cli.BRIDGE_PORT_DEFAULT)
    parser.add_argument("--token-file", default=subscription_cli.bridge_token_file_default())
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    token_path = pathlib.Path(args.token_file)
    token = ensure_token(token_path)
    try:
        server = make_server(args.host, args.port, token)
    except OSError as exc:
        reason = exc.strerror or exc.__class__.__name__
        print(
            f"Could not listen on {args.host}:{args.port} ({reason}). Another program may be using that port: "
            'start the helper with ARGS="--port <free port>" and set PCAP_HUNTER_SUBSCRIPTION_BRIDGE_URL to match.',
            file=sys.stderr,
        )
        return 1
    print(f"Subscription bridge listening on http://{args.host}:{server.server_address[1]}")
    print(f"Token file: {token_path}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
