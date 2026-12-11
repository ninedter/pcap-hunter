"""Browser request boundaries for the loopback-only workbench."""

from __future__ import annotations

import logging
import re
import secrets
from functools import partial
from urllib.parse import quote, unquote_plus, urlsplit

from fastapi.exceptions import ResponseValidationError
from pydantic import ValidationError
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse, Response

logger = logging.getLogger(__name__)

_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
_SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
_SESSION_COOKIE = "pcap_hunter_ui_session"
_TOKEN_PARAMETER = "token"
# RFC 3986 query characters kept as sent when the sign-in redirect echoes
# non-token parameters into Location, plus "%" so existing percent-escapes stay
# intact. Everything else (control characters, "#", "\", non-ASCII) is encoded.
# app/web/app.py imports it for the query it echoes into its own redirects.
_LOCATION_QUERY_SAFE = "/!$&'()*+,;=:@%?"

# Content-Security-Policy for the built React workbench and its UI API.
#
# The AI report is attacker-influenced text rendered as markdown in this
# origin, next to an unauthenticated local API. The policy makes the browser
# refuse anything the shipped bundle does not need, so a rendering bug cannot
# run injected script, load or post to another origin, or be framed.
#
# Every source is same-origin. What the built client was checked to need
# (web: index.html, vite.config.mjs, src/, and the dist
# bundle loaded in headless Chrome with violations logged):
#   - scripts: one module entry plus same-origin chunks; no inline script,
#     no eval/new Function, no workers.
#   - styles: one same-origin stylesheet. React applies ``style`` props through
#     the CSSOM, which CSP does not restrict. 'unsafe-inline' is the single
#     allowance beyond 'self': it was NOT needed on the pages exercised, and is
#     kept only as a compatibility margin for markup-level styles that chart or
#     map library updates and React's <style> hoisting can introduce. Inline
#     *script* stays blocked either way.
#   - images: only the same-origin logo. Report markdown images are replaced by
#     placeholders in the client, and data:/blob: images are not allowed here.
#   - network: only same-origin /api/ui calls. The world map uses the bundled
#     world-atlas geometry (the map library's remote-URL loader is never given
#     a URL); fonts are system fonts.
#   - evidence exports are blob: downloads through <a download>, and the PDF
#     report is served as an attachment; CSP governs neither.
CONTENT_SECURITY_POLICY = "; ".join(
    (
        "default-src 'self'",
        "script-src 'self'",
        "style-src 'self' 'unsafe-inline'",
        "img-src 'self'",
        "font-src 'self'",
        "connect-src 'self'",
        "object-src 'none'",
        "base-uri 'self'",
        "frame-ancestors 'none'",
        "form-action 'self'",
    )
)


# The HTML case report shown inside the Reports screen. Its sections are
# capture-derived and attacker-influenced, so the document gets a stricter
# policy than the workbench: no script and no network at all, a sandboxed
# opaque origin, and framing only by this workbench. Inline styles and the
# data: logo are its only allowances. The parent page frames it with
# sandbox="" as well; the workbench policy (frame-src via default-src 'self')
# also blocks the frame from navigating to another origin.
REPORT_DOCUMENT_POLICY = "; ".join(
    (
        "default-src 'none'",
        "style-src 'unsafe-inline'",
        "img-src data:",
        "base-uri 'none'",
        "form-action 'none'",
        "frame-ancestors 'self'",
        "sandbox",
    )
)
_REPORT_DOCUMENT_PATH = re.compile(r"/api/ui/cases/[^/]+/report\.html")


def _harden(response: Response, *, api: bool, report_document: bool = False) -> Response:
    """Attach the browser-hardening headers to any response this app sends."""
    response.headers["Content-Security-Policy"] = REPORT_DOCUMENT_POLICY if report_document else CONTENT_SECURITY_POLICY
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN" if report_document else "DENY"
    response.headers["Referrer-Policy"] = "same-origin"
    if api:
        response.headers["Cache-Control"] = "no-store"
    return response


def _names_token(part: bytes) -> bool:
    """Whether one raw ``name=value`` query piece carries a token, however spelled.

    The name is decoded the way Starlette's ``QueryParams`` decodes it, so an
    encoded ``tok%65n`` counts, and it is compared without regard to case, so
    ``Token``, ``TOKEN`` and ``%54oken`` count too. Only the exact lowercase
    name signs in; any capitalisation is still treated as a credential and kept
    out of logs and redirects.
    """
    return unquote_plus(part.partition(b"=")[0].decode("latin-1")).casefold() == _TOKEN_PARAMETER


def _has_token_parameter(query_string: bytes) -> bool:
    return any(_names_token(part) for part in query_string.split(b"&"))


def _without_token_parameter(query_string: bytes) -> bytes:
    """Return the query as sent, minus every token parameter in any spelling.

    Every other parameter keeps its bytes and its place, including repeats and
    percent-encoded values.
    """
    return b"&".join(part for part in query_string.split(b"&") if not _names_token(part))


def query_without_token(request: Request) -> bytes:
    """Return the request's query string as sent, without the launch token.

    In token mode a handler's request already carries that query: every token
    parameter, in any capitalisation, is gone and the rest is as sent. A
    handler that passes the query on, such as a redirect, reads it here.
    """
    return request.scope.get("query_string", b"")


# Where the middleware leaves the token-free query of a token-bearing request
# for ``_HandlerQuery``. Uvicorn's access logger does not read this key.
_HANDLER_QUERY = "pcap_hunter.handler_query"


class _HandlerQuery:
    """Give handlers the token-free query without putting it in the access log.

    Uvicorn's access logger reads ``query_string`` from the scope dict the
    server created, when the response starts. FastAPI binds endpoint arguments
    from ``query_string`` in the scope it is called with. For a token-bearing
    request the middleware empties the server's scope, so nothing in the query
    is logged, and this wrapper calls the application with a copy of the scope
    that carries every non-token parameter as sent. Any other request passes
    through with the server's own scope, untouched.
    """

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] == "http" and _HANDLER_QUERY in scope:
            # Created here so the copy and the server's scope share one
            # request.state, as they would without the copy.
            scope.setdefault("state", {})
            scope = {**scope, "query_string": scope[_HANDLER_QUERY]}
            del scope[_HANDLER_QUERY]
        await self.app(scope, receive, send)


def _origin(value: str) -> tuple[str, str, int] | None:
    try:
        parsed = urlsplit(value)
        if (
            parsed.scheme not in {"http", "https"}
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.path not in {"", "/"}
            or parsed.query
            or parsed.fragment
        ):
            return None
        return parsed.scheme, parsed.hostname, parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError:
        return None


class LocalWorkbenchMiddleware(BaseHTTPMiddleware):
    """Reject rebinding hosts, unauthenticated API calls, and form writes.

    Token authentication is optional for shared local hosts. Agents and remote
    clients should use the authenticated integrations API.
    """

    def __init__(self, app, *, launch_token: str | None = None):
        super().__init__(_HandlerQuery(app))
        self._launch_token = launch_token
        self._session_token = secrets.token_urlsafe(32) if launch_token else None

    def _session_valid(self, cookie: str) -> bool:
        if not self._launch_token:
            return True
        return self._session_token is not None and secrets.compare_digest(cookie.encode(), self._session_token.encode())

    async def dispatch(self, request: Request, call_next):
        path = request.scope["path"]
        api = path == "/api/ui" or path.startswith("/api/ui/")
        # Only the exact lowercase name signs in (below). Redaction is broader:
        # a token parameter in any capitalisation is removed.
        token_values = request.query_params.getlist(_TOKEN_PARAMETER) if self._launch_token else []
        if self._launch_token and _has_token_parameter(request.scope["query_string"]):
            # A token-bearing request is logged without its query: the server's
            # scope, which Uvicorn's access logger reads when the response
            # starts, is emptied before any response or log, so neither the
            # token nor a second credential sent beside it is recorded.
            # Handlers still receive every other parameter (an upload's
            # egress_policy and include_llm, a redirect's privacy flag) as
            # sent: _HandlerQuery calls them with a scope of their own.
            request.scope[_HANDLER_QUERY] = _without_token_parameter(request.scope["query_string"])
            request.scope["query_string"] = b""

        def reject(detail: str, status_code: int) -> Response:
            return _harden(JSONResponse({"detail": detail}, status_code=status_code), api=api)

        target = _origin(f"{request.scope['scheme']}://{request.headers.get('host', '')}")
        if target is None or target[1] not in _LOCAL_HOSTS:
            return reject("local_workbench_host_required", 400)

        if self._launch_token and path == "/" and token_values:
            remaining_query = request.scope.pop(_HANDLER_QUERY, b"")
            if (
                request.method != "GET"
                or len(token_values) != 1
                or not secrets.compare_digest(token_values[0].encode(), self._launch_token.encode())
            ):
                response = JSONResponse({"detail": "invalid_ui_token"}, status_code=403)
            else:
                location = f"/?{quote(remaining_query, safe=_LOCATION_QUERY_SAFE)}" if remaining_query else "/"
                response = RedirectResponse(location, status_code=303)
                response.set_cookie(
                    _SESSION_COOKIE,
                    self._session_token,
                    httponly=True,
                    samesite="strict",
                    path="/",
                    secure=request.scope["scheme"] == "https",
                )
            _harden(response, api=True)
            response.headers["Referrer-Policy"] = "no-referrer"
            return response

        if api:
            origin = request.headers.get("origin")
            fetch_site = request.headers.get("sec-fetch-site")
            if (origin is not None and _origin(origin) != target) or fetch_site in {"cross-site", "same-site"}:
                return reject("same_origin_required", 403)
            request.state.ui_session_valid = partial(self._session_valid, request.cookies.get(_SESSION_COOKIE, ""))
            if not request.state.ui_session_valid():
                return reject("ui_auth_required", 401)
            if request.method not in _SAFE_METHODS and request.url.path != "/api/ui/uploads":
                content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
                if content_type != "application/json":
                    return reject("json_content_type_required", 415)
                chunks, length = [], 0
                async for chunk in request.stream():
                    length += len(chunk)
                    if length > 65536:
                        return reject("json_request_too_large", 413)
                    chunks.append(chunk)
                request._body = b"".join(chunks)

        try:
            response = await call_next(request)
        except (ResponseValidationError, ValidationError) as exc:
            # Pydantic includes rejected input values in this exception. A new
            # secret field must fail closed without copying its value to logs.
            logger.error(
                "Invalid UI response in %s %s (%d fields)", request.method, request.url.path, len(exc.errors())
            )
            failure = JSONResponse({"detail": "internal_server_error"}, status_code=500)
            return _harden(failure, api=True)
        except Exception:
            # Without this, Starlette's outermost error handler answers with a bare
            # text/plain 500 that carries none of the hardening headers. The exception
            # text stays in the log and is never sent to the browser.
            logger.exception("Unhandled error in %s %s", request.method, request.url.path)
            failure = JSONResponse({"detail": "internal_server_error"}, status_code=500)
            return _harden(failure, api=True)  # an error page is never cacheable
        report_document = (
            response.status_code == 200
            and request.method in {"GET", "HEAD"}
            and _REPORT_DOCUMENT_PATH.fullmatch(path) is not None
            and response.headers.get("content-type", "").startswith("text/html")
        )
        return _harden(response, api=api, report_document=report_document)
