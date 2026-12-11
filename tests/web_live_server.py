"""Run the workbench under real Uvicorn so a test can read its actual access log."""

from __future__ import annotations

import contextlib
import logging
import socket
import threading
import time
from collections.abc import Iterator

import httpx
import uvicorn


class _Collector(logging.Handler):
    def __init__(self) -> None:
        super().__init__(level=logging.INFO)
        self.lines: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.lines.append(record.getMessage())


@contextlib.contextmanager
def serving(app) -> Iterator[tuple[httpx.Client, list[str]]]:
    """Serve ``app`` with Uvicorn on a free loopback port.

    Yields a client bound to that port and the list of lines Uvicorn's own
    ``uvicorn.access`` logger has written, one per answered request. Uvicorn
    writes the line before it sends the response head, so the line for a
    request is in the list by the time the client call returns.
    """
    access = logging.getLogger("uvicorn.access")
    collector = _Collector()
    saved = (access.level, access.disabled)
    access.addHandler(collector)
    access.setLevel(logging.INFO)
    access.disabled = False

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))  # the OS picks a free ephemeral port
    port = listener.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(app, log_config=None, lifespan="off", access_log=True))
    thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 10
        while not server.started:
            if time.monotonic() > deadline or not thread.is_alive():
                raise RuntimeError("uvicorn did not start")
            time.sleep(0.01)
        with httpx.Client(base_url=f"http://127.0.0.1:{port}", follow_redirects=False, trust_env=False) as client:
            yield client, collector.lines
    finally:
        server.should_exit = True
        thread.join(timeout=10)
        listener.close()
        access.removeHandler(collector)
        access.setLevel(saved[0])
        access.disabled = saved[1]


def request_target(line: str) -> str:
    """The request target inside one access-log line: ``… "GET /x?y=1 HTTP/1.1" 200``."""
    return line.split('"')[1].split(" ")[1]
