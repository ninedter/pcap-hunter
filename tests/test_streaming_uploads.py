"""Upload ingress must reject early and never retain incomplete captures."""

from __future__ import annotations

import asyncio
from dataclasses import replace
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from app.api.deps import get_settings
from app.database.repository import CaseRepository
from app.web import app as web_app


def _body(parts: list[tuple[str, str, bytes]]) -> bytes:
    chunks = []
    for field, filename, payload in parts:
        chunks.extend(
            [
                b"--boundary\r\n",
                f'Content-Disposition: form-data; name="{field}"; filename="{filename}"\r\n'.encode(),
                b"Content-Type: application/octet-stream\r\n\r\n",
                payload,
                b"\r\n",
            ]
        )
    return b"".join(chunks) + b"--boundary--\r\n"


def test_workbench_rejects_oversized_content_length_without_reading_body(monkeypatch, tmp_path):
    monkeypatch.setenv("PCAP_HUNTER_API_UPLOADS_DIR", str(tmp_path / "uploads"))
    monkeypatch.setattr(web_app, "get_repo", lambda: CaseRepository(db_path=str(tmp_path / "cases.db")))
    monkeypatch.setattr(web_app, "get_settings", lambda: replace(get_settings(), max_pcap_bytes=16))

    async def fail_stream():
        raise AssertionError("body was consumed")
        yield b""

    async def send():
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=web_app.create_app()), base_url="http://localhost"
        ) as client:
            return await client.post(
                "/api/ui/uploads",
                content=fail_stream(),
                headers={"Content-Type": "multipart/form-data; boundary=boundary", "Content-Length": "1000000"},
            )

    response = asyncio.run(send())
    assert response.status_code == 413
    assert "large" in response.json()["detail"].lower()
    assert not (tmp_path / "uploads").exists()


def test_api_rejects_oversized_content_length_without_reading_body(monkeypatch, tmp_path):
    monkeypatch.setenv("PCAP_HUNTER_API_KEY", "MAIN")
    monkeypatch.setenv("PCAP_HUNTER_API_DB_PATH", str(tmp_path / "api.db"))
    monkeypatch.setenv("PCAP_HUNTER_API_UPLOADS_DIR", str(tmp_path / "uploads"))
    get_settings.cache_clear()
    from app.api import app as api_app

    api_instance = api_app.create_app()
    api_instance.dependency_overrides[get_settings] = lambda: replace(get_settings(), max_pcap_bytes=16)

    async def fail_stream():
        raise AssertionError("body was consumed")
        yield b""

    async def send():
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=api_instance), base_url="http://testserver"
        ) as client:
            return await client.post(
                "/api/v1/pcaps",
                content=fail_stream(),
                headers={
                    "Authorization": "Bearer MAIN",
                    "Content-Type": "multipart/form-data; boundary=boundary",
                    "Content-Length": "1000000",
                },
            )

    try:
        response = asyncio.run(send())
    finally:
        get_settings.cache_clear()
    assert response.status_code == 413
    assert response.json()["code"] == "pcap_too_large"
    assert not (tmp_path / "uploads").exists()


def test_chunked_workbench_upload_aborts_and_removes_partial_files(monkeypatch, tmp_path):
    uploads = tmp_path / "uploads"
    repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
    monkeypatch.setenv("PCAP_HUNTER_API_UPLOADS_DIR", str(uploads))
    monkeypatch.setattr(web_app, "get_repo", lambda: repo)
    monkeypatch.setattr(web_app, "get_settings", lambda: replace(get_settings(), max_pcap_bytes=16))
    good = b"\xd4\xc3\xb2\xa1" + b"a" * 8
    too_big = b"\xd4\xc3\xb2\xa1" + b"b" * 40
    payload = _body([("files", "good.pcap", good), ("files", "large.pcap", too_big)])

    async def chunks():
        for offset in range(0, len(payload), 7):
            yield payload[offset : offset + 7]

    async def send():
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=web_app.create_app()), base_url="http://localhost"
        ) as client:
            return await client.post(
                "/api/ui/uploads",
                content=chunks(),
                headers={"Content-Type": "multipart/form-data; boundary=boundary"},
            )

    response = asyncio.run(send())
    assert response.status_code == 413
    assert list(uploads.glob("*")) == []
    assert repo.list_cases() == []


def test_malformed_multipart_returns_400_without_retained_file(monkeypatch, tmp_path):
    uploads = tmp_path / "uploads"
    monkeypatch.setenv("PCAP_HUNTER_API_UPLOADS_DIR", str(uploads))
    monkeypatch.setattr(web_app, "get_settings", lambda: replace(get_settings(), max_pcap_bytes=16))

    response = TestClient(web_app.create_app(), base_url="http://localhost").post(
        "/api/ui/uploads",
        content=b"not a multipart body",
        headers={"Content-Type": "multipart/form-data; boundary=boundary"},
    )
    assert response.status_code == 400
    assert not uploads.exists()


def test_chunked_api_upload_aborts_and_removes_partial_file(monkeypatch, tmp_path):
    from app.api import app as api_app
    from app.api.deps import get_queue, get_repo

    uploads = tmp_path / "uploads"
    monkeypatch.setenv("PCAP_HUNTER_API_KEY", "MAIN")
    monkeypatch.setenv("PCAP_HUNTER_API_DB_PATH", str(tmp_path / "api.db"))
    monkeypatch.setenv("PCAP_HUNTER_API_UPLOADS_DIR", str(uploads))
    get_settings.cache_clear()
    get_repo.cache_clear()
    get_queue.cache_clear()
    api_instance = api_app.create_app()
    api_instance.dependency_overrides[get_settings] = lambda: replace(get_settings(), max_pcap_bytes=16)
    payload = _body([("pcap", "large.pcap", b"\xd4\xc3\xb2\xa1" + b"x" * 40)])

    async def chunks():
        for offset in range(0, len(payload), 7):
            yield payload[offset : offset + 7]

    async def send():
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=api_instance), base_url="http://testserver"
        ) as client:
            return await client.post(
                "/api/v1/pcaps",
                content=chunks(),
                headers={"Authorization": "Bearer MAIN", "Content-Type": "multipart/form-data; boundary=boundary"},
            )

    try:
        response = asyncio.run(send())
        assert response.status_code == 413
        assert response.json()["code"] == "pcap_too_large"
        assert list(uploads.glob("*")) == []
        assert get_repo().list_cases() == []
    finally:
        get_settings.cache_clear()
        get_repo.cache_clear()
        get_queue.cache_clear()


def test_normal_multifile_workbench_upload_enqueues_each_capture(monkeypatch, tmp_path):
    uploads = tmp_path / "uploads"
    repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
    monkeypatch.setenv("PCAP_HUNTER_API_UPLOADS_DIR", str(uploads))
    monkeypatch.setattr(web_app, "get_repo", lambda: repo)
    monkeypatch.setattr(web_app, "_pipeline_options", lambda include_llm, egress_policy=None: {})

    class Queue:
        def __init__(self):
            self.paths = []

        def enqueue(self, submission):
            self.paths.append(submission.pcap_path)
            return f"j_{len(self.paths)}"

    queue = Queue()
    monkeypatch.setattr(web_app, "get_queue", lambda: queue)
    payload = b"\xd4\xc3\xb2\xa1" + b"\x00" * 20
    response = TestClient(web_app.create_app(), base_url="http://localhost").post(
        "/api/ui/uploads",
        files=[("files", ("one.pcap", payload)), ("files", ("two.pcapng", b"\x0a\x0d\x0d\x0a" + payload))],
    )
    assert response.status_code == 202, response.text
    assert len(response.json()["jobs"]) == 2
    assert [Path(path).read_bytes() for path in queue.paths] == [payload, b"\x0a\x0d\x0d\x0a" + payload]


@pytest.mark.parametrize(
    "bad_header",
    [
        b"X" * 300 + b": v\r\n",
        b"X-Large: " + b"v" * 9000 + b"\r\n",
        b"X-A: " + b"a" * 6000 + b"\r\nX-B: " + b"b" * 6000 + b"\r\nX-C: " + b"c" * 6000 + b"\r\n",
    ],
)
def test_oversized_multipart_headers_remove_earlier_upload(monkeypatch, tmp_path, bad_header):
    uploads = tmp_path / "uploads"
    monkeypatch.setenv("PCAP_HUNTER_API_UPLOADS_DIR", str(uploads))
    body = _body([("files", "good.pcap", b"\xd4\xc3\xb2\xa1" + b"x" * 8)])[: -len(b"--boundary--\r\n")]
    body += (
        b"--boundary\r\n" + bad_header + b'Content-Disposition: form-data; name="files"; filename="two.pcap"\r\n\r\n'
    )
    body += b"\xd4\xc3\xb2\xa1" + b"y" * 8 + b"\r\n--boundary--\r\n"
    response = TestClient(web_app.create_app(), base_url="http://localhost").post(
        "/api/ui/uploads", content=body, headers={"Content-Type": "multipart/form-data; boundary=boundary"}
    )
    assert response.status_code == 413
    assert list(uploads.glob("*")) == []


def test_oversized_multipart_boundary_is_rejected_without_body_read(monkeypatch, tmp_path):
    monkeypatch.setenv("PCAP_HUNTER_API_UPLOADS_DIR", str(tmp_path / "uploads"))

    async def fail_stream():
        raise AssertionError("body was consumed")
        yield b""

    async def send():
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=web_app.create_app()), base_url="http://localhost"
        ) as client:
            return await client.post(
                "/api/ui/uploads",
                content=fail_stream(),
                headers={"Content-Type": "multipart/form-data; boundary=" + "X" * 201},
            )

    response = asyncio.run(send())
    assert response.status_code == 413
    assert not (tmp_path / "uploads").exists()
