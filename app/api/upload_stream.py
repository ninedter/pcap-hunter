"""Bounded multipart capture intake without Starlette's temporary-file spool."""

from __future__ import annotations

import os
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from fastapi import HTTPException, Request
from python_multipart.exceptions import FormParserError
from python_multipart.multipart import MultipartParser, parse_options_header

from app.api.validation import is_valid_pcap_magic

MAX_BOUNDARY_BYTES = 200
MAX_HEADER_FIELD_BYTES = 256
MAX_HEADER_VALUE_BYTES = 8 * 1024
MAX_PART_HEADERS_BYTES = 16 * 1024


@dataclass(frozen=True)
class UploadedCapture:
    """A validated capture written directly to its final upload path."""

    filename: str
    path: Path
    size: int


async def stream_capture_multipart(
    request: Request,
    *,
    field_name: str,
    destination: Callable[[int, str], Path],
    max_files: int,
    max_file_bytes: int,
    max_total_bytes: int,
    allow_fields: bool = True,
) -> tuple[list[UploadedCapture], dict[str, str]]:
    """Parse a multipart request directly into capture files with bounded accounting.

    Content-Length is checked before the request stream is touched. A small
    envelope allowance covers multipart headers and boundaries; the parser
    independently enforces exact file, batch, and request byte counts.
    """
    media_type, options = parse_options_header(request.headers.get("content-type"))
    boundary = options.get(b"boundary")
    if media_type != b"multipart/form-data" or not boundary:
        raise HTTPException(status_code=415, detail="multipart_form_data_required")
    if len(boundary) > MAX_BOUNDARY_BYTES:
        raise HTTPException(status_code=413, detail="Multipart boundary is too large")

    max_request_bytes = max_total_bytes + max(64 * 1024, max_files * 16 * 1024)
    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            declared = int(content_length)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="invalid_content_length") from exc
        if declared < 0:
            raise HTTPException(status_code=400, detail="invalid_content_length")
        if declared > max_request_bytes:
            raise HTTPException(status_code=413, detail="Upload is too large for this request")

    uploads: list[UploadedCapture] = []
    fields: dict[str, str] = {}
    created: list[Path] = []
    header_field = bytearray()
    header_value = bytearray()
    headers: dict[bytes, bytes] = {}
    current_name = ""
    current_filename: str | None = None
    current_path: Path | None = None
    current_file = None
    current_bytes = 0
    total_file_bytes = 0
    field_data = bytearray()
    raw_bytes = 0
    complete = False
    part_count = 0
    part_header_bytes = 0

    def on_part_begin() -> None:
        nonlocal headers, current_name, current_filename, current_path, current_file
        nonlocal current_bytes, field_data, part_count, part_header_bytes
        part_count += 1
        if part_count > max_files + 8:
            raise HTTPException(status_code=413, detail="Upload has too many multipart parts")
        headers = {}
        current_name = ""
        current_filename = None
        current_path = None
        current_file = None
        current_bytes = 0
        field_data = bytearray()
        header_field.clear()
        header_value.clear()
        part_header_bytes = 0

    def on_header_field(data: bytes, start: int, end: int) -> None:
        nonlocal part_header_bytes
        size = end - start
        if len(header_field) + size > MAX_HEADER_FIELD_BYTES or part_header_bytes + size > MAX_PART_HEADERS_BYTES:
            raise HTTPException(status_code=413, detail="Multipart headers are too large")
        part_header_bytes += size
        header_field.extend(data[start:end])

    def on_header_value(data: bytes, start: int, end: int) -> None:
        nonlocal part_header_bytes
        size = end - start
        if len(header_value) + size > MAX_HEADER_VALUE_BYTES or part_header_bytes + size > MAX_PART_HEADERS_BYTES:
            raise HTTPException(status_code=413, detail="Multipart headers are too large")
        part_header_bytes += size
        header_value.extend(data[start:end])

    def on_header_end() -> None:
        headers[bytes(header_field).lower()] = bytes(header_value)
        header_field.clear()
        header_value.clear()

    def on_headers_finished() -> None:
        nonlocal current_name, current_filename, current_path, current_file
        disposition, params = parse_options_header(headers.get(b"content-disposition"))
        if disposition != b"form-data" or b"name" not in params:
            raise HTTPException(status_code=422, detail="invalid_multipart_part")
        current_name = params[b"name"].decode("utf-8", "replace")
        if b"filename" not in params:
            if not allow_fields:
                raise HTTPException(422, "agent_submissions_accept_capture_only")
            return
        if current_name != field_name:
            raise HTTPException(status_code=422, detail="unexpected_upload_field")
        if len(uploads) >= max_files:
            raise HTTPException(status_code=422, detail=f"maximum_{max_files}_captures")
        current_filename = params[b"filename"].decode("utf-8", "replace")[:255]
        current_path = destination(len(uploads), current_filename)
        current_path.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        current_file = os.fdopen(os.open(current_path, flags, 0o600), "wb")
        created.append(current_path)

    def on_part_data(data: bytes, start: int, end: int) -> None:
        nonlocal current_bytes, total_file_bytes
        part = data[start:end]
        if current_file is not None:
            current_bytes += len(part)
            total_file_bytes += len(part)
            if current_bytes > max_file_bytes:
                raise HTTPException(status_code=413, detail=f"{current_filename}: file is too large")
            if total_file_bytes > max_total_bytes:
                raise HTTPException(status_code=413, detail="Upload batch is too large")
            current_file.write(part)
        else:
            field_data.extend(part)
            if len(field_data) > 64 * 1024 or sum(map(len, fields.values())) + len(field_data) > 64 * 1024:
                raise HTTPException(status_code=413, detail="Upload form fields are too large")

    def on_part_end() -> None:
        nonlocal current_file
        if current_file is None:
            fields[current_name] = field_data.decode("utf-8", "replace")
            return
        current_file.close()
        current_file = None
        assert current_path is not None
        with current_path.open("rb") as capture:
            head = capture.read(8)
        if not is_valid_pcap_magic(head):
            raise HTTPException(status_code=415, detail=f"{current_filename}: invalid PCAP or PCAPNG file")
        uploads.append(UploadedCapture(current_filename or "capture.pcap", current_path, current_bytes))

    def on_end() -> None:
        nonlocal complete
        complete = True

    try:
        parser = MultipartParser(
            boundary,
            max_header_size=MAX_PART_HEADERS_BYTES + MAX_HEADER_FIELD_BYTES + 4,
            callbacks={
                "on_part_begin": on_part_begin,
                "on_header_field": on_header_field,
                "on_header_value": on_header_value,
                "on_header_end": on_header_end,
                "on_headers_finished": on_headers_finished,
                "on_part_data": on_part_data,
                "on_part_end": on_part_end,
                "on_end": on_end,
            },
        )
        async for chunk in request.stream():
            raw_bytes += len(chunk)
            if raw_bytes > max_request_bytes:
                raise HTTPException(status_code=413, detail="Upload is too large for this request")
            parser.write(chunk)
        parser.finalize()
        if not complete:
            raise HTTPException(status_code=400, detail="incomplete_multipart_upload")
        if not uploads:
            raise HTTPException(status_code=422, detail="at_least_one_capture_required")
    except BaseException as exc:
        if current_file is not None:
            current_file.close()
        for path in created:
            path.unlink(missing_ok=True)
        if isinstance(exc, FormParserError):
            raise HTTPException(status_code=400, detail="invalid_multipart_upload") from exc
        raise
    return uploads, fields
