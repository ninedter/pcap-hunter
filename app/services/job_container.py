"""Trusted, network-isolated capture parser container launch and output collection."""

from __future__ import annotations

import errno
import http.client
import json
import os
import re
import socket
import stat
import struct
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlencode

MAX_RESULT = 32 * 1024 * 1024


class DockerError(RuntimeError):
    def __init__(self, status):
        super().__init__(f"Docker operation failed ({status})")
        self.status = status


class DockerUnavailable(RuntimeError):
    """The Docker daemon could not be reached or did not answer in HTTP."""


class CleanupError(RuntimeError):
    """A parser may still be alive; never publish a terminal acknowledgement."""


class UnixConnection(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost", timeout=5)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


class Docker:
    def __init__(self, path="/var/run/docker.sock"):
        self.path = path

    def request(self, method, path, payload=None, maximum=512 * 1024, missing=False):
        body = None if payload is None else json.dumps(payload).encode()
        connection = UnixConnection(self.path)
        try:
            connection.request(method, "/v1.47" + path, body, {"Content-Type": "application/json"})
            response = connection.getresponse()
            raw = response.read(maximum + 1)
        except (OSError, http.client.HTTPException) as error:
            # Socket missing, refused, reset or timed out: a daemon problem, not a job problem.
            raise DockerUnavailable("Docker daemon is unreachable") from error
        finally:
            connection.close()
        if response.status == 404 and missing:
            return None
        if not 200 <= response.status < 300:
            raise DockerError(response.status)
        if len(raw) > maximum:
            raise ValueError("Docker response exceeds its limit")
        return raw

    def json(self, method, path, payload=None, **kwargs):
        raw = self.request(method, path, payload, **kwargs)
        return None if raw is None else json.loads(raw or b"{}")

    def read_file(self, container, path, maximum):
        # -I -S ignores PYTHONPATH, user-site hooks and Python environment overrides.
        # The immutable system interpreter opens a regular file without following links.
        program = """import os,stat,sys
try:
 fd=os.open(sys.argv[1],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
 with os.fdopen(fd,'rb') as source:
  metadata=os.fstat(source.fileno()); limit=int(sys.argv[2])
  if not stat.S_ISREG(metadata.st_mode) or metadata.st_size>limit:sys.exit(4)
  raw=source.read(limit+1)
  if len(raw)>limit:sys.exit(4)
 sys.stdout.buffer.write(raw)
except FileNotFoundError:sys.exit(3)
except Exception:sys.exit(4)
"""
        created = self.json(
            "POST",
            f"/containers/{container}/exec",
            {
                "AttachStdout": True,
                "AttachStderr": False,
                "User": "1000:1000",
                "Cmd": ["/usr/bin/python3.13", "-I", "-S", "-c", program, path, str(maximum)],
            },
        )
        exec_id = created["Id"]
        if not re.fullmatch(r"[a-f0-9]{64}", exec_id):
            raise ValueError("Invalid reader identity")
        raw = self.request(
            "POST", f"/exec/{exec_id}/start", {"Detach": False, "Tty": False}, maximum=maximum + 64 * 1024
        )
        status = self.json("GET", f"/exec/{exec_id}/json")
        if status.get("Running"):
            raise ValueError("Job reader did not finish")
        if status["ExitCode"] == 3:
            return None
        if status["ExitCode"] != 0:
            raise ValueError("Invalid job result file")
        return decode_stdout(raw, maximum)


def decode_stdout(raw, maximum):
    """Bound and validate Docker's non-TTY stdout frames before returning opaque bytes."""
    output, offset = bytearray(), 0
    while offset < len(raw):
        if len(raw) - offset < 8 or raw[offset : offset + 4] != b"\x01\x00\x00\x00":
            raise ValueError("Invalid job reader frame")
        length = struct.unpack(">I", raw[offset + 4 : offset + 8])[0]
        if offset + 8 + length > len(raw) or len(output) + length > maximum:
            raise ValueError("Oversized or truncated job reader output")
        output.extend(raw[offset + 8 : offset + 8 + length])
        offset += 8 + length
    return bytes(output)


def read_regular(path, maximum):
    return json.loads(_read_regular_bytes(path, maximum, "Invalid job input"))


@contextmanager
def _open_regular(path: Path, maximum: int, error_message: str):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        metadata = os.fstat(source.fileno())
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > maximum:
            raise ValueError(error_message)
        yield source


def read_bounded_result(source, maximum: int, error_message: str = "Invalid job result") -> bytes:
    raw = source.read(maximum + 1)
    if len(raw) > maximum:
        raise ValueError(error_message)
    return raw


def _read_regular_bytes(path: Path, maximum: int, error_message: str) -> bytes:
    with _open_regular(path, maximum, error_message) as source:
        return read_bounded_result(source, maximum, error_message)


@contextmanager
def open_job_result(path: Path, maximum: int):
    """Pin a regular result file while its writer is being removed."""
    with _open_regular(path, maximum, "Invalid job result") as source:
        yield source


def read_job_result(path: Path, maximum: int = MAX_RESULT) -> bytes | None:
    """Read a bounded, opaque result from a private bind after parser removal."""
    try:
        return _read_regular_bytes(path, maximum, "Invalid job result")
    except FileNotFoundError:
        return None
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise ValueError("Invalid job result") from error
        raise


def bind_job_mounts(capture: Path, upload_root: Path, results: Path) -> list[dict]:
    """Validate a staged capture and construct its single-job bind mounts.

    The caller owns the staging directories and must retain them until container
    removal. Sources must refer to the same paths as seen by the Docker daemon.
    """
    source = capture.resolve(strict=True)
    root = upload_root.resolve(strict=True)
    if capture.is_symlink() or not source.is_relative_to(root) or not source.is_file():
        raise ValueError("Invalid job capture")
    target = results.resolve(strict=True)
    if results.is_symlink() or not target.is_dir() or target.is_relative_to(root) or root.is_relative_to(target):
        raise ValueError("Invalid job result directory")
    return [
        {"Type": "bind", "Source": str(source), "Target": "/job/capture" + source.suffix.lower(), "ReadOnly": True},
        {"Type": "bind", "Source": str(target), "Target": "/job/results", "ReadOnly": False},
    ]


def container_spec(image, *, entrypoint, mounts, command=None, environment=(), labels=None):
    """Build an Engine API create payload using an immutable, trusted image."""
    if not re.fullmatch(r"sha256:[a-f0-9]{64}", image):
        raise ValueError("Job image must resolve to an immutable image")
    return {
        "Image": image,
        "User": "1000:1000",
        "WorkingDir": "/app",
        "Entrypoint": entrypoint,
        "Cmd": command or [],
        "Env": [
            "HOME=/job/home",
            "TMPDIR=/job/tmp",
            "PCAP_HUNTER_DATA_DIR=/job/work",
            *environment,
        ],
        "Labels": labels or {},
        "Healthcheck": {"Test": ["NONE"]},
        "HostConfig": {
            "NetworkMode": "none",
            "ReadonlyRootfs": True,
            "Privileged": False,
            "CapDrop": ["ALL"],
            "SecurityOpt": ["no-new-privileges:true"],
            "PidMode": "",
            "IpcMode": "private",
            "CgroupnsMode": "private",
            "Init": True,
            "Memory": 3 * 1024**3,
            "MemorySwap": 3 * 1024**3,
            "NanoCpus": 2_000_000_000,
            "PidsLimit": 256,
            "Ulimits": [{"Name": "nofile", "Soft": 1024, "Hard": 1024}],
            "LogConfig": {"Type": "none", "Config": {}},
            "Tmpfs": {
                "/job": "rw,nosuid,nodev,size=2g,uid=1000,gid=1000,mode=0700",
                "/tmp": "rw,nosuid,nodev,size=128m,mode=1777",
            },
            "Mounts": mounts,
        },
    }


def remove_job_container(docker, container: str) -> None:
    if not re.fullmatch(r"[a-f0-9]{64}", container):
        raise ValueError("Invalid container identity")
    path = f"/containers/{container}"
    try:
        docker.request("DELETE", path + "?force=1&v=0", missing=True)
    except DockerUnavailable:
        # A successful removal can lose its reply. Absence resolves that ambiguity.
        if docker.json("GET", path + "/json", missing=True) is not None:
            raise


@contextmanager
def job_container(docker, spec, *, name, platform, reconcile=False):
    """Create the container and confirm forced removal before returning a result."""
    query = urlencode({"name": name, "platform": platform})
    try:
        created = docker.json("POST", "/containers/create?" + query, spec)
        container = created["Id"]
        if not re.fullmatch(r"[a-f0-9]{64}", container):
            raise ValueError("Invalid container identity")
    except (DockerUnavailable, KeyError, TypeError, ValueError) as error:
        if not reconcile:
            raise
        try:
            found = docker.json("GET", f"/containers/{name}/json", missing=True)
            if found is None or any(found["Config"]["Labels"].get(k) != v for k, v in spec["Labels"].items()):
                raise ValueError("No matching parser container for create confirmation")
            remove_job_container(docker, found["Id"])
        except (DockerError, DockerUnavailable, OSError, KeyError, TypeError, ValueError) as lookup_error:
            raise CleanupError("Unable to reconcile parser creation") from lookup_error
        raise error
    try:
        yield container
    finally:
        try:
            if reconcile:
                remove_job_container(docker, container)
            else:
                docker.request("DELETE", f"/containers/{container}?force=1&v=0")
        except (DockerError, DockerUnavailable, OSError) as error:
            raise CleanupError("Unable to confirm parser removal") from error
