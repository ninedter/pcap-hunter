"""Lease and reconcile the private staging of upload parser containers."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlencode
from uuid import uuid4

from app.services.job_container import CleanupError, Docker, remove_job_container

OWNER_LABEL = "io.pcap-hunter.upload.owner"
ATTEMPT_LABEL = "io.pcap-hunter.upload.attempt"
PREFIX = "ph-upload-"
_ATTEMPT = re.compile(r"[0-9a-f]{32}\Z")
# A create whose reply was lost can still be in progress during the first lookup.
_PENDING_CREATE_GRACE_SECONDS = 60


@contextmanager
def _lock(directory: Path, *, nonblocking=False):
    import fcntl

    try:
        fd = os.open(directory / "controller.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    except FileNotFoundError:
        yield True
        return
    try:
        try:
            flags = fcntl.LOCK_EX | (fcntl.LOCK_NB if nonblocking else 0)
            fcntl.flock(fd, flags)
        except BlockingIOError:
            yield False
        else:
            yield True
    finally:
        os.close(fd)


@dataclass(frozen=True)
class UploadStaging:
    input_root: Path
    result_root: Path

    @property
    def owner(self) -> str:
        deployment = os.environ.get("PCAP_HUNTER_CAPTURE_OWNER")
        if deployment is None:
            deployment = str(self.result_root.resolve())
        return hashlib.sha256(deployment.encode()).hexdigest()

    def paths(self, attempt: str) -> tuple[Path, Path]:
        return self.input_root / (PREFIX + attempt + "-input"), self.result_root / (PREFIX + attempt + "-output")

    def labels(self, attempt: str) -> dict[str, str]:
        return {OWNER_LABEL: self.owner, ATTEMPT_LABEL: attempt}

    @contextmanager
    def attempt(self):
        attempt = uuid4().hex
        inputs, results = self.paths(attempt)
        results.mkdir(mode=0o700)
        preserve = False
        try:
            with _lock(results):
                inputs.mkdir(mode=0o700)
                yield attempt, inputs, results
        except CleanupError:
            preserve = True
            raise
        finally:
            if not preserve:
                self.discard(attempt)

    def discard(self, attempt: str) -> None:
        for directory in self.paths(attempt):
            shutil.rmtree(directory, ignore_errors=True)

    def reconcile(self, docker: Docker) -> None:
        """Remove orphans for this deployment while respecting live controller locks."""
        query = urlencode({"all": "1", "filters": json.dumps({"label": [OWNER_LABEL + "=" + self.owner]})})
        observed = set()
        for found in docker.json("GET", "/containers/json?" + query):
            labels = found["Labels"]
            attempt = labels.get(ATTEMPT_LABEL, "")
            if (
                labels.get(OWNER_LABEL) != self.owner
                or not _ATTEMPT.fullmatch(attempt)
                or "/" + PREFIX + attempt not in found["Names"]
            ):
                continue
            observed.add(attempt)
            _, results = self.paths(attempt)
            with _lock(results, nonblocking=True) as acquired:
                if acquired:
                    remove_job_container(docker, found["Id"])
                    self.discard(attempt)

        # A prior create may not have returned an identity, or a successful
        # removal may have lost its reply. Keep the attempt until the daemon
        # confirms that name is absent, with grace for an in-flight create.
        for folder in self.result_root.glob(PREFIX + "*-output"):
            attempt = folder.name[len(PREFIX) : -len("-output")]
            if not _ATTEMPT.fullmatch(attempt) or attempt in observed or folder.is_symlink():
                continue
            try:
                old_enough = time.time() - folder.stat().st_mtime >= _PENDING_CREATE_GRACE_SECONDS
            except FileNotFoundError:
                continue
            if old_enough:
                with _lock(folder, nonblocking=True) as acquired:
                    if acquired and docker.json("GET", f"/containers/{PREFIX}{attempt}/json", missing=True) is None:
                        self.discard(attempt)
